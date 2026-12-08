"""Cross-module taint from MCP and agent tool arguments into helpers in other modules, with safe near misses."""
from vibeaudit.scanner import Options, scan

HELPERS = (
    "import requests, httpx\n"
    "from pathlib import Path\n"
    "def fetch(u):\n"
    "    return requests.get(u, timeout=5).text\n"                                   # 4
    "def afetch(u):\n"
    "    with httpx.Client() as c:\n"
    "        return c.get(u).text\n"                                                 # 7
    "def load(p):\n"
    "    return open(p).read()\n"                                                    # 9
    "def lookup(conn, name):\n"
    "    return conn.execute(f\"SELECT * FROM t WHERE name = '{name}'\").fetchall()\n"  # 11
    "def graph(session, label):\n"
    "    return session.run(f'MATCH (n:{label}) RETURN n')\n"                         # 13
    "def search(store, owner):\n"
    "    return store.similarity_search('q', filter={'owner': owner})\n"              # 15
    "def safe_name(n):\n"
    "    return n if n.isalnum() else 'x'\n"
    "def search_mine(store, q):\n"
    "    return store.similarity_search(q, filter={'owner': 'me'})\n"                 # 19
    "def safe_path(p, workdir):\n"
    "    base = Path(workdir).resolve()\n"
    "    resolved = (base / p).resolve()\n"
    "    resolved.relative_to(base)\n"
    "    return resolved\n"
)

TOOLS = (
    "from mcp.server.fastmcp import FastMCP\n"
    "from langchain.tools import tool\n"
    "from app.helpers import fetch, load, lookup, graph, search, safe_name, search_mine\n"
    "from app import helpers as h\n"
    "mcp = FastMCP('x')\n"
    "@mcp.tool()\n"
    "def get_url(url: str) -> str:\n"
    "    return fetch(url)\n"
    "@mcp.tool()\n"
    "def get_url2(url: str) -> str:\n"
    "    return h.afetch(url)\n"
    "@tool\n"
    "def read(path: str) -> str:\n"
    "    '''read'''\n"
    "    return load(path)\n"
    "@tool\n"
    "def find(name: str) -> str:\n"
    "    '''find'''\n"
    "    return str(lookup(None, name))\n"
    "@tool\n"
    "def g(label: str) -> str:\n"
    "    '''g'''\n"
    "    return str(graph(None, label))\n"
    "@tool\n"
    "def s(owner: str) -> str:\n"
    "    '''s'''\n"
    "    return str(search(None, owner))\n"
    "@tool\n"
    "def mine(q: str) -> str:\n"
    "    '''mine'''\n"
    "    return str(search_mine(None, q))\n"
)

# a class-based tool (execute(**kwargs)) reading through an imported confinement helper
FILE_TOOL = (
    "from pathlib import Path\n"
    "from app.helpers import safe_path\n"
    "class BaseTool: pass\n"
    "class ReadFileTool(BaseTool):\n"
    "    def execute(self, **kwargs):\n"
    "        file_path = kwargs['path']\n"
    "        run_dir = kwargs.get('run_dir')\n"
    "        roots = []\n"
    "        if run_dir:\n"
    "            roots.append(Path(run_dir).resolve())\n"                             # 10: model-chosen root
    "        for root in roots:\n"
    "            return safe_path(file_path, root).read_text()\n"
    "class FixedRootTool(BaseTool):\n"
    "    def execute(self, **kwargs):\n"
    "        return safe_path(kwargs['path'], Path('/srv/work')).read_text()\n"       # 15: confined, safe
    "class SanitisedTool(BaseTool):\n"
    "    def execute(self, **kwargs):\n"
    "        from app.helpers import load, safe_name\n"
    "        return load(safe_name(kwargs['path']))\n"                               # 19: sanitised helper, safe
)


def found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low", include_preview=True))
    assert res.meta.get("internal_errors", []) == []
    return {(f.rule_id, f.file, f.line): f for f in res.findings}


def test_tool_arguments_reach_sinks_in_another_module(tmp_path):
    got = found(tmp_path, {"app/__init__.py": "", "app/helpers.py": HELPERS, "app/tools.py": TOOLS})
    hits = {line for rule, f, line in got if rule == "LLM005" and f == "app/helpers.py"}
    assert {4, 7, 9, 11, 13, 15} <= hits  # HTTP (requests, httpx), file, SQL, Cypher, vector filter
    assert 19 not in hits  # a fixed filter value is not model-chosen
    assert "app/tools.py:8" in got[("LLM005", "app/helpers.py", 4)].message  # names the call it came through


def test_model_chosen_confinement_root_is_reported_where_it_comes_in(tmp_path):
    got = found(tmp_path, {"app/__init__.py": "", "app/helpers.py": HELPERS, "app/file_tool.py": FILE_TOOL})
    tool = {line for rule, f, line in got if rule == "LLM005" and f == "app/file_tool.py"}
    assert 10 in tool  # roots.append(Path(run_dir).resolve())
    assert 12 in tool  # the read itself
    assert 15 not in tool and 19 not in tool
    helper = {line for rule, f, line in got if rule == "LLM005" and f == "app/helpers.py"}
    assert 9 not in helper  # load() reached only through safe_name


def test_registry_execute_is_not_sql(tmp_path):
    got = found(tmp_path, {"agent.py": (
        "class BaseTool: pass\n"
        "class Dispatch(BaseTool):\n"
        "    def execute(self, **kwargs):\n"
        "        calls = []\n"
        "        calls.append(kwargs['name'])\n"
        "        for c in calls:\n"
        "            self.registry.execute(c, kwargs)\n"                                 # 7: tool dispatch, not SQL
        "            self.db.execute(c)\n"                                               # 8: SQL from a model-chosen value
    )})
    lines = {line for rule, f, line in got if rule == "LLM005"}
    assert 8 in lines and 7 not in lines
