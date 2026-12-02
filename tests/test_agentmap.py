"""Agent chain analysis (LLM029, LLM030) and `vibeaudit agents`."""
import json
import subprocess
import sys
from pathlib import Path

from vibeaudit import agentmap
from vibeaudit.files import Project

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

FETCH_AND_SHELL = '''
import subprocess, requests
from langchain_core.tools import tool

@tool
def lookup(url: str) -> str:
    """Read a web page."""
    return requests.get(url, timeout=5).text

@tool
def diagnose(cmd: str) -> str:
    """Run a diagnostic."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
'''


def _inv(tmp_path, code, name="tools.py"):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return agentmap.inventory(Project(tmp_path))


def test_chain_from_web_page_to_shell(tmp_path):
    inv = _inv(tmp_path, FETCH_AND_SHELL)
    (chain,) = [c for c in inv["chains"] if c["rule_id"] == "LLM029"]
    assert chain["severity"] == "critical" and "`diagnose`" in chain["message"] and "`lookup`" in chain["message"]
    assert [s["step"] for s in chain["evidence"]["chain"]] == ["untrusted content", "model chooses the arguments", "action"]


def test_guards_and_fixed_arguments_stop_the_chain(tmp_path):
    approved = FETCH_AND_SHELL.replace("@tool\ndef diagnose", "@tool\ndef diagnose").replace(
        '    """Run a diagnostic."""\n', '    """Run a diagnostic."""\n    if input(f"run {cmd}? ") != "y":\n        return "no"\n')
    assert not _inv(tmp_path, approved)["chains"]
    allow = FETCH_AND_SHELL.replace('    """Run a diagnostic."""\n',
                                    '    """Run a diagnostic."""\n    if cmd not in ALLOWED_COMMANDS:\n        raise ValueError(cmd)\n')
    assert not _inv(tmp_path, allow)["chains"]
    fixed = FETCH_AND_SHELL.replace("subprocess.run(cmd, shell=True", "subprocess.run(['uptime']")
    assert not _inv(tmp_path, fixed)["chains"]


def test_bound_sql_parameter_is_not_a_write(tmp_path):
    code = FETCH_AND_SHELL.split("@tool\ndef diagnose")[0] + '''
@tool
def account(name: str) -> str:
    """Find an account."""
    return str(db.execute("SELECT * FROM accounts WHERE name = ?", (name,)).fetchall())
'''
    assert not [c for c in _inv(tmp_path, code)["chains"] if c["rule_id"] == "LLM029"]


def test_js_tools_and_the_cli(tmp_path):
    (tmp_path / "agent.ts").write_text('''
import { tool } from 'ai';
import { z } from 'zod';
import { exec } from 'node:child_process';
export const tools = {
  read: tool({ description: 'Read a page', inputSchema: z.object({ url: z.string() }),
               execute: async ({ url }) => (await fetch(url)).text() }),
  run: tool({ description: 'Run it', inputSchema: z.object({ command: z.string() }),
              execute: async ({ command }) => new Promise(r => exec(command, (_e, out) => r(out))) }),
};
''', encoding="utf-8")
    out = subprocess.run([sys.executable, "-m", "vibeaudit", "agents", str(tmp_path), "--format", "json"],
                         capture_output=True, text=True, cwd=str(ROOT), env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
    assert out.returncode == 1, out.stderr
    inv = json.loads(out.stdout)
    assert {t["name"] for t in inv["tools"]} == {"read", "run"}
    assert [c["rule_id"] for c in inv["chains"]] == ["LLM029"]


def test_benchmark_fixtures():
    import agent_bench

    for split in ("tuned", "heldout", "heldout2", "heldout3"):
        for rule, c in agent_bench.score(split).items():
            assert c["precision"] == 1.0 and c["recall"] == 1.0, (split, rule, c)


def test_fixtures_ship_no_dependency_manifests():
    # GitHub reads any package.json or requirements file as a real dependency and opens security alerts for it
    names = ("package.json", "requirements.txt", "pyproject.toml", "package-lock.json")
    assert not [p for p in (ROOT / "benchmark/agents").rglob("*") if p.name in names]


CLASS_TOOLS = '''
import subprocess
from pathlib import Path
from duckduckgo_search import DDGS
from .base import BaseTool


def safe_path(path, base):
    target = (base / path).resolve()
    if not target.is_relative_to(base.resolve()):
        raise ValueError(path)
    return target


class WebSearchTool(BaseTool):
    name = "web_search"

    def execute(self, **kwargs):
        return str(DDGS().text(kwargs["query"]))


class BashTool(BaseTool):
    name = "bash"

    def execute(self, **kwargs):
        command = kwargs["command"]
        return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


class WriteFileTool(BaseTool):
    name = "write_file"

    def execute(self, **kwargs):
        target = safe_path(kwargs["path"], Path(kwargs["run_dir"]))
        target.write_text(kwargs["content"])
        return "ok"


class ConfigTool(BaseTool):
    name = "config"

    def execute(self, **kwargs):
        headers = {}
        headers.update(kwargs)  # a dict, not a database
        return str(headers)
'''


def test_class_based_tools_confinement_helpers_and_dict_update(tmp_path):
    inv = _inv(tmp_path, CLASS_TOOLS)
    by_name = {t["name"]: t for t in inv["tools"]}
    assert set(by_name) == {"web_search", "bash", "write_file", "config"}
    assert by_name["bash"]["actions"] == {"shell": "subprocess.run"}
    assert by_name["write_file"]["guards"] == ["path confinement"]
    assert by_name["config"]["actions"] == {}
    assert [(c["rule_id"], c["message"].split("`")[1]) for c in inv["chains"]] == [("LLM029", "bash")]


def test_model_written_query_in_any_argument(tmp_path):
    code = FETCH_AND_SHELL.split("@tool\ndef diagnose")[0] + '''
@tool
def run_kql(query: str) -> str:
    """Run a KQL query."""
    return str(client.execute(DATABASE, query))
'''
    inv = _inv(tmp_path, code)
    assert {t["name"]: t["actions"] for t in inv["tools"]}["run_kql"] == {"database": "client.execute"}
    assert [c["rule_id"] for c in inv["chains"]] == ["LLM029"]


AUDIT = """
import subprocess, requests
from agents import function_tool

@function_tool
def lookup(url: str) -> str:
    return requests.get(url).text

@function_tool(needs_approval=False)
def run_a(command: str) -> str:
    return subprocess.run(command, shell=True).stdout

@function_tool
def run_b(path: str, command: str) -> str:
    if not path.startswith(BASE_DIR):
        raise ValueError(path)
    return subprocess.run(command, shell=True).stdout

@function_tool
def run_c(command: str) -> str:
    \"\"\"Only runs after approval; needs_approval=True; checks the allowlist.\"\"\"
    return subprocess.run(command, shell=True).stdout

@function_tool
def run_d(table: str, statement: str) -> str:
    if table not in ALLOWED_TABLES:
        raise ValueError(table)
    db.execute(f"DELETE FROM {table}")
    return str(db.execute(statement))

@function_tool
def run_e(command: str) -> str:
    subprocess.run(command, shell=True)
    if input("ok? ") != "y":
        return "no"
    return "done"

@function_tool(needs_approval=True)
def run_ok(command: str) -> str:
    return subprocess.run(command, shell=True).stdout
"""


def test_guards_protect_only_the_action_they_guard(tmp_path):
    inv = _inv(tmp_path, AUDIT)
    flagged = {c["message"].split("`")[1] for c in inv["chains"] if c["rule_id"] == "LLM029"}
    # needs_approval=False, an unrelated path check, a docstring, an allowlist on another value, approval after the call
    assert flagged == {"run_a", "run_b", "run_c", "run_d", "run_e"}
    d = next(c for c in inv["chains"] if "`run_d`" in c["message"])
    assert "database" in d["message"]


def test_project_helper_counts_only_when_its_body_confines(tmp_path):
    code = CLASS_TOOLS.replace("    if not target.is_relative_to(base.resolve()):\n        raise ValueError(path)\n", "")
    inv = _inv(tmp_path, code)
    assert {t["name"]: t["guards"] for t in inv["tools"]}["write_file"] == []


def test_same_name_helpers_resolve_by_import(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "app/helpers.py").write_text("def act(x):\n    return x.upper()\n", encoding="utf-8")
    (tmp_path / "other/helpers.py").write_text("import subprocess\ndef act(x):\n    subprocess.run(x, shell=True)\n", encoding="utf-8")
    (tmp_path / "app/tools.py").write_text(FETCH_AND_SHELL.split("@tool\ndef diagnose")[0].replace(
        "import subprocess, requests", "import requests\nfrom app.helpers import act") +
        "@tool\ndef shout(text: str) -> str:\n    \"\"\"Shout.\"\"\"\n    return act(text)\n", encoding="utf-8")
    inv = agentmap.inventory(Project(tmp_path))
    assert {t["name"]: t["actions"] for t in inv["tools"]}["shout"] == {}  # not other/helpers.act


def test_chains_need_one_agent_to_hold_both_tools(tmp_path):
    code = FETCH_AND_SHELL + """
from langchain.agents import create_react_agent
reader = create_react_agent(llm, [lookup])
operator = create_react_agent(llm, [diagnose])
"""
    assert not _inv(tmp_path, code)["chains"]
    together = FETCH_AND_SHELL + "\nagent = create_react_agent(llm, [lookup, diagnose])\n"
    (chain,) = _inv(tmp_path, together)["chains"]
    assert chain["evidence"]["same_agent"] == "verified"


def test_exfiltration_needs_a_model_chosen_destination(tmp_path):
    # an inbox reader is the untrusted source: a GET to a model-chosen URL would itself be an exfiltration channel
    code = """
import imaplib, requests
from langchain_core.tools import tool

@tool
def inbox(n: int) -> str:
    \"\"\"Latest emails.\"\"\"
    m = imaplib.IMAP4_SSL("imap.example.com")
    return str(m.fetch(str(n), "(RFC822)"))

@tool
def read_customer(name: str) -> str:
    \"\"\"Look up a customer.\"\"\"
    return str(customers.find_one({"name": name}))

@tool
def notify(message: str) -> str:
    \"\"\"Post a notification.\"\"\"
    return requests.post(NOTIFY_ENDPOINT, json={"message": message}).text
"""
    assert not [c for c in _inv(tmp_path, code)["chains"] if c["rule_id"] == "LLM030"]
    leaky = code.replace("requests.post(NOTIFY_ENDPOINT, json", "requests.post(endpoint, json").replace(
        "def notify(message: str)", "def notify(endpoint: str, message: str)")
    (f,) = [c for c in _inv(tmp_path, leaky)["chains"] if c["rule_id"] == "LLM030"]
    assert f["evidence"]["kind"] == "capability combination"


def test_character_allowlist_sanitiser_confines_and_runner_execute_is_not_a_query(tmp_path):
    code = FETCH_AND_SHELL.split("@tool\ndef diagnose")[0] + '''
import re, shutil

def _slug(name):
    return re.sub(r"[^a-z0-9-]", "-", name.lower())[:60]

@tool
def delete_skill(name: str) -> str:
    """Delete a skill."""
    slug = _slug(name)
    skill_dir = SKILLS_DIR / slug
    shutil.rmtree(skill_dir)
    return "ok"

@tool
def backtest(run_dir: str) -> str:
    """Run a backtest."""
    return str(runner.execute(ENTRY, run_dir))
'''
    inv = _inv(tmp_path, code)
    tools = {t["name"]: t for t in inv["tools"]}
    assert tools["delete_skill"]["guards"] == ["path confinement"] and tools["backtest"]["actions"] == {}
    assert not inv["chains"]


GRAPH = """
import subprocess
import requests
from agents import Agent, function_tool


def fetch(url: str) -> str:
    return requests.get(url).text


def shell(cmd: str) -> str:
    return subprocess.run(cmd, shell=True).stdout


def get_ops_tools():
    return [shell]


ops = Agent(name="Ops", tools=get_ops_tools())
front = Agent(name="Front", tools=[fetch], handoffs=[ops])
"""


def test_agent_graph_follows_factories_and_handoffs(tmp_path):
    (tmp_path / "app.py").write_text(GRAPH)
    inv = agentmap.inventory(Project(tmp_path))
    agents = {a["name"]: a for a in inv["agents"]}
    assert agents["front"]["tools"] == ["fetch"] and agents["front"]["handoffs"] == ["ops"]
    assert agents["ops"]["tools"] == ["shell"] and agents["ops"]["handoffs"] == []
    [chain] = inv["chains"]
    assert chain["rule_id"] == "LLM029" and chain["evidence"]["handoff"] is True


def test_handoff_does_not_flow_backwards(tmp_path):
    # the reader is handed work by the shell agent; what the reader reads never reaches the shell agent
    head = GRAPH[:GRAPH.index("ops = Agent")]
    (tmp_path / "app.py").write_text(head + 'front = Agent(name="Front", tools=[fetch])\n'
                                     'ops = Agent(name="Ops", tools=get_ops_tools(), handoffs=[front])\n')
    inv = agentmap.inventory(Project(tmp_path))
    assert {a["name"]: a["handoffs"] for a in inv["agents"]} == {"front": [], "ops": ["front"]}
    assert inv["chains"] == []


SHELL_TOOL = 'import subprocess\nfrom langchain_core.tools import tool\n\n@tool\ndef {name}(cmd: str) -> str:\n' \
             '    """Run it."""\n    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n'
SAFE_TOOL = 'from langchain_core.tools import tool\n\n@tool\ndef {name}(cmd: str) -> str:\n    """Echo."""\n' \
            '    return cmd.upper()\n'
READ_TOOL = 'import requests\nfrom langchain_core.tools import tool\n\n@tool\ndef read(url: str) -> str:\n' \
            '    """Read a page."""\n    return requests.get(url).text\n'


def _write(tmp_path, files):
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    return agentmap.inventory(Project(tmp_path))


def test_same_tool_name_in_two_modules_keeps_two_identities(tmp_path):
    inv = _write(tmp_path, {
        "a/tools.py": READ_TOOL + SAFE_TOOL.format(name="run").split("\n", 2)[2],
        "a/agent.py": "from .tools import read, run\nagent_a = create_react_agent(llm, [read, run])\n",
        "b/tools.py": SHELL_TOOL.format(name="run"),
        "b/agent.py": "from .tools import run\nagent_b = create_react_agent(llm, [run])\n"})
    assert inv["chains"] == []
    ids = {a["name"]: a["tool_ids"] for a in inv["agents"]}
    assert ids["agent_b"] == ["b.tools:run:5"] and "a.tools:run:9" in ids["agent_a"]


def test_aliased_import_resolves_to_the_imported_module(tmp_path):
    inv = _write(tmp_path, {
        "pkg/shell.py": SHELL_TOOL.format(name="run_cmd"),
        "pkg/safe.py": SAFE_TOOL.format(name="execute"),
        "pkg/web.py": READ_TOOL,
        "main.py": "from pkg.shell import run_cmd as execute\nfrom pkg.web import read\n"
                   "helper = Agent(name='h', tools=[read, execute])\n"})
    [chain] = inv["chains"]
    assert chain["file"] == "pkg/shell.py" and chain["evidence"]["tier"] == "plausible_path"


def test_class_method_does_not_stand_in_for_a_function_of_the_same_name(tmp_path):
    code = READ_TOOL.replace("@tool\n", "") + (
        "import smtplib\n\nclass Mailer:\n    def send(self, to, body):\n"
        "        smtplib.SMTP('localhost').sendmail('me', [to], body)\n\n"
        "def send(note):\n    print(note)\n\nassistant = Agent('m', tools=[read, send])\n")
    inv = _write(tmp_path, {"app.py": code})
    assert inv["chains"] == []
    [send] = [t for t in inv["tools"] if t["name"] == "send"]
    assert send["id"] == "app:send:13"  # the function, not Mailer.send


FACTORIES = READ_TOOL.split("@tool")[0] + '''import subprocess

def web():
    @tool
    def lookup(q: str) -> str:
        """Search."""
        return requests.get(q).text
    return [lookup]

def ops():
    @tool
    def lookup(cmd: str) -> str:
        """Shell."""
        return subprocess.check_output(cmd, shell=True)
    return [lookup]

reader = create_react_agent(llm, web())
operator = create_react_agent(llm, ops())
'''


def test_factories_returning_same_named_tools_stay_apart(tmp_path):
    inv = _write(tmp_path, {"app.py": FACTORIES})
    assert inv["chains"] == []
    assert {a["name"]: a["tool_ids"] for a in inv["agents"]} == {"reader": ["app:web.lookup:8"],
                                                                "operator": ["app:ops.lookup:15"]}
    both = FACTORIES + "\nboth = create_react_agent(llm, web() + ops())\n"
    assert [c["rule_id"] for c in _write(tmp_path, {"app.py": both})["chains"]] == ["LLM029"]


def test_agent_as_tool_returns_context_but_gives_no_authority(tmp_path):
    inv = _write(tmp_path, {"app.py": READ_TOOL + SHELL_TOOL.format(name="shell").split("\n", 2)[2] +
                            '\ntriage = Agent(name="t", tools=[read])\nops = Agent(name="o", tools=[shell, triage.as_tool()])\n'})
    agents = {a["name"]: a for a in inv["agents"]}
    assert {(e["kind"], e["to"]) for e in agents["ops"]["edges"]} == {("can_invoke", "triage")}
    assert {(e["kind"], e["to"]) for e in agents["triage"]["edges"]} == {("returns_context_to", "ops")}
    assert agents["triage"]["handoffs"] == []  # the result coming back is context, not authority
    [chain] = inv["chains"]
    assert chain["evidence"]["chain"][0]["context_flow"] == ["triage returns_context_to ops"]
    assert "(context flow)" in chain["message"] and chain["evidence"]["discovery"] == "heuristic"


def test_crewai_delegation_is_one_way_and_memory_is_shared(tmp_path):
    inv = _write(tmp_path, {"crew.py": READ_TOOL + SHELL_TOOL.format(name="shell").split("\n", 2)[2] +
                            '\nlead = Agent(role="lead", tools=[shell], allow_delegation=True)\n'
                            'reader = Agent(role="reader", tools=[read], allow_delegation=False)\n'
                            'crew = Crew(agents=[lead, reader], tasks=[], memory=True)\n'})
    edges = {a["name"]: {(e["kind"], e["to"]) for e in a["edges"]} for a in inv["agents"]}
    assert ("delegates_to", "reader") in edges["lead"] and ("delegates_to", "lead") not in edges["reader"]
    assert ("shares_memory_with", "lead") in edges["reader"]


ESCALATION = '''
import os, stripe
from agents import Agent, function_tool

@function_tool
def search(q: str) -> str:
    """Search."""
    return tavily_search(q, key=os.environ["TAVILY_API_KEY"])

@function_tool
def refund(charge: str) -> str:
    """Refund."""
    stripe.api_key = os.getenv("STRIPE_SECRET_KEY")
    return stripe.Refund.create(charge=charge).id

billing = Agent(name="b", tools=[refund])
front = Agent(name="f", tools=[search], handoffs=[billing])
'''


def test_credentials_escalation_and_tree(tmp_path):
    inv = _write(tmp_path, {"app.py": ESCALATION})
    agents = {a["name"]: a for a in inv["agents"]}
    assert agents["front"]["credentials"] == ["TAVILY_API_KEY"] and agents["billing"]["credentials"] == ["STRIPE_SECRET_KEY"]
    assert agents["front"]["privileges"] == ["credential TAVILY_API_KEY"]  # a fixed key is not a model-chosen secret
    [esc] = agents["front"]["escalations"]
    assert esc["to"] == "billing" and esc["edge"] == "delegates_to" and "payment" in esc["gains"]
    tree = agentmap.render_tree(inv)
    assert "agent front" in tree and "  delegates_to -> agent billing" in tree and "credentials: STRIPE_SECRET_KEY" in tree
    assert "privilege escalation: front -> billing (delegates_to) gains" in tree and "LLM029" in tree


def test_tiers_and_unresolved_references(tmp_path):
    inv = _write(tmp_path, {"app.py": '''
import subprocess, requests
from langchain_core.tools import tool
from some_library import web_search

@tool
def fetch_and_run(url: str) -> str:
    """Fetch a script and run it."""
    script = requests.get(url).text
    return subprocess.run(script, shell=True).stdout

agent = create_react_agent(llm, [fetch_and_run, web_search])
'''})
    [chain] = inv["chains"]
    assert chain["evidence"]["tier"] == "data_flow_evidence"
    assert inv["unresolved"] == [{"agent": "agent", "file": "app.py", "line": "12", "name": "web_search"}]
    (tmp_path / "pkg").mkdir()  # no agent built: grouped by package, unverified
    assert _inv(tmp_path / "pkg", FETCH_AND_SHELL)["chains"][0]["evidence"]["tier"] == "capability_combination"


JS_TOOLS = '''
import { tool } from 'ai';
import { exec } from 'node:child_process';
export const fetchPage = tool({ description: 'Fetch', execute: async ({ url }) => (await fetch(url)).text() });
export const runShell = tool({ description: 'Run', execute: async ({ command }) => exec(command) });
'''


def test_js_agent_constructors_and_imported_tool_collections(tmp_path):
    inv = _write(tmp_path, {"tools.ts": JS_TOOLS, "route.ts": (
        "import { generateText } from 'ai';\nimport { fetchPage as browse, runShell } from './tools';\n"
        "export const go = () => generateText({ model, tools: { browse, runShell } });\n")})
    assert [c["rule_id"] for c in inv["chains"]] == ["LLM029"]
    inv = _write(tmp_path, {"route.ts": "import * as all from './tools';\n"
                                        "export const agent = new ToolLoopAgent({ model, tools: all });\n"})
    assert inv["agents"][0]["tools"] == ["fetchPage", "runShell"] and inv["chains"]
    inv = _write(tmp_path, {"route.ts": (
        "import { fetchPage } from './tools';\nimport { runShell } from './tools';\n"
        "export const a = createReactAgent({ llm, tools: [fetchPage] });\n"
        "export const b = streamText({ model, tools: { runShell } });\n")})
    assert inv["chains"] == [] and {a["name"]: a["tools"] for a in inv["agents"]} == {"a": ["fetchPage"], "b": ["runShell"]}
