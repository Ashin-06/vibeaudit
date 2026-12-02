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

    for split in ("tuned", "heldout", "heldout2"):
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
