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

    for split in ("tuned", "heldout"):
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
from .paths import safe_path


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
    assert {t["name"]: t["actions"] for t in inv["tools"]}["run_kql"] == {"database": ".execute"}
    assert [c["rule_id"] for c in inv["chains"]] == ["LLM029"]
