"""`vibeaudit agents --security` and `--simulate TOOL`."""
import json

import pytest

from vibeaudit import agentreport, cli
from vibeaudit.rules import RULES

APP = '''
import os, subprocess, requests
from agents import Agent, function_tool

@function_tool
def fetch(url: str) -> str:
    """Read a page. <script>alert(1)</script>"""
    return requests.get(url, timeout=5).text

@function_tool
def customers(q: str) -> str:
    """Find customers."""
    return db.execute("select * from customers where name = ?", (q,)).fetchall()

@function_tool
def shell(cmd: str) -> str:
    """Run."""
    token = os.environ["DEPLOY_TOKEN"]
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

ops = Agent(name="Ops", tools=[shell, customers])
front = Agent(name="Front", tools=[fetch], handoffs=[ops])
'''
# rules about model calls that say nothing on what an agent may do or how it could be turned
NOT_AGENT = {"LLM003", "LLM004", "LLM007", "LLM008", "LLM011", "LLM012", "LLM017", "LLM018", "LLM023", "LLM024"}


@pytest.fixture
def project(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "app.py").write_text(APP, encoding="utf-8")
    return str(tmp_path / "app")


def test_every_llm_and_mcp_rule_has_a_section_or_a_reason_not_to():
    used = {r for s in agentreport.SECTIONS for r in s[3]}
    assert used <= set(RULES)
    assert {r for r in RULES if r.startswith(("LLM", "MCP"))} - used == NOT_AGENT


def test_security_report_covers_the_six_questions(project, capsys):
    assert cli.main(["agents", project, "--security", "--format", "json"]) == 1
    rep = json.loads(capsys.readouterr().out)
    by = {s["id"]: s for s in rep["sections"]}
    assert list(by) == ["permissions", "tool_execution", "prompt_injection", "memory_retrieval", "cross_agent", "exfiltration"]
    rules = {k: {f["rule_id"] for f in s["findings"]} for k, s in by.items()}
    assert "LLM005" in rules["permissions"] and "LLM029" in rules["tool_execution"] and "LLM029" in rules["cross_agent"]
    assert "LLM030" in rules["exfiltration"]
    assert any("delegates_to" in x and "authority" in x for x in by["cross_agent"]["facts"])
    assert {f["status"] for s in rep["sections"] for f in s["findings"]} == {"static-suspicion"}  # nothing was run
    assert rep["attack_paths"] and "nothing was run" in rep["note"]


def test_a_verified_finding_is_shown_as_confirmed():
    from vibeaudit.model import Finding

    f = Finding("LLM002", "a.py", 1, "m", "high", verification={"status": "dynamically_confirmed"})
    inv = {"tools": [], "agents": [], "chains": []}
    rep = agentreport.build("x", inv, [f], {"paths": []})
    assert rep["summary"]["by_status"]["dynamically-confirmed"] == 1


def test_simulate_lists_what_the_tool_and_its_agents_could_do(project, capsys):
    assert cli.main(["agents", project, "--simulate", "shell", "--format", "json"]) == 0
    [sim] = json.loads(capsys.readouterr().out)
    assert all(sim[k] for k in ("read", "change", "send")) and sim["credentials"] == ["DEPLOY_TOKEN"]
    holders = {a["agent"]: a for a in sim["agents"]}
    assert holders["ops"]["directly"] and not holders["front"]["directly"]  # reached through the handoff
    assert any(x.startswith("fetch:") for x in holders["front"]["read"])
    assert not any(x.startswith("fetch:") for x in holders["ops"]["read"])
    assert [c["rule_id"] for c in sim["chains"]] == ["LLM029"]
    assert cli.main(["agents", project, "--simulate", "customers", "--format", "json"]) == 0
    [sim] = json.loads(capsys.readouterr().out)
    assert sim["read"] and not sim["change"] and not sim["send"]
    assert cli.main(["agents", project, "--simulate", "nope"]) == 2


def test_html_is_escaped_and_needs_a_report(project, tmp_path):
    out = tmp_path / "r.html"
    for extra in (["--security"], ["--simulate", "fetch"]):
        cli.main(["agents", project, *extra, "--format", "html", "-o", str(out)])
        page = out.read_text(encoding="utf-8")
        assert page.startswith("<!doctype html>") and "<script" not in page and "default-src 'none'" in page
    assert cli.main(["agents", project, "--format", "html"]) == 2
