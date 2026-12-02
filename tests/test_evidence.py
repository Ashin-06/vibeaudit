"""The common evidence shape on data-flow findings: Python and JS scanners, SARIF codeFlows, dedup, attack paths."""
import json

from vibeaudit import scanner
from vibeaudit.correlate import attack_paths
from vibeaudit.model import Finding, evidence_summary, make_evidence
from vibeaudit.report import render_markdown, render_sarif
from vibeaudit.scanner import Options, merge_same_sink

KEYS = {"source", "sink", "flow", "sanitizers", "reachability"}


def _scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return scanner.scan(str(tmp_path), Options(offline=True, external="none"))


def _check_shape(ev):
    assert set(ev) >= KEYS
    assert set(ev["source"]) == {"kind", "expr", "file", "line"}
    assert set(ev["sink"]) == {"kind", "call", "file", "line"}
    assert all(set(s) == {"file", "line", "note"} for s in ev["flow"])
    assert ev["reachability"] in ("external", "model", "internal", "unknown")


PY_APP = '''import sqlite3, subprocess
from flask import Flask, request
app = Flask(__name__)

def run_query(q):
    sqlite3.connect("x").execute("SELECT * FROM t WHERE n = '%s'" % q)

@app.route("/a")
def a():
    name = request.args.get("name")
    run_query(name)
    return "ok"

@app.route("/c")
def c():
    subprocess.run(request.args["cmd"], shell=True)
    return "ok"
'''


def test_python_flow_through_a_call(tmp_path):
    res = _scan(tmp_path, {"app.py": PY_APP})
    be001 = next(f for f in res.findings if f.rule_id == "BE001" and f.evidence)
    ev = be001.evidence
    _check_shape(ev)
    assert ev["source"] == {"kind": "request", "expr": 'name = request.args.get("name")', "file": "app.py", "line": 10}
    assert ev["sink"]["kind"] == "sql" and ev["sink"]["line"] == 6 and ev["sink"]["call"].endswith(".execute")
    assert ev["flow"] == [{"file": "app.py", "line": 11, "note": "call"}]
    assert ev["reachability"] == "external" == be001.reachable
    shell = next(f for f in res.findings if f.rule_id == "BE002" and f.evidence)
    assert shell.evidence["sink"]["kind"] == "shell" and shell.evidence["sink"]["call"] == "subprocess.run"
    md = render_markdown(res)
    assert "Flow: `request (app.py:10) -> sql" in md


def test_python_model_output_and_tool_argument(tmp_path):
    src = '''import subprocess
from openai import OpenAI
from langchain.tools import tool
client = OpenAI()

def go():
    out = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
    subprocess.run(out, shell=True)

@tool
def run(cmd: str) -> str:
    """Run it."""
    return subprocess.run(cmd, shell=True).stdout
'''
    res = _scan(tmp_path, {"agent.py": src})
    kinds = {f.rule_id: f.evidence["source"]["kind"] for f in res.findings if f.evidence}
    assert kinds.get("LLM002") == "model_output" and kinds.get("LLM005") == "tool_argument"
    for f in res.findings:
        if f.evidence:
            _check_shape(f.evidence)
            assert f.evidence["reachability"] == "model"


def test_js_sinks_carry_evidence(tmp_path):
    src = '''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/x', (req, res) => {
  const cmd = req.query.cmd;
  exec(cmd);
  document.body.innerHTML = req.query.h;
});
'''
    res = _scan(tmp_path, {"server.js": src, "package.json": '{"dependencies": {"express": "4"}}'})
    got = {f.rule_id: f.evidence for f in res.findings if f.evidence}
    _check_shape(got["BE002"])
    assert got["BE002"]["source"]["kind"] == "request" and got["BE002"]["sink"] == {
        "kind": "shell", "call": "exec", "file": "server.js", "line": 6}
    assert got["FE001"]["sink"]["kind"] == "html" and got["FE001"]["sink"]["call"] == "innerHTML"


def test_sarif_code_flows(tmp_path):
    res = _scan(tmp_path, {"app.py": PY_APP})
    results = json.loads(render_sarif(res))["runs"][0]["results"]
    with_flow = [r for r in results if "codeFlows" in r]
    assert with_flow
    for r in with_flow:
        locs = r["codeFlows"][0]["threadFlows"][0]["locations"]
        assert len(locs) >= 2
        for step in locs:
            phys = step["location"]["physicalLocation"]
            assert phys["artifactLocation"]["uri"] and phys["region"]["startLine"] >= 1
            assert step["location"]["message"]["text"]
        assert locs[-1]["location"]["message"]["text"].startswith("sink: ")
    be001 = next(r for r in with_flow if r["ruleId"] == "BE001")
    assert [s["location"]["physicalLocation"]["region"]["startLine"]
            for s in be001["codeFlows"][0]["threadFlows"][0]["locations"]] == [10, 11, 6]


def test_dedup_merges_same_rule_and_sink():
    a = Finding("BE001", "db.py", 6, "Request data flows into a SQL query (passed in through the call at a.py:3).",
                reachable="model", evidence=make_evidence("llm", "BE001", "db.py", 6, source_file="a.py", source_line=2))
    b = Finding("BE001", "db.py", 6, "Request data flows into a SQL query (passed in through the call at b.py:9).",
                reachable="external", evidence=make_evidence("user", "BE001", "db.py", 6, source_file="b.py", source_line=8))
    c = Finding("BE002", "db.py", 6, "other rule, same line", evidence=make_evidence("user", "BE002", "db.py", 6))
    plain = Finding("BE001", "db.py", 6, "no evidence")
    first_ev = a.evidence
    out = merge_same_sink([a, b, c, plain])
    assert out == [a, c, plain]
    assert a.reachable == "external" == a.evidence["reachability"]
    assert a.evidence["merged"][0]["source"]["file"] == "b.py"
    assert "merged" not in first_ev  # the original dict (shared with the scan cache) is untouched


def test_attack_path_prefers_traced_flow():
    traced = Finding("LLM002", "agent.py", 8, "Model output flows into a shell command.",
                     evidence=make_evidence("llm", "BE002", "agent.py", 8, "subprocess.run", source_line=7))
    other = Finding("LLM005", "tools.py", 3, "Shell tool")
    prompt = Finding("LLM027", ".mcp.json", 5, "Poisoned description")
    path = next(p for p in attack_paths([prompt, other, traced], []) if p["id"] == "agentic-prompt-to-action")
    assert path["evidence"] is True and path["rules"] == ["LLM002"]
    assert path["steps"] == ["agent.py:7 (source: model_output)", "agent.py:8 (LLM002)"]
    assert evidence_summary(traced.evidence) == "model_output (agent.py:7) -> shell subprocess.run (agent.py:8)"
