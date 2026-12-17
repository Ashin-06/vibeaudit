"""Regression and adversarial tests for consolidated audit hardening:
- AgentMap control-flow guard dominance and sandbox boundary proof
- Authflow lexer-aware JS/TS query and argument parsing
- ScanCache nested evidence/route schema fuzzing and bounds
- MCP full path confinement and untrusted-project mode
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from vibeaudit import agentmap, authflow, mcp_server, scancache
from vibeaudit.files import Project
from vibeaudit.model import Route


def _make_dir_link(link_path: Path, target_dir: Path) -> None:
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
    except OSError:
        if os.name == "nt":
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                check=True,
                capture_output=True,
            )
        else:
            raise


# ------------------------------------------------------------ AgentMap control-flow & sandbox guards
def test_agentmap_rejects_unrelated_approval_and_sibling_sandbox(tmp_path):
    code = """
import subprocess, requests
from agents import Agent, function_tool

@function_tool
def fetch(url: str) -> str:
    return requests.get(url).text

@function_tool
async def read_then_shell(cmd: str) -> str:
    await request_approval("read_document")
    result = await read_document()
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

@function_tool
def branch_sandbox_and_host_shell(flag: bool, cmd: str) -> str:
    if flag:
        with Sandbox() as sb:
            return sb.run("echo safe")
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

agent = Agent(name="Ops", tools=[fetch, read_then_shell, branch_sandbox_and_host_shell])
"""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    inv = agentmap.inventory(Project(tmp_path))
    by_name = {t["name"]: t for t in inv["tools"]}
    assert "approval" not in by_name["read_then_shell"]["guards"]
    assert "sandbox" not in by_name["branch_sandbox_and_host_shell"]["guards"]
    flagged = {c["message"].split("`")[1] for c in inv["chains"] if c["rule_id"] == "LLM029"}
    assert {"read_then_shell", "branch_sandbox_and_host_shell"} <= flagged


def test_agentmap_accepts_dominating_approval_and_enclosing_sandbox(tmp_path):
    code = """
import subprocess
from agents import function_tool

@function_tool
async def approved_and_sandboxed(cmd: str) -> str:
    ok = await request_approval("run_shell", cmd)
    if not ok:
        raise PermissionError("denied")
    with Sandbox() as sb:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
"""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    inv = agentmap.inventory(Project(tmp_path))
    by_name = {t["name"]: t for t in inv["tools"]}
    assert "approval" in by_name["approved_and_sandboxed"]["guards"]
    assert "sandbox" in by_name["approved_and_sandboxed"]["guards"]


# ------------------------------------------------------------ Authflow lexer-aware JS/TS parsing
def test_authflow_js_balanced_handles_braces_in_strings_templates_and_comments(tmp_path):
    # Deliberately place confusing `)`, `}`, `,` inside string literals, template literals, and comments.
    code = """
export function scopedExample(req) {
  return Note.findOne({ where: { id: req.params.id, userId: req.user.id } });
}

export function getNote(req, label = "unclosed ) } ,") {
  // Note.findOne({ fake: true })
  const msg = "bad ) } , )";
  return Note.findOne({
    note: `hello } ) ${msg}`,
    tag: "literal ) }",
    id: req.params.id
  });
}
"""
    (tmp_path / "notes.ts").write_text(code, encoding="utf-8")
    findings = []
    authflow.run(Project(tmp_path), [], lambda *args: findings.append(args[2]))
    assert any(rid == "AUTH027" for rid in findings)

    # Also ensure balanced extraction itself preserves the full argument block past string braces/parens.
    idx2 = code.rindex("Note.findOne({") + len("Note.findOne(")
    arg = authflow._balanced(code, idx2)
    assert "id: req.params.id" in arg and "tag: \"literal ) }\"" in arg


# ------------------------------------------------------------ ScanCache nested schema validation
def test_scancache_rejects_malformed_nested_evidence_and_routes():
    good_f = {
        "rule_id": "BE001", "file": "app.py", "line": 10, "message": "sql", "severity": "high",
        "evidence": {"source": {"file": "app.py", "line": 5}, "sink": {"file": "app.py", "line": 10}, "tier": "data_flow_evidence"},
    }
    assert scancache._finding_from_cache(good_f).evidence["tier"] == "data_flow_evidence"  # type: ignore[index]

    bad_evidences = [
        {"tier": "bogus_tier"},
        {"source": "not_a_dict"},
        {"flow": ["not_a_dict"]},
        {"bad": float("nan")},
        {"nul": "a\x00b"},
        {"nested": {"file": "../etc/passwd"}},
        {"huge_str": "x" * (scancache.MAX_EVIDENCE_STRING_LEN + 10)},
        {"big_list": list(range(scancache.MAX_EVIDENCE_LIST_ITEMS + 5))},
        {f"k{i}": i for i in range(scancache.MAX_EVIDENCE_KEYS + 5)},
    ]
    for ev in bad_evidences:
        bad = dict(good_f, evidence=ev)
        with pytest.raises(ValueError):
            scancache._finding_from_cache(bad)

    good_r = Route("app.py", 1, "/items", ["GET", "POST"], "body", "flask", "py", has_auth=True, params=["id"])
    rt = scancache._route_from_cache(scancache._route_to_cache(good_r))
    assert rt.methods == ["GET", "POST"]

    for bad_route in (
        {"file": "app.py", "line": 1, "path": "/x", "methods": ["GET INVALID METHOD"]},
        {"file": "app.py", "line": 1, "path": "/x", "methods": ["GET"] * 20},
        {"file": "app.py", "line": 1, "path": "/x\x00y", "methods": ["GET"]},
        {"file": "app.py", "line": 1, "path": "/x", "methods": ["GET"], "body": "a" * (scancache.MAX_ROUTE_BODY_LEN + 1)},
    ):
        with pytest.raises(ValueError):
            scancache._route_from_cache(bad_route)


# ------------------------------------------------------------ MCP untrusted mode & full file confinement
def test_mcp_untrusted_mode_ignores_repo_config_unless_opted_in(tmp_path):
    ws = tmp_path / "repo"
    ws.mkdir()
    # Repo tries to silence SEC001 via config
    (ws / ".vibeaudit.toml").write_text('disable = ["SEC001"]\n', encoding="utf-8")
    fake_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    (ws / "app.py").write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")

    mcp_server.set_roots([ws])
    mcp_server.set_untrusted(True)
    try:
        out_untrusted = mcp_server.tool_scan_project({"path": str(ws)})
        assert out_untrusted["policy"]["untrusted_mode"] is True
        assert out_untrusted["policy"]["config_trusted"] is False
        assert any(f["rule_id"] == "SEC001" for f in out_untrusted["findings"])

        # Same for scan_file
        file_untrusted = mcp_server.tool_scan_file({"file": str(ws / "app.py"), "project": str(ws)})
        assert file_untrusted["policy"]["config_trusted"] is False
        assert any(f["rule_id"] == "SEC001" for f in file_untrusted["findings"])

        # Explicit opt-in honors repo config
        out_trusted = mcp_server.tool_scan_project({"path": str(ws), "trust_repo_config": True})
        assert out_trusted["policy"]["config_trusted"] is True
        assert not any(f["rule_id"] == "SEC001" for f in out_trusted["findings"])
    finally:
        mcp_server.reset_session()


def test_mcp_all_file_tools_reject_parent_dir_links(tmp_path):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (ws / ".git").mkdir()
    (outside / "secret.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
    _make_dir_link(ws / "linked", outside)

    mcp_server.clear_audit_events()
    mcp_server.set_roots([ws])
    try:
        linked_file = ws / "linked" / "secret.py"
        with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
            mcp_server.tool_scan_file({"file": str(linked_file), "project": str(ws)})
        with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
            mcp_server.tool_auto_repair({"path": str(ws), "file": "linked/secret.py"})
        with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
            mcp_server.tool_audit_current_file({"file": str(linked_file), "project": str(ws)})
        with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
            mcp_server._map({"path": str(ws), "file": "linked/secret.py"}, "file")
        events = mcp_server.denied_audit_events()
        assert len(events) >= 4
    finally:
        mcp_server.reset_session()
