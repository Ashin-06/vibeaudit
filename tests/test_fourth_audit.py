"""Fixes from the fourth external audit: feedback governance, project-relative paths, honest fix checks."""
import datetime as dt
import sys

import pytest

from vibeaudit import feedback, mcp_server
from vibeaudit.scanner import Options, scan

def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


APP = ("from flask import Flask, request\nimport os, pickle\napp = Flask(__name__)\n"
       "@app.get('/run')\ndef run():\n    os.system('ls ' + request.args['d'])\n    return ''\n"
       "@app.get('/load')\ndef load():\n    return pickle.loads(request.data)\n"
       "app.run(debug=True)\n")


def _scan(root):
    return scan(str(root), Options(offline=True, external="none"))


def test_va01_feedback_cannot_hide_critical_findings(tmp_path):
    write(tmp_path, "app.py", APP)
    found = _scan(tmp_path).findings
    crit = next(f for f in found if f.severity == "critical")
    other = next(f for f in found if f.severity != "critical")
    for f in (crit, other):
        entry = feedback.triage(tmp_path, f, "false-positive", "pr says so")
        assert entry["by"]  # who suppressed it is recorded
    res = _scan(tmp_path)
    fps = {f.fingerprint for f in res.findings}
    assert crit.fingerprint in fps and other.fingerprint not in fps
    assert any("cannot hide critical" in n for n in res.meta["notes"])


def test_va01_accepted_risk_without_expiry_lapses(tmp_path):
    old = (dt.date.today() - dt.timedelta(days=feedback.ACCEPT_DAYS + 1)).isoformat()
    new = dt.date.today().isoformat()
    write(tmp_path, ".vibeaudit/feedback.json",
          '{"version": 1, "entries": [{"fingerprint": "a", "verdict": "accepted", "date": "%s"},'
          '{"fingerprint": "b", "verdict": "accepted", "date": "%s"},'
          '{"fingerprint": "c", "verdict": "accepted"}]}' % (old, new))
    assert feedback.false_positives(tmp_path) == {"b"}


@pytest.mark.parametrize("bad", ["../outside.py", "/etc/passwd", "../x/../../y.py", "sub/../../x.py"])
def test_va08_validate_fix_rejects_paths_outside_the_project(tmp_path, bad):
    write(tmp_path, "app.py", "x = 1\n")
    with pytest.raises(mcp_server.ToolError):
        mcp_server.tool_validate_fix({"path": str(tmp_path), "rule_id": "BE013", "file": bad})


def test_va08_explain_strips_only_a_literal_dot_slash():
    from vibeaudit.explain import select
    from vibeaudit.model import Finding

    f = [Finding("BE013", ".hidden/a.py", 3, "t", "high", "m", fingerprint="fp")]
    assert select(f, "./.hidden/a.py:3") == f
    assert select(f, "hidden/a.py:3") == []


def test_va07_verify_reports_checks_and_runs_tests(tmp_path):
    from vibeaudit.fix import Change, Plan, verify_plan
    from vibeaudit.model import Finding

    f = Finding("BE013", "a.py", 1, "t", "high", "m", fingerprint="fp")

    class Res:
        findings = []

    def plan():
        (tmp_path / "a.py").write_bytes(b"old\n")
        p = Plan(tmp_path, [Change("a.py", tmp_path / "a.py", b"old\n", "old\n", "new\n", "\n", False, [f])])
        p.apply()
        return p

    ver = verify_plan(tmp_path, plan(), None, scan_fn=lambda *_: Res())
    assert ver["ok"] and ver["checks"]["tests"].startswith("skipped")
    py = sys.executable.replace("\\", "/")
    ver = verify_plan(tmp_path, plan(), None, scan_fn=lambda *_: Res(), test_cmd=f'"{py}" -c "raise SystemExit(3)"')
    assert not ver["ok"] and ver["checks"]["tests"] == "failed (exit 3)"
    assert (tmp_path / "a.py").read_bytes() == b"old\n"  # rolled back
    ver = verify_plan(tmp_path, plan(), None, scan_fn=lambda *_: Res(), test_cmd=f'"{py}" -c "pass"')
    assert ver["ok"] and ver["checks"]["tests"] == "passed"
