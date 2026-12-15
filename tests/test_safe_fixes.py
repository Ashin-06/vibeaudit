"""What happens after a fix is written: the project-wide before/after check and its three verdicts, rollback, approval
of high-impact fixes and the JSON report; and the three separate confidences on a finding."""
from __future__ import annotations

import importlib.resources
import io
import json
import sys
from pathlib import Path
from typing import Dict

import pytest

from vibeaudit import explain, fix
from vibeaudit.cli import main
from vibeaudit.config import project_options
from vibeaudit.model import Finding, make_evidence
from vibeaudit.report import Result, render_html, render_json, render_sarif
from vibeaudit.scanner import scan

PY = sys.executable.replace("\\", "/")
GET = "import requests\n\n\ndef f(u):\n    return requests.get(u)\n"
TLS = "import requests\n\n\ndef f(u):\n    return requests.get(u, verify=False, timeout=5)\n"


def write(root: Path, files: Dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))


def schema(name: str) -> dict:
    return json.loads(importlib.resources.files("vibeaudit").joinpath("data", name).read_text(encoding="utf-8"))


def run(root: Path, *args: str) -> tuple:
    """(exit code, the JSON report) of one `vibeaudit fix`; every report is checked against its schema."""
    jsonschema = pytest.importorskip("jsonschema")
    out = root.parent / "fix-report.json"
    out.unlink(missing_ok=True)
    rc = main(["fix", str(root), "--report", str(out), *args])
    data = json.loads(out.read_text(encoding="utf-8"))
    jsonschema.validate(data, schema("fix-report.schema.json"))
    return rc, data


# ------------------------------------------------------------------ the three verdicts
def test_a_finding_that_is_merely_gone_is_not_validated(tmp_path):
    write(tmp_path / "p", {"a.py": GET})
    rc, rep = run(tmp_path / "p", "--apply")  # no --verify needed: a written fix is always checked
    assert rc == 0 and rep["outcome"] == "pattern-removed-only"
    assert rep["fixes"][0]["confidences"]["remediation"]["level"] == "low"
    rc, rep = run(tmp_path / "p", "--apply")
    assert rc == 0 and rep["outcome"] == "nothing-to-fix"


def test_passing_tests_alone_do_not_validate_a_fix(tmp_path):
    write(tmp_path / "p", {"a.py": GET})
    rc, rep = run(tmp_path / "p", "--apply", "--test", f'"{PY}" -c "pass"')
    assert rc == 0 and rep["outcome"] == "pattern-removed-only" and "no test shows" in rep["fixes"][0]["reason"]
    assert rep["fixes"][0]["confidences"]["remediation"]["level"] == "medium"


CHECK = "import sys, pathlib\nsys.exit('timeout=' not in pathlib.Path('a.py').read_text())\n"


def test_a_test_that_fails_before_and_passes_after_validates_one_fix_only(tmp_path):
    write(tmp_path / "p", {"a.py": GET, "check.py": CHECK})
    rc, rep = run(tmp_path / "p", "--apply", "--test", f'"{PY}" check.py')
    assert rc == 0 and rep["outcome"] == "validated" and rep["checks"]["tests"] == "passed"
    assert rep["fixes"][0]["confidences"]["remediation"]["level"] == "high"
    write(tmp_path / "q", {"a.py": GET, "b.py": GET, "check.py": CHECK})
    _rc, rep = run(tmp_path / "q", "--apply", "--test", f'"{PY}" check.py')
    assert {f["status"] for f in rep["fixes"]} == {"pattern-removed-only"}  # which of the two did the test see?


def test_a_proved_fix_is_validated_only_when_the_project_tests_pass_too(tmp_path):
    write(tmp_path / "p", {"a.py": GET})
    rc, rep = run(tmp_path / "p", "--prove", "--allow-exec")
    assert rc == 0 and rep["outcome"] == "proposed" and (tmp_path / "p/a.py").read_text() == GET
    assert rep["fixes"][0]["confidences"]["remediation"]["level"] == "medium"
    write(tmp_path / "q", {"a.py": GET})
    assert run(tmp_path / "q", "--prove", "--allow-exec", "--apply")[1]["outcome"] == "pattern-removed-only"
    write(tmp_path / "r", {"a.py": GET})
    assert run(tmp_path / "r", "--prove", "--allow-exec", "--apply", "--test", f'"{PY}" -c "pass"')[1]["outcome"] == "validated"


def planned(root: Path) -> fix.Plan:
    p = fix.plan(str(root), ["REL001"])
    assert p.apply()
    return p


def result(findings, **meta) -> object:
    return type("Res", (), {"findings": findings, "meta": meta})()


def test_a_new_finding_in_another_file_fails_the_fix_and_restores_it(tmp_path):
    write(tmp_path, {"a.py": GET, "b.py": "x = 1\n"})
    ver = fix.verify_plan(tmp_path, planned(tmp_path), None, scan_fn=lambda *_: result([Finding("BE002", "b.py", 1, "new", "high", "x = 1")]))
    assert ver["outcome"] == "failed" and [g["file"] for g in ver["introduced"]] == ["b.py"]
    assert ver["rolled_back_files"] == ["a.py"] and (tmp_path / "a.py").read_text() == GET


def test_another_path_to_the_same_sink_fails_the_fix(tmp_path):
    text = "q = one()\nq = two()\ndb.execute(q)\n"
    write(tmp_path, {"a.py": text})

    def flow(rule: str, source: int) -> Finding:
        f = Finding(rule, "a.py", source, f"from {source}", "high", text.split("\n")[source - 1], cwe="CWE-89",
                    evidence=make_evidence("user", "BE001", "a.py", 3, "db.execute", source_line=source))
        f.compute_fingerprint()
        return f

    first, second = flow("BE001", 1), flow("XX001", 2)
    new = text.replace("one()", "safe()")
    p = fix.Plan(tmp_path, [fix.Change("a.py", tmp_path / "a.py", text.encode(), text, new, "\n", False, [first])], before=[first, second])
    assert p.apply()
    ver = fix.verify_plan(tmp_path, p, None, scan_fn=lambda *_: result([flow("XX001", 2)]))
    assert ver["outcome"] == "failed" and [x["line"] for x in ver["results"][0]["open_paths"]] == [2]
    assert (tmp_path / "a.py").read_text() == text


def test_a_file_the_rescan_could_not_read_is_not_a_clean_file(tmp_path):
    write(tmp_path, {"a.py": GET})
    cov = {"unknown_surface": {"files": [{"file": "a.py", "reason": "parse_error"}]}}
    ver = fix.verify_plan(tmp_path, planned(tmp_path), None, scan_fn=lambda *_: result([], coverage=cov))
    assert ver["outcome"] == "failed" and "could not analyze" in ver["results"][0]["reason"]


def test_a_check_that_crashes_leaves_no_unchecked_fix(tmp_path):
    write(tmp_path, {"a.py": GET})

    def stop(*_a):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        fix.verify_plan(tmp_path, planned(tmp_path), None, scan_fn=stop)
    assert (tmp_path / "a.py").read_text() == GET


SSRF = ("import requests\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/p')\ndef p():\n"
        "    r = requests.get(request.args['u'])\n    return r.text\n")


@pytest.mark.parametrize("hidden", [False, True])
def test_another_finding_on_the_rewritten_line_is_not_new(tmp_path, hidden):
    root = tmp_path / "p"
    write(root, {"a.py": SSRF})
    before = scan(str(root), project_options(str(root), offline=True, external="none"))
    assert {f.rule_id for f in before.findings if f.line == 9} >= {"REL001", "BE005"}
    if hidden:  # known and accepted: in the baseline, so the plan never sees it
        before.findings = [f for f in before.findings if f.rule_id != "REL001"]
        write(root, {"base.json": render_json(before), ".vibeaudit.toml": 'baseline = "base.json"\n'})
    rc, rep = run(root, "--apply", "--rule", "REL001")
    assert rc == 0 and rep["comparison"]["introduced"] == [] and "timeout=10" in (root / "a.py").read_text()


def test_the_timeout_goes_to_the_request_and_not_to_what_is_chained_on_it(tmp_path):
    write(tmp_path, {"a.py": "import requests\n\n\ndef f(u):\n    return requests.get(u).json().get('name')\n",
                     "b.py": "import requests\n\n\ndef f(u):\n    return requests.get(u, timeout=3).json().get('name')\n"})
    p = fix.plan(str(tmp_path), ["REL001"])
    assert [c.file for c in p.changes] == ["a.py"]
    assert "requests.get(u, timeout=10).json().get('name')" in p.changes[0].after


# ------------------------------------------------------------------ approval and consent
def test_a_high_impact_fix_needs_approval_and_holds_back_nothing_else(tmp_path, capsys):
    root = tmp_path / "p"
    write(root, {"a.py": TLS + "\n\ndef g(u):\n    return requests.get(u)\n"})
    rc, rep = run(root, "--apply")
    text = (root / "a.py").read_text()
    assert rc == 0 and "verify=False" in text and "requests.get(u, timeout=10)" in text
    assert [f["reason"] for f in rep["not_fixed"] if f["rule_id"] == "BE013"][0].startswith("high impact (TLS verification)")
    assert main(["fix", str(root), "--apply", "--approve", "BE031"]) == 2  # a typo approves nothing
    rc, rep = run(root, "--apply", "--approve", "be013")
    assert rc == 0 and "verify=True" in (root / "a.py").read_text() and rep["fixes"][0]["high_impact"] == "TLS verification"


@pytest.mark.parametrize("answer, kept", [("y\n", True), ("\n", False)])
def test_at_a_terminal_vibeaudit_asks_and_shows_the_change(tmp_path, monkeypatch, capsys, answer, kept):
    write(tmp_path, {"a.py": TLS})
    stdin = io.StringIO(answer)
    stdin.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.setattr(sys, "stdin", stdin)
    assert main(["fix", str(tmp_path), "--apply"]) == 0
    err = capsys.readouterr().err
    assert "+    return requests.get(u, verify=True, timeout=5)" in err and "BE013 changes TLS verification at a.py:5" in err
    assert ("verify=True" in (tmp_path / "a.py").read_text()) is kept


def test_the_projects_own_tsc_needs_consent(tmp_path, monkeypatch):
    write(tmp_path, {"tsconfig.json": "{}", "node_modules/.bin/tsc": "boom", "node_modules/.bin/tsc.cmd": "boom"})
    monkeypatch.setattr("shutil.which", lambda _n: None)
    monkeypatch.setattr("subprocess.run", lambda *_a, **_k: pytest.fail("project code ran without consent"))
    status, errors = fix.typecheck(tmp_path, allow_exec=False)
    assert errors is None and "--allow-exec" in status


def test_no_verify_writes_and_says_so(tmp_path):
    write(tmp_path / "p", {"a.py": GET})
    rc, rep = run(tmp_path / "p", "--apply", "--no-verify")
    assert rc == 0 and rep["outcome"] == "unverified" and rep["comparison"] is None
    assert main(["fix", str(tmp_path / "p"), "--no-verify"]) == 2
    assert main(["fix", str(tmp_path / "p"), "--apply", "--no-verify", "--test", "x"]) == 2


def test_a_failed_run_reports_the_rollback_and_exits_1(tmp_path):
    write(tmp_path / "p", {"a.py": GET})
    rc, rep = run(tmp_path / "p", "--apply", "--test", f'"{PY}" -c "raise SystemExit(3)"')
    assert rc == 1 and rep["outcome"] == "failed" and rep["rolled_back"] and rep["files"][0]["rolled_back"]
    assert rep["checks"]["tests"] == "failed (exit 3)" and (tmp_path / "p/a.py").read_text() == GET


def test_the_report_can_go_to_stdout(tmp_path, capsys):
    write(tmp_path, {"a.py": GET})
    assert main(["fix", str(tmp_path), "--report", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "proposed"


# ------------------------------------------------------------------ three confidences
def levels(f: Finding) -> tuple:
    return tuple(f.confidences[k]["level"] for k in ("detection", "exploitability", "remediation"))


def test_each_confidence_comes_from_its_own_evidence():
    def f(**kw) -> Finding:
        return Finding("BE001", "a.py", 3, "m", "high", "x", **kw)

    flow = make_evidence("user", "BE001", "a.py", 3, "db.execute", source_line=1)
    assert levels(f()) == ("high", "unknown", "unknown")
    assert levels(f(source="bandit")) == ("unknown", "unknown", "unknown")
    assert levels(f(confidence="low", reachable="external", evidence=flow)) == ("low", "medium", "unknown")
    assert levels(f(reachable="internal")) == ("high", "low", "unknown")
    assert levels(f(confidence="low", confirmed="it ran")) == ("high", "high", "unknown")
    assert levels(f(verification={"status": "dynamically_refuted"}, reachable="external")) == ("high", "low", "unknown")
    assert levels(f(dependency_reachability="unreachable")) == ("high", "low", "unknown")
    assert levels(f(secret_validity="active")) == ("high", "high", "unknown")
    assert levels(f(secret_validity="inactive")) == ("high", "low", "unknown")
    assert levels(f(fix_validation={"status": "failed", "reason": "r"})) == ("high", "unknown", "low")


def test_every_output_carries_the_three_confidences(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    write(tmp_path, {"a.py": SSRF})
    res = scan(str(tmp_path), project_options(str(tmp_path), offline=True, external="none"))
    data = json.loads(render_json(res))
    jsonschema.validate(data, schema("report.schema.json"))
    ssrf = next(f for f in data["findings"] if f["rule_id"] == "BE005")
    assert ssrf["confidence"] == "high"  # the old field stays
    assert ssrf["confidences"]["exploitability"]["level"] == "medium" and ssrf["confidences"]["remediation"]["level"] == "unknown"
    sarif = json.loads(render_sarif(res))["runs"][0]["results"]
    assert all(set(r["properties"]["confidences"]) == {"detection", "exploitability", "remediation"} for r in sarif)
    html = render_html(Result(res.root, res.findings, res.meta, res.routes))
    assert "Exploitability confidence: <b>medium</b>" in html and "Remediation confidence: <b>unknown</b>" in html
    text = explain.render(explain.explain(next(f for f in res.findings if f.rule_id == "BE005"), SSRF))
    assert "Detection confidence: high" in text and "Remediation confidence: unknown (no fix was checked)" in text
