"""`vibeaudit compare`, `test-rule`, `validate` and `policy check`."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibeaudit import plugins, policy
from vibeaudit.cli import main
from vibeaudit.compare import edited_places, match
from vibeaudit.model import Finding

GET = "import requests\n\n\ndef f(u):\n    return requests.get(u)\n"


def out_json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def report(root: Path, dest: Path) -> str:
    assert main(["scan", str(root), "--offline", "--external", "none", "--fail-on", "none", "-q", "--report", f"json:{dest}"]) == 0
    return str(dest)


# ------------------------------------------------------------------ compare
def test_compare_tells_moved_from_new_and_fixed(tmp_path, capsys):
    app = tmp_path / "app"
    app.mkdir()
    (app / "a.py").write_text(GET)
    (app / "b.py").write_text("import requests\nrequests.post('https://a.example.com/x', json={})\n")
    (app / "c.py").write_text("import requests\nrequests.delete('https://a.example.com/y')\n")
    a = report(app, tmp_path / "a.json")
    (app / "a.py").write_text("# moved down\n\n" + GET)
    (app / "b.py").rename(app / "renamed.py")
    (app / "c.py").write_text("import requests\nrequests.put('https://a.example.com/z')\n")
    b = report(app, tmp_path / "b.json")
    capsys.readouterr()
    assert main(["compare", a, b, "--format", "json"]) == 0
    d = out_json(capsys)
    rel = {k: sorted((f["file"], f["line"]) for f in v if f["rule_id"] == "REL001") for k, v in d.items() if k != "summary"}
    assert rel == {"new": [("c.py", 2)], "fixed": [("c.py", 2)], "moved": [("a.py", 7), ("renamed.py", 2)], "unchanged": []}
    assert next(f for f in d["moved"] if f["file"] == "a.py" and f["rule_id"] == "REL001")["from"] == {"file": "a.py", "line": 5}
    assert main(["compare", a, a, "--format", "json"]) == 0
    same = out_json(capsys)["summary"]
    assert same["unchanged"] > 0 and same["new"] == same["fixed"] == same["moved"] == 0
    assert main(["compare", a, b]) == 0
    assert "(was a.py:5)" in capsys.readouterr().out


def test_compare_refuses_what_is_not_a_report(tmp_path, capsys):
    (tmp_path / "x.json").write_text('{"findings": 3}')
    assert main(["compare", str(tmp_path / "x.json"), str(tmp_path / "x.json")]) == 2
    assert main(["compare", str(tmp_path / "none.json"), str(tmp_path / "x.json")]) == 2
    assert "not a vibeaudit JSON report" in capsys.readouterr().err


def test_identical_lines_are_matched_one_to_one_and_by_place():
    two = [Finding("REL001", "a.py", n, "m", snippet="get(u)") for n in (1, 5)]
    pairs, gone, new = match(two, [Finding("REL001", "a.py", 5, "m", snippet="get(u)")])
    assert [(a.line, b.line) for a, b in pairs] == [(5, 5)] and [f.line for f in gone] == [1] and not new
    where = edited_places({"a.py": ("a\nb\nc\n", "a\nB1\nB2\nc\n")})
    at = lambda line, later: where(Finding("R", "a.py", line, ""), later)  # noqa: E731
    assert at(1, False) == at(1, True) and at(3, False) == at(4, True) and at(2, False) == at(2, True) == at(3, True)


# ------------------------------------------------------------------ test-rule
PLUGIN = '''from vibeaudit import file_rule

@file_rule("ORGTMP1", "print in production", severity="low", why="Logs get lost.", fix="Use the logger.", cwe="CWE-778")
def no_print(sf):
    for n, line in enumerate(sf.lines, 1):
        if line.strip().startswith("print("):
            yield n, "Use the logger."
'''


@pytest.fixture
def plugin(tmp_path):
    (tmp_path / "org.py").write_text(PLUGIN)
    yield str(tmp_path / "org.py")
    plugins.unregister("ORGTMP1")


def test_test_rule_reports_whether_a_rule_fires(tmp_path, capsys, plugin):
    (tmp_path / "bad.py").write_text(GET + "print(1)\n")
    (tmp_path / "good.py").write_text("x = 1\n")
    bad, good = str(tmp_path / "bad.py"), str(tmp_path / "good.py")
    assert main(["test-rule", "rel001", bad, "--format", "json"]) == 0
    d = out_json(capsys)
    assert d["fires"] and [f["line"] for f in d["findings"]] == [5]
    assert main(["test-rule", "REL001", good]) == 1 and main(["test-rule", "REL001", good, "--expect-silent"]) == 0
    assert main(["test-rule", "REL001", bad, "--expect-silent"]) == 1
    assert main(["test-rule", "ORGTMP1", bad]) == 2  # the plugin was not named
    assert main(["test-rule", "ORGTMP1", bad, "--plugin", plugin]) == 0
    assert main(["test-rule", "NOPE1", bad]) == 2 and main(["test-rule", "REL001", str(tmp_path / "none.py")]) == 2


def test_test_rule_says_why_a_rule_stayed_silent(tmp_path, capsys):
    (tmp_path / "hidden.py").write_text(GET.replace("get(u)", "get(u)  # vibeaudit: ignore[REL001] -- demo"))
    assert main(["test-rule", "REL001", str(tmp_path / "hidden.py")]) == 1
    assert "inline ignore comment hides it at hidden.py:5" in capsys.readouterr().out


def test_a_rule_that_crashes_is_an_error_and_not_a_silent_rule(tmp_path, capsys):
    (tmp_path / "boom.py").write_text("from vibeaudit import file_rule\n\n@file_rule('ORGTMP2', 'boom')\ndef boom(sf):\n    raise RuntimeError('x')\n")
    (tmp_path / "a.py").write_text("x = 1\n")
    try:
        assert main(["test-rule", "ORGTMP2", str(tmp_path / "a.py"), "--plugin", str(tmp_path / "boom.py"), "--expect-silent"]) == 2
    finally:
        plugins.unregister("ORGTMP2")


# ------------------------------------------------------------------ validate
def test_validate_accepts_a_sound_setup_and_the_built_in_rules(tmp_path, capsys, plugin):
    (tmp_path / ".vibeaudit.toml").write_text('disable = ["QA002", "ui"]\n')
    (tmp_path / policy.FILE).write_text("min_coverage = 90\n")
    assert main(["validate", str(tmp_path), "--plugin", plugin, "--format", "json"]) == 0
    d = out_json(capsys)
    assert d["ok"] and not d["errors"] and not d["warnings"] and any("ORGTMP1" in c for c in d["checked"])


@pytest.mark.parametrize("files, message", [
    ({".vibeaudit.toml": "fail-onn = 'high'\n"}, "unknown setting `fail-onn`"),
    ({".vibeaudit.toml": 'disable = ["QA9999"]\n'}, "unknown rule or category: QA9999"),
    ({".vibeaudit.toml": 'baseline = "gone.json"\n'}, "is missing or not a JSON report"),
    ({policy.FILE: "min_coverage = 400\n"}, "a number from 0 to 100"),
])
def test_validate_names_what_is_wrong(tmp_path, capsys, files, message):
    for rel, text in files.items():
        (tmp_path / rel).write_text(text)
    assert main(["validate", str(tmp_path)]) == 1
    assert message in capsys.readouterr().out


def test_validate_checks_plugins_and_their_metadata(tmp_path, capsys):
    (tmp_path / "bad.py").write_text("from vibeaudit import file_rule\n\n@file_rule('ORGTMP3', 'thin', cwe='89')\ndef thin(sf):\n    return []\n")
    (tmp_path / "broken.py").write_text("import not_there_xyz\n")
    try:
        assert main(["validate", str(tmp_path), "--plugin", str(tmp_path / "bad.py"), "--plugin", str(tmp_path / "broken.py")]) == 1
    finally:
        plugins.unregister("ORGTMP3")
    out = capsys.readouterr().out
    assert "cwe '89' does not look like CWE-89" in out and "ModuleNotFoundError" in out and "ORGTMP3: no `fix`" in out


# ------------------------------------------------------------------ policy check
def test_policy_check_gates_a_project_and_a_report(tmp_path, capsys):
    app = tmp_path / "app"
    app.mkdir()
    (app / "a.py").write_text(GET.replace("get(u)", "get(u, verify=False, timeout=5)"))
    (app / "native.c").write_text("int main(void) { return 0; }\n")  # no analyzer reads C
    (app / policy.FILE).write_text('allowed_severities = ["low", "info"]\nrequired_rules = ["BE013", "auth"]\nmin_coverage = 90\n')
    (app / ".vibeaudit.toml").write_text('disable = ["auth"]\nexternal = "none"\n')
    assert main(["policy", "check", str(app), "--offline", "--format", "json"]) == 1
    d = out_json(capsys)
    assert {v["policy"] for v in d["violations"]} == {"allowed_severities", "required_rules", "min_coverage"}
    assert any(v.get("rule_id") == "BE013" for v in d["violations"])
    rep = report(app, tmp_path / "r.json")
    (tmp_path / "ok.toml").write_text('allowed_severities = ["critical", "high", "medium", "low", "info"]\nrequired_rules = ["BE013"]\nmin_coverage = 10\n')
    assert main(["policy", "check", rep, "--policy", str(tmp_path / "ok.toml")]) == 0
    assert main(["policy", "check", rep, "--policy", str(app / policy.FILE)]) == 1


@pytest.mark.parametrize("text", ["", "colour = 1\n", 'required_rules = ["NOPE1"]\n', 'allowed_severities = "low"\n', "min_coverage = true\n", "= broken"])
def test_a_policy_that_cannot_be_read_never_passes(tmp_path, text):
    (tmp_path / policy.FILE).write_text(text)
    assert main(["policy", "check", str(tmp_path), "--offline"]) == 2


def test_a_missing_policy_or_an_empty_project_never_passes(tmp_path):
    assert main(["policy", "check", str(tmp_path), "--offline"]) == 2
    (tmp_path / "p.toml").write_text("min_coverage = 1\n")
    (tmp_path / "empty").mkdir()
    assert main(["policy", "check", str(tmp_path / "empty"), "--policy", str(tmp_path / "p.toml"), "--offline"]) == 1
