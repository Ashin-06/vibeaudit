"""The first five minutes: what a terminal scan ends with, and errors that say what to do next."""
import re
import sys
from pathlib import Path

import pytest

from vibeaudit import cli
from vibeaudit.report import RENDERERS

ROOT = Path(__file__).resolve().parent.parent
SCAN = ["--offline", "--external", "none", "--no-color"]
VULN = "from flask import Flask, request\nimport os\napp = Flask(__name__)\n\n@app.post('/run')\ndef run():\n    os.system(request.args['c'])\n    return ''\n"


def _scan(capsys, *args):
    rc = cli.main(["scan", *args, *SCAN])
    got = capsys.readouterr()
    return rc, got.out, got.err


def test_scan_ends_with_what_matters_what_was_not_covered_and_one_command(tmp_path, capsys):
    (tmp_path / "app.py").write_text(VULN + "\nif __name__ == '__main__':\n    app.run(debug=True)\n")
    (tmp_path / "query.zig").write_text("const std = @import(\"std\");\n")
    rc, out, err = _scan(capsys, str(tmp_path))
    assert rc == 1 and "exit code 1: findings at or above high" in err
    matters, _, rest = out.partition("What matters most\n")[2].partition("Not covered\n")
    assert matters.splitlines()[0] == "  [CRITICAL] BE002 app.py:7 - Command injection"
    assert "registry and OSV were not contacted" in rest and "A pass is not a certification" in rest
    commands = re.findall(r"^  (vibeaudit .*)$", rest, re.M)
    assert commands == [f"vibeaudit explain app.py:7:BE002 --path {tmp_path}"] and rest.rstrip().endswith(commands[0])
    # below high, a finding is one title and one location; its reason is one `explain` away
    medium = out.partition("[MEDIUM] BE011")[2].splitlines()
    assert medium[1].startswith("  app.py:") and "Why:" not in medium[2]


def test_why_and_fix_are_printed_once_per_rule_but_every_finding_is_listed(tmp_path, capsys):
    (tmp_path / "app.py").write_text(VULN + VULN.split("\n\n")[1].replace("/run", "/x").replace("run()", "x()"))
    _rc, out, _err = _scan(capsys, str(tmp_path))
    details = out.partition("Summary\n")[0]
    assert details.count("BE002 Command injection") == 2 and details.count("gives") + details.count("Avoid the shell") == 1
    # a text report written to a file keeps every detail
    cli.main(["scan", str(tmp_path), *SCAN, "-q", "--report", f"txt:{tmp_path / 'r.txt'}"])
    assert (tmp_path / "r.txt").read_text(encoding="utf-8").count("Avoid the shell") == 2


def test_next_command_for_clean_and_empty_projects(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert "\n  vibeaudit scan path/to/your/project\n" in _scan(capsys, ".")[1]
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    rc, out, err = _scan(capsys, ".")
    assert rc == 0 and out.endswith("\n  vibeaudit init\n") and "What matters most" not in out and "exit code" not in err
    monkeypatch.setenv("VIBEAUDIT_COMMAND", "npx @ashin06/vibeaudit")
    (tmp_path / ".vibeaudit.toml").write_text('fail-on = "high"\n')
    assert _scan(capsys, ".")[1].endswith("\n  npx @ashin06/vibeaudit routes\n")


def test_init_does_not_create_files_that_vibeaudit_itself_reports(tmp_path, capsys):
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    for ci in ("github", "gitlab", "circleci"):
        assert cli.main(["init", str(tmp_path), "--ci", ci, "--force", "--mcp", "--agent-hooks"]) == 0
        out = capsys.readouterr().out
        assert "total: 0" in out and "pre-commit install" in out, out


@pytest.mark.parametrize("args, hint", [
    (["scan", "no-such-folder"], "vibeaudit scan ."),
    (["scan", ".", "--no-such-flag"], "see `vibeaudit scan --help`"),
    (["scan", ".", "--staged"], "need a git repository"),
    (["mcp-diff"], "vibeaudit mcp-pin --config"),
    (["explain", "BE999"], "vibeaudit rules"),
])
def test_errors_say_what_to_do_next(args, hint, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    try:
        rc = cli.main(args)
    except SystemExit as e:
        rc = e.code
    assert rc == (1 if args[0] == "explain" else 2) and hint in capsys.readouterr().err


def test_every_command_vibeaudit_names_exists():
    known = set(cli.build_parser()._subparsers._group_actions[0].choices)  # type: ignore[union-attr]
    files = [*(ROOT / "src/vibeaudit").glob("*.py"), *ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md"), ROOT / "npm/README.md"]
    for path in files:
        if path.name != "CHANGELOG.md":
            named = set(re.findall(r"`(?:vibeaudit|npx @ashin06/vibeaudit|uvx vibeaudit) ([a-z][a-z-]+)", path.read_text(encoding="utf-8")))
            assert named <= known, f"{path.name} names commands that do not exist: {sorted(named - known)}"


def test_the_install_smoke_test_covers_every_report_format():
    sys.path.insert(0, str(ROOT / "tools"))
    import smoke_install

    tested = {f.partition(":")[0] for f in smoke_install.FORMATS}
    offered = {f.partition(":")[0] for f in RENDERERS} - {"markdown", "text", "word"}  # aliases
    assert tested == offered
