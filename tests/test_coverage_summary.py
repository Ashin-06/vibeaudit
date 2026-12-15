"""One coverage summary in every report, and no report that calls an incomplete scan clean."""
from __future__ import annotations

import importlib.resources
import json
import subprocess

import pytest

from vibeaudit import cli, monorepo
from vibeaudit.report import RENDERERS, render_badge, render_json, render_junit, render_sarif, render_text
from vibeaudit.scanner import Options, scan

HUMAN = ("text", "md", "html", "prompt")


def opts(**kw) -> Options:
    return Options(**{"offline": True, "external": "none", "cache": False, "disabled": {"quality"}, **kw})  # type: ignore[arg-type]


def summary(res):
    return res.meta["coverage"]["summary"]


def test_a_complete_scan(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    res = scan(str(tmp_path), opts())
    s = summary(res)
    assert s["complete"] and s["percent_analyzed"] == 100 and s["headline"] == "Complete scan: 1 of 1 source file analyzed (100%)"
    assert not res.findings
    for fmt in ("text", "md", "html"):
        out = RENDERERS[fmt](res)
        assert "Complete scan: 1 of 1" in out and "No findings." in out and "INCOMPLETE" not in out, fmt


def gap(root, kind: str) -> Options:
    """Make one kind of gap in an otherwise clean project."""
    if kind == "unsupported":
        (root / "native.c").write_text("int main(void) { return 0; }\n")
    elif kind == "parser":
        (root / "broken.py").write_text("def f(:\n")
    elif kind == "manifest":
        (root / "package.json").write_text('{"dependencies": {')
    elif kind == "too_large":
        (root / "big.py").write_text("y = '" + "a" * 5000 + "'\n")
        return opts(max_file_bytes=1000)
    elif kind == "nul":
        (root / "odd.js").write_bytes(b"// \0\nrequire('child_process').exec(process.argv[2]);\n")
    elif kind == "timeout":
        return opts(scan_timeout=1e-9)
    elif kind == "route":
        (root / "server.js").write_text("const express = require('express');\nconst app = express();\n"
                                        "const { show } = require('./generated/handlers');\napp.get('/x', show);\n")
    return opts()


@pytest.mark.parametrize("kind,field", [
    ("unsupported", "unsupported_files"), ("parser", "parser_failures"), ("manifest", "parser_failures"),
    ("too_large", "unreadable_files"), ("nul", "unreadable_files"), ("timeout", None), ("route", "routes_not_analyzed")])
def test_no_report_calls_an_incomplete_scan_clean(tmp_path, kind, field):
    (tmp_path / "a.py").write_text("x = 1\n")
    res = scan(str(tmp_path), gap(tmp_path, kind))
    res.findings = []  # the worst case: nothing found, and part of the code never looked at
    s = summary(res)
    assert not s["complete"] and s["headline"].startswith("INCOMPLETE SCAN: ")
    assert field is None or s[field] == 1
    if kind not in ("manifest", "route"):  # every file was read there, the gap is elsewhere
        assert s["percent_analyzed"] < 100
    for fmt in HUMAN:
        out = RENDERERS[fmt](res)
        assert s["headline"].split(";")[0] in out and "No findings." not in out and "found no issues in this repository" not in out, fmt
    run = json.loads(render_sarif(res))["runs"][0]
    assert run["properties"]["coverage"]["summary"] == s
    assert run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"] == s["headline"]
    assert "partial" in render_badge(res) and "#2e7d32" not in render_badge(res)
    assert 'name="no findings"' not in render_junit(res) and "INCOMPLETE SCAN" in render_junit(res)


def test_counts_and_percent_are_rounded_down(tmp_path):
    for i in range(1999):
        (tmp_path / f"m{i}.sh").write_text("")
    (tmp_path / "a.py").write_text("x = 1\n")
    s = summary(scan(str(tmp_path), opts()))
    assert s["source_files"] == 2000 and s["unsupported_types"] == {".sh": 1999} and s["percent_analyzed"] == 0


def test_deliberate_exclusions_are_shown_but_are_not_gaps(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "skip.py").write_text("x = 1\n")
    (tmp_path / "app.min.js").write_text("var a=1;" * 2000)
    (tmp_path / "vendor" / "lib").mkdir(parents=True)
    (tmp_path / "vendor" / "lib" / "x.py").write_text("x = 1\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "y.py").write_text("x = 1\n")
    for where in (tmp_path / "sub", tmp_path):  # `sub` is a repository of its own inside the project
        subprocess.run(["git", "init", "-q", str(where)], check=True)
    res = scan(str(tmp_path), opts(excludes=["skip.py"]))
    s = summary(res)
    assert (s["generated_files"], s["excluded_files"], s["complete"]) == (1, 1, True)
    assert s["excluded_folders"] == ["sub", "vendor"]
    text = render_text(res, False)
    assert "Left out on purpose: 1 generated or minified file" in text and "(sub, vendor)" in text


def test_a_failed_external_tool_is_a_gap(tmp_path, monkeypatch):
    from vibeaudit import external

    (tmp_path / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(external, "available", lambda tool: True)
    monkeypatch.setattr(external, "run_tool", lambda *a: None)
    res = scan(str(tmp_path), opts(external="bandit"))
    assert res.meta["coverage"]["overall_status"] == "partial" and not summary(res)["complete"]


def test_monorepo_reports_the_gaps_of_every_package(tmp_path):
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "package.json").write_text('{"name": "x"}')
        (tmp_path / name / "a.js").write_text("export const x = 1;\n")
    (tmp_path / "two" / "big.js").write_text("export const y = '" + "ab " * 2000 + "';\n")
    res = monorepo.scan(str(tmp_path), opts(max_file_bytes=1000))
    s = summary(res)
    assert s["source_files"] == 3 and s["source_files_analyzed"] == 2 and not s["complete"]
    assert res.meta["coverage"]["overall_status"] == res.meta["verification"]["coverage_status"] == "partial"


def test_the_json_report_matches_the_shipped_schema(tmp_path, capsys):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(importlib.resources.files("vibeaudit").joinpath("data", "report.schema.json").read_text(encoding="utf-8"))
    (tmp_path / "a.py").write_text("import subprocess\nfrom flask import request\nsubprocess.run(request.args['c'], shell=True)\n")
    for kind in ("none", "unsupported", "parser", "nul", "route"):
        res = scan(str(tmp_path), gap(tmp_path, kind))
        jsonschema.validate(json.loads(render_json(res)), schema)
    empty = tmp_path / "empty"
    empty.mkdir()
    jsonschema.validate(json.loads(render_json(scan(str(empty), opts()))), schema)
    cli.main(["scan", str(tmp_path), "--offline", "--external", "none", "--report", "json:-", "--quiet"])
    jsonschema.validate(json.loads(capsys.readouterr().out), schema)
