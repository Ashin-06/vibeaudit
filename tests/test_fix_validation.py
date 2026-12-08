"""JS/TS fix validation: a tree-sitter parse of the whole fixed file, brackets only as a named fallback, and
`tsc --noEmit` during --verify, failing only on errors the fix introduced."""
from __future__ import annotations

import os
import sys

import pytest

from vibeaudit import fix, parse
from vibeaudit.fix import Change, Plan, verify_plan

needs_ts = pytest.mark.skipif(parse.parser("ts") is None, reason="tree-sitter (vibeaudit[parse]) is not installed")


@needs_ts
def test_tree_sitter_catches_what_brackets_miss():
    before = "const a: number = f(1);\n"
    after = "const a: number = f(1,, timeout: 10);\n"  # balanced, but not TypeScript
    assert fix.parses("js", after)
    ok, check = fix.js_check("a.ts", before, after, [])
    assert not ok and check.startswith("tree-sitter")
    ok, check = fix.js_check("a.tsx", "const x = <div/>;\n", "const x = <div a={1}/>;\n", [])
    assert ok and "(tsx)" in check


def test_bracket_fallback_is_named(monkeypatch):
    monkeypatch.setattr(parse, "parser", lambda lang: None)
    ok, check = fix.js_check("a.js", "f(1);\n", "f(1, {timeout: 1});\n", [])
    assert ok and check == "balanced brackets only (tree-sitter is not installed: pip install vibeaudit[parse])"


def test_typecheck_skip_reasons(tmp_path, monkeypatch):
    assert fix.typecheck(tmp_path) == ("skipped (no tsconfig.json at the project root)", None)
    (tmp_path / "tsconfig.json").write_text("{}")
    monkeypatch.setattr("shutil.which", lambda _n: None)
    assert fix.typecheck(tmp_path)[0].startswith("skipped (tsc not found")


def fake_tsc(root, errors):
    """A project-local tsc that prints `errors` and exits 2 when there are any."""
    bin_dir = root / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    script = root / "fake_tsc.py"
    script.write_text("import sys\n" + "".join(f"print({e!r})\n" for e in errors) + f"sys.exit({2 if errors else 0})\n")
    if os.name == "nt":
        (bin_dir / "tsc.cmd").write_text(f'@"{sys.executable}" "{script}"\r\n@exit /b %ERRORLEVEL%\r\n')
    else:
        p = bin_dir / "tsc"
        p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}"\n')
        p.chmod(0o755)
    (root / "tsconfig.json").write_text("{}")


def applied(root):
    path = root / "a.ts"
    path.write_bytes(b"f(1, {timeout: 10});\n")
    c = Change("a.ts", path, b"f(1);\n", "f(1);\n", "f(1, {timeout: 10});\n", "\n", False, [], "tree-sitter parse of the whole file (ts)")
    p = Plan(root, [c])
    p.written = [c]
    return p


class Res:
    findings: list = []


def test_tsc_failure_rolls_back_only_for_new_errors(tmp_path):
    err = "a.ts(1,1): error TS2554: Expected 1 arguments, but got 2."
    fake_tsc(tmp_path, [err])
    p = applied(tmp_path)
    ver = verify_plan(tmp_path, p, None, scan_fn=lambda *_: Res())
    assert not ver["ok"] and ver["checks"]["type check"] == "tsc --noEmit failed (1 new errors)"
    assert (tmp_path / "a.ts").read_bytes() == b"f(1);\n"  # rolled back
    assert "a.ts: tree-sitter parse" in ver["checks"]["parse"]

    p = applied(tmp_path)
    p._tsc_before = {(os.path.normcase("a.ts"), "TS2554", "Expected 1 arguments, but got 2."): 1}  # type: ignore[attr-defined]
    ver = verify_plan(tmp_path, p, None, scan_fn=lambda *_: Res())
    assert ver["ok"] and "no new errors" in ver["checks"]["type check"]
