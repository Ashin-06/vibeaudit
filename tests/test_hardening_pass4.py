"""Pass 4 top-class hardening regression tests (plain ASCII)."""
from __future__ import annotations

import os
import stat
import subprocess

import pytest

from vibeaudit import aibom, cli, explain, external, impact, mcppin, mcptest, sbom
from vibeaudit.report import Result


def test_cli_write_output_and_feedback_list_ansi(tmp_path, monkeypatch, capsys):
    dest = tmp_path / "out.txt"
    cli._write_output(str(dest), "hello\r\nworld\n")
    assert dest.read_bytes() == b"hello\nworld\n"

    dest_b = tmp_path / "out.bin"
    cli._write_output(str(dest_b), b"\x00\x01\x02")
    assert dest_b.read_bytes() == b"\x00\x01\x02"

    monkeypatch.setattr(
        cli,
        "write_atomic",
        lambda *_a, **_kw: False,
    )
    with pytest.raises(OSError, match="cannot write"):
        cli._write_output(str(dest), "fail")
    monkeypatch.undo()

    fb_dir = tmp_path / ".vibeaudit"
    fb_dir.mkdir()
    (fb_dir / "feedback.json").write_text(
        '[{"verdict":"fp","rule":"BE\x1b[31m01","file":"a\x1b]0;x\x07.py","line":1,"note":"bad\x1b[2Jnote"}]',
        encoding="utf-8",
    )
    assert cli.main(["feedback", "list", "--path", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out


def test_sbom_write_atomic_and_diff_text_ansi(tmp_path):
    dest = tmp_path / "sbom.json"
    sbom.write(str(dest), "{}\n")
    assert dest.read_text(encoding="utf-8") == "{}\n"

    txt = sbom.diff_text({
        "added": [{"package": "pkg\x1b[31m", "versions": ["1.0\x07"]}],
        "removed": [],
        "changed": [],
        "licences": [{"package": "lic\x1b[31m", "old": ["MIT"], "new": ["GPL\x1b[32m"]}],
        "vulnerabilities_compared": True,
        "new_vulnerabilities": [{"id": "CVE\x1b[31m-1", "package": "pkg\x1b[31m"}],
        "fixed_vulnerabilities": [],
    })
    assert "\x1b" not in txt
    assert "\x07" not in txt


def test_mcptest_rejects_nonfinite_timeout():
    import argparse

    ns = argparse.Namespace(
        config=None, server=None, target="python -V", args=[], env=[], tool=[],
        allow_writes=False, expect_host=[], timeout=float("nan"), allow_exec=True,
        format="json", output="-",
    )
    assert mcptest.cli(ns) == 2
    ns.timeout = -1.0
    assert mcptest.cli(ns) == 2


def test_mcppin_image_digest_and_sha_guards(tmp_path, monkeypatch):
    def forbid_run(*_a, **_kw):
        raise AssertionError("subprocess must not run on invalid image")

    monkeypatch.setattr(subprocess, "run", forbid_run)
    assert mcppin._image_digest("docker", "-f") == ""
    assert mcppin._image_digest("docker", "bad\nimage") == ""
    assert mcppin._image_digest("docker", "") == ""

    f = tmp_path / "entry.py"
    f.write_text("x = 1\n", encoding="utf-8")
    real_fstat = os.fstat

    class FakeStat:
        def __init__(self, real):
            self.st_mode = stat.S_IFIFO | 0o600
            self.st_size = real.st_size

    monkeypatch.setattr(os, "fstat", lambda fd: FakeStat(real_fstat(fd)))
    with pytest.raises(OSError, match="not a regular file"):
        mcppin._sha(str(f))


def test_impact_rejects_bad_refs(tmp_path):
    with pytest.raises(impact.DiffError, match="not a git revision"):
        impact.extract(tmp_path, "main\n--bad", tmp_path / "out")
    with pytest.raises(impact.DiffError, match="not a git revision"):
        impact.changed_files(tmp_path, "--output=evil")
    with pytest.raises(impact.DiffError, match="not a git revision"):
        impact.changed_files(tmp_path, "HEAD\x00bad")


def test_explain_bounds_and_ansi_sanitization():
    assert explain._javascript("const x = 1;\n", 0) == []
    assert explain._javascript("const x = 1;\n", 9999) == []
    assert explain._polyglot("var x = 1;\n", 0, explain.POLY_SOURCES["go"]) == []
    assert explain._polyglot("var x = 1;\n", 9999, explain.POLY_SOURCES["go"]) == []

    rendered = explain.render({
        "rule_id": "BE001",
        "severity": "high",
        "confidence": "high",
        "context": "production",
        "file": "a\x1b[31m.py",
        "line": 1,
        "title": "Title\x1b[2J",
        "preview": False,
        "message": "msg\x1b]0;pwn\x07",
        "why": "why",
        "fix": "fix",
        "checklist": ["chk\x1b[31m"],
        "code": [{"line": 1, "code": "x = 1\x1b[31m", "current": True}],
        "flow": [{"line": 1, "code": "x = req\x1b[31m", "role": "source", "note": "n\x1b[31m"}],
        "fingerprint": "abc123",
    })
    assert "\x1b" not in rendered
    assert "\x07" not in rendered


def test_external_parsers_handle_malformed_records(tmp_path):
    assert external.parse_gitleaks(["bad", {"RuleID": "r", "StartLine": "not-an-int"}], tmp_path)
    assert external.parse_bandit({"results": ["bad", {"test_id": "B999", "issue_cwe": "nope", "line_number": "x"}]}, tmp_path)
    assert external.parse_semgrep({"results": ["bad", {"check_id": "c", "start": "bad", "extra": "bad"}]}, tmp_path)
    assert external.parse_osv_scanner(
        {"results": ["bad", {"source": "bad", "packages": ["bad", {"package": "bad", "vulnerabilities": ["bad", {"id": "V1", "database_specific": "bad"}]}]}]},
        tmp_path,
    )


def test_aibom_render_honors_no_config(tmp_path, monkeypatch):
    seen = {}
    real_project = aibom.Project

    def spy_project(root, *args, **kwargs):
        seen["ignore_file"] = kwargs.get("ignore_file", True)
        return real_project(root, *args, **kwargs)

    monkeypatch.setattr(aibom, "Project", spy_project)
    res = Result(str(tmp_path), [], {"files_scanned": 0, "no_config": True, "stack": []})
    out = aibom.render(res)
    assert seen["ignore_file"] is False
    assert "CycloneDX" in out


def test_ci_fix_regressions_umask_validate_lsp_and_coverage(tmp_path, monkeypatch):
    import io
    import urllib.error
    import urllib.request
    from pathlib import Path

    from vibeaudit import coverage, lsp, store

    # 1. write_atomic default stays private on POSIX, respect_umask uses native umask, existing mode is preserved
    p_priv = tmp_path / "priv.bin"
    p_pub = tmp_path / "pub.json"
    if os.name == "nt":
        assert store.write_atomic(p_priv, b"secret") is True
        assert p_priv.read_bytes() == b"secret"
        assert store.write_atomic(p_pub, b"{}", respect_umask=True) is True
        assert p_pub.read_bytes() == b"{}"
    else:
        old_um = os.umask(0o022)
        try:
            assert store.write_atomic(p_priv, b"secret") is True
            assert stat.S_IMODE(os.lstat(p_priv).st_mode) == 0o600
            assert store.write_atomic(p_pub, b"{}", respect_umask=True) is True
            assert stat.S_IMODE(os.lstat(p_pub).st_mode) == 0o644
            # Overwriting an existing 0600 file preserves its 0600 mode even with respect_umask=True
            assert store.write_atomic(p_priv, b"updated", respect_umask=True) is True
            assert stat.S_IMODE(os.lstat(p_priv).st_mode) == 0o600
        finally:
            os.umask(old_um)

    # 2. _validate_rel_parts(..., windows=True) does not require mutating os.name
    for reserved in ("CON", "NUL", "COM1.txt", "lpt9.json", "aux .py"):
        with pytest.raises(PermissionError, match="outside_root"):
            store._validate_rel_parts(Path(reserved), windows=True)

    # 3. lsp._safe_init_root handles URLError from Python 3.14 url2pathname cleanly
    srv = lsp.Server(io.BytesIO())

    def raise_urlerror(_p):
        raise urllib.error.URLError("file:// scheme is supported only on localhost")

    monkeypatch.setattr(urllib.request, "url2pathname", raise_urlerror)
    assert srv._safe_init_root({"rootUri": "file:///tmp/workspace"}) is None

    # 4. coverage._history_status_label returns static allowlisted labels
    for status in ("truncated_commits", "truncated_size", "timeout", "git_error", "not_git", "complete"):
        assert coverage._history_status_label(status) == status
    assert coverage._history_status_label("password=leaked-value") == "unknown"
    assert coverage._history_status_label(None) == "unknown"


def test_benchmark_scanner_fixes_auth017_data007_and_be005(tmp_path):
    from vibeaudit import accessscan
    from vibeaudit.files import Project
    from vibeaudit.model import Route
    from vibeaudit.scanner import Options, scan

    # 1. AUTH017 skips content-moderation /stories/:id/flag, still flags /feature-flags and /admin/flags
    p_auth = tmp_path / "auth"
    p_auth.mkdir()
    (p_auth / "app.py").write_text("is_admin = True\n", encoding="utf-8")
    proj = Project(p_auth)
    proj.preload()
    routes = [
        Route("app.py", 1, "/stories/:story_id/flag", ["POST"], "def flag(): pass", "rails", "rb", has_auth=True),
        Route("app.py", 2, "/feature-flags/toggle", ["POST"], "def toggle(): pass", "rails", "rb", has_auth=True),
        Route("app.py", 3, "/admin/flags", ["POST"], "def flags(): pass", "rails", "rb", has_auth=True),
    ]
    hits: list[tuple[str, int, str]] = []
    accessscan.run(proj, routes, lambda f, line, rid, _msg: hits.append((rid, line, f)))
    assert [(r, ln) for r, ln, _ in hits] == [("AUTH017", 2), ("AUTH017", 3)]

    # 2. DATA007 still flags missing required env vars when try/except re-raises
    p_env = tmp_path / "env"
    p_env.mkdir()
    (p_env / ".env.example").write_text("OTHER=1\n", encoding="utf-8")
    (p_env / "app.py").write_text(
        "import os\n"
        "try:\n"
        "    h = os.environ['REQUIRED_DB_HOST']\n"
        "except Exception:\n"
        "    raise\n",
        encoding="utf-8",
    )
    res_env = scan(str(p_env), Options(offline=True, external="none", cache=False, include_preview=True, min_severity="low"))
    assert any(f.rule_id == "DATA007" and "REQUIRED_DB_HOST" in f.message for f in res_env.findings)

    # 3. BE005 does not fire when a browser client passes a URL into a shared API helper
    p_js = tmp_path / "js"
    (p_js / "api").mkdir(parents=True)
    (p_js / "client").mkdir(parents=True)
    (p_js / "api" / "comment.ts").write_text(
        "export const getComment = (serverURL: string, path: string) => fetch(`${serverURL}/comment?path=${path}`);\n",
        encoding="utf-8",
    )
    (p_js / "client" / "widget.tsx").write_text(
        "'use client';\n"
        "import { getComment } from '../api/comment';\n"
        "export function Widget() {\n"
        "  const url = window.location.search;\n"
        "  getComment(url, '/');\n"
        "  return null;\n"
        "}\n",
        encoding="utf-8",
    )
    res_js = scan(str(p_js), Options(offline=True, external="none", cache=False, include_preview=True, min_severity="low"))
    assert not any(f.rule_id == "BE005" for f in res_js.findings)
