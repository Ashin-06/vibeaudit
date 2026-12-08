"""Symlinks out of the project, and Windows drive, UNC and device paths, must never be read, fixed or resolved."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from vibeaudit import fix, mcp_server
from vibeaudit.model import Finding
from vibeaudit.scanner import Options, scan

HOSTILE = ["C:\\Windows\\win.ini", "C:/Windows/win.ini", "\\\\attacker.invalid\\share\\a.py", "//attacker.invalid/share/a.py",
           "\\\\?\\C:\\Windows\\win.ini", "\\\\.\\pipe\\x", "../outside.py", "a/../../outside.py", "/etc/passwd", "a\x00.py"]


def test_symlink_out_of_project_is_not_scanned(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("import os\nfrom flask import request\nos.system('ls ' + request.args['d'])\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "ok.py").write_text("x = 1\n")
    try:
        os.symlink(outside, proj / "link", target_is_directory=True)
        os.symlink(outside / "secret.py", proj / "file_link.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    res = scan(str(proj), Options(offline=True, external="none", cache=False))
    assert not [f for f in res.findings if "secret" in f.file or f.file.startswith("link")]


@pytest.mark.parametrize("rel", HOSTILE)
def test_fix_refuses_paths_outside_the_project(tmp_path, rel):
    f = Finding("BE013", rel, 1, "m", "high", fingerprint="f" * 32)
    planned = fix.plan_findings(tmp_path, [f])
    assert not planned.changes and planned.skipped[0][1] == "the file is outside the project"


@pytest.mark.parametrize("raw", HOSTILE)
def test_mcp_paths_outside_roots_are_refused(tmp_path, raw):
    mcp_server.set_roots([tmp_path])
    try:
        with pytest.raises(mcp_server.ToolError):
            mcp_server._check_allowed(tmp_path / raw if raw.startswith(("..", "a/")) else Path(raw))
    finally:
        mcp_server.set_roots(None)


def test_unc_roots_from_a_client_are_ignored():
    assert mcp_server._uri_to_path("file://attacker.invalid/share") is None
    assert mcp_server._uri_to_path("\\\\attacker.invalid\\share") is None
    assert mcp_server._remote("//attacker.invalid/x") and mcp_server._remote("\\\\?\\C:\\x") and not mcp_server._remote("C:\\x")
