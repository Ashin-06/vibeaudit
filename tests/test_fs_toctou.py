"""Filesystem TOCTOU confinement tests for MCP reading (store/mcp_server) and automatic fixes/rollback (fix.py)."""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

from vibeaudit import fix, mcp_server, store
from vibeaudit.model import Finding


def _make_dir_link(link_path: Path, target_dir: Path) -> None:
    """Create a directory symlink, falling back to an unprivileged NTFS junction on Windows."""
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


def test_mcp_read_confined_rejects_parent_dir_link_and_logs_audit(tmp_path):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "001_secret.sql").write_text("CREATE TABLE secret(x INT);\n", encoding="utf-8")
    _make_dir_link(ws / "migrations", outside)

    mcp_server.clear_audit_events()
    mcp_server.set_roots([ws])
    try:
        with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
            mcp_server._read_confined_text(ws / "migrations" / "001_secret.sql", 65536)
        events = mcp_server.denied_audit_events()
        assert any(e["event"] == "denied_workspace_access" and e["reason"] == "symlink" for e in events)
    finally:
        mcp_server.set_roots(None)


def test_mcp_read_confined_blocks_midflight_parent_swap_to_outside_dir(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    sub = ws / "db" / "migrations"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    legit = sub / "001.sql"
    legit.write_text("SELECT 1;\n", encoding="utf-8")
    (outside / "001.sql").write_text("SECRET_OUTSIDE_DATA;\n", encoding="utf-8")

    swapped = False

    def swap_parent(op: str, _target: Path) -> None:
        nonlocal swapped
        if op == "read" and not swapped:
            swapped = True
            moved = ws / "db" / "migrations_moved"
            (ws / "db" / "migrations").rename(moved)
            _make_dir_link(ws / "db" / "migrations", outside)

    monkeypatch.setattr(store, "_CONFINED_PRE_IO_HOOK", swap_parent)
    mcp_server.clear_audit_events()
    mcp_server.set_roots([ws])
    try:
        if store._supports_dir_fd_confinement():
            # On POSIX openat(), pinned parent dir_fd still reads the original inode even after swap.
            out = mcp_server._read_confined_text(legit, 65536)
            assert out == "SELECT 1;\n"
            assert "SECRET_OUTSIDE_DATA" not in out
        else:
            # On Windows non-dir_fd fallback, parent swap triggers fail-closed denial.
            with pytest.raises(mcp_server.ToolError, match="symlink|outside allowed roots"):
                mcp_server._read_confined_text(legit, 65536)
            events = mcp_server.denied_audit_events()
            assert any(e["event"] == "denied_workspace_access" for e in events)
    finally:
        monkeypatch.setattr(store, "_CONFINED_PRE_IO_HOOK", None)
        mcp_server.set_roots(None)


def test_mcp_read_confined_concurrent_parent_swap_never_leaks_outside_secret(tmp_path):
    ws = tmp_path / "ws"
    sub = ws / "migrations"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    (sub / "001.sql").write_text("SAFE_INTERNAL_SQL;\n", encoding="utf-8")
    (outside / "001.sql").write_text("OUTSIDE_SECRET_SQL;\n", encoding="utf-8")

    stop = threading.Event()
    leaks = []

    def racer() -> None:
        while not stop.is_set():
            try:
                if (ws / "migrations").exists():
                    shutil.rmtree(ws / "migrations", ignore_errors=True)
                _make_dir_link(ws / "migrations", outside)
                time.sleep(0.002)
                if (ws / "migrations").exists() or (ws / "migrations").is_symlink():
                    try:
                        os.rmdir(ws / "migrations")
                    except OSError:
                        shutil.rmtree(ws / "migrations", ignore_errors=True)
                (ws / "migrations").mkdir(exist_ok=True)
                (ws / "migrations" / "001.sql").write_text("SAFE_INTERNAL_SQL;\n", encoding="utf-8")
            except OSError:
                pass

    mcp_server.set_roots([ws])
    t = threading.Thread(target=racer, daemon=True)
    t.start()
    try:
        for _ in range(40):
            try:
                got = mcp_server._read_confined_text(ws / "migrations" / "001.sql", 65536)
                if "OUTSIDE_SECRET_SQL" in got:
                    leaks.append(got)
            except mcp_server.ToolError:
                pass
            time.sleep(0.001)
    finally:
        stop.set()
        t.join(timeout=2.0)
        mcp_server.set_roots(None)

    assert leaks == []


def test_fix_plan_skips_parent_dir_link(tmp_path):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "client.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
    _make_dir_link(ws / "pkg", outside)

    f = Finding("REL001", "pkg/client.py", 2, "HTTP call without timeout", "medium")
    p = fix.plan_findings(ws, [f])
    assert p.changes == []
    assert any("symlink" in reason or "outside" in reason for _, reason in p.skipped)


def test_fix_apply_and_rollback_block_parent_swap_race(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    sub = ws / "pkg"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    orig_code = "import requests\nrequests.get('https://example.com')\n"
    (sub / "client.py").write_text(orig_code, encoding="utf-8")
    (outside / "client.py").write_text(orig_code, encoding="utf-8")

    f = Finding("REL001", "pkg/client.py", 2, "HTTP call without timeout", "medium")
    p = fix.plan_findings(ws, [f])
    assert len(p.changes) == 1

    # Simulate swapping parent `pkg` to a fresh directory / link between validation and apply.
    swapped = False

    def swap_on_write(op: str, _target: Path) -> None:
        nonlocal swapped
        if op == "write" and not swapped:
            swapped = True
            moved = ws / "pkg_moved"
            sub.rename(moved)
            _make_dir_link(sub, outside)

    monkeypatch.setattr(store, "_CONFINED_PRE_IO_HOOK", swap_on_write)
    written = p.apply()
    monkeypatch.setattr(store, "_CONFINED_PRE_IO_HOOK", None)

    if store._supports_dir_fd_confinement():
        # On POSIX dir_fd confinement, os.replace operates strictly inside the original pinned dir_fd.
        assert written == ["pkg/client.py"]
        assert (outside / "client.py").read_text(encoding="utf-8") == orig_code
    else:
        # On Windows fallback, parent swap is detected before os.replace and fails closed.
        assert written == []
        assert (outside / "client.py").read_text(encoding="utf-8") == orig_code

    # Now restore clean `pkg`, apply normally, then swap parent before rollback_detailed.
    if not store._supports_dir_fd_confinement():
        try:
            if sub.is_symlink():
                os.unlink(sub)
            else:
                os.rmdir(sub)
        except OSError:
            pass
        (ws / "pkg_moved").rename(sub)
        assert p.apply() == ["pkg/client.py"]
        sub.rename(ws / "pkg_after")
        _make_dir_link(sub, outside)
        done, failed = fix.rollback_detailed(p.written)
        assert done == []
        assert failed and failed[0]["reason"] in {"symlink", "parent_swapped", "outside_root"}
        assert (outside / "client.py").read_text(encoding="utf-8") == orig_code


def test_report_output_rejects_parent_symlink_outside_cwd(tmp_path):
    """cli._write_output / write_atomic_confined must not follow a symlinked parent directory outside root."""
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    _make_dir_link(ws / "reports", outside)

    ok, reason = store.write_atomic_confined(ws, Path("reports/out.json"), b'{"ok": true}')
    assert ok is False
    assert reason in {"symlink", "outside_root", "parent_swapped"}
    assert not (outside / "out.json").exists()


def test_project_walk_ignores_dir_swapped_to_symlink(tmp_path):
    """Project discovery must not traverse a subdirectory replaced by an outside symlink/junction."""
    from vibeaudit.files import Project

    ws = tmp_path / "ws"
    sub = ws / "pkg"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    (ws / "main.py").write_text("x = 1\n", encoding="utf-8")
    (outside / "secret.py").write_text("SECRET_CANARY = 'do-not-read'\n", encoding="utf-8")
    sub.rename(ws / "pkg_orig")
    _make_dir_link(sub, outside)

    proj = Project(ws)
    rels = {f.rel for f in proj.files}
    assert "main.py" in rels
    assert "pkg/secret.py" not in rels
    assert all("SECRET_CANARY" not in (f.text or "") for f in proj.files)

