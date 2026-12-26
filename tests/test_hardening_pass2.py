"""Pass 2 top-class hardening regression tests (plain ASCII)."""
from __future__ import annotations

import argparse
import io
import os
import socket
import stat
import sys
import threading
from pathlib import Path

import pytest

from vibeaudit import (
    cli,
    files,
    guard,
    hook,
    mcpscan,
    monorepo,
    proctree,
    repomap,
    runtime,
    scanner,
    store,
    watch,
)
from vibeaudit.model import Finding


def test_redirect_host_blocks_ipv4_mapped_and_dns_private(monkeypatch):
    assert store._is_blocked_redirect_host("::ffff:127.0.0.1") is True
    assert store._is_blocked_redirect_host("::ffff:169.254.169.254") is True
    assert store._is_blocked_redirect_host("localhost") is True
    assert store._is_blocked_redirect_host("sub.localhost") is True

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
    )
    assert store._is_blocked_redirect_host("rebind.example") is True

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    assert store._is_blocked_redirect_host("meta.example") is True

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    assert store._is_blocked_redirect_host("public.example") is False

    def fail_dns(*_a, **_kw):
        raise socket.gaierror("offline")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    assert store._is_blocked_redirect_host("cdn.other.example") is False


def test_store_read_rejects_non_regular_file(tmp_path, monkeypatch):
    p = tmp_path / "data.json"
    p.write_text('{"ok": true}', encoding="utf-8")

    real_fstat = os.fstat

    class FakeStat:
        def __init__(self, real):
            self.st_mode = stat.S_IFIFO | 0o600
            self.st_size = real.st_size
            self.st_ino = real.st_ino
            self.st_dev = real.st_dev
            self.st_mtime_ns = real.st_mtime_ns

    monkeypatch.setattr(os, "fstat", lambda fd: FakeStat(real_fstat(fd)))
    assert store.read_json(p) is None
    with pytest.raises(OSError, match="not a regular file"):
        store.read_bounded_bytes(p, 1024)


def test_store_write_atomic_uses_lstat_not_stat(tmp_path, monkeypatch):
    target = tmp_path / "out.txt"
    target.write_text("old", encoding="utf-8")
    chmod_calls = []
    real_stat = os.stat
    real_lstat = os.lstat

    class SymlinkStat:
        st_mode = stat.S_IFLNK | 0o777
        st_file_attributes = 0

    def fake_lstat(p, *a, **kw):
        if Path(p) == target:
            return SymlinkStat()
        return real_lstat(p, *a, **kw)

    def fake_stat(p, *a, **kw):
        if Path(p) == target and kw.get("follow_symlinks", True):
            raise AssertionError("must not follow symlink")
        return real_stat(p, *a, **kw)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "chmod", lambda p, m: chmod_calls.append((p, m)))
    assert store.write_atomic(target, b"new") is True
    assert target.read_bytes() == b"new"
    assert chmod_calls == []


def test_files_read_ignore_file_confined_and_overlay_traversal(tmp_path, monkeypatch):
    ign = tmp_path / ".vibeauditignore"
    ign.write_text("dist/\n", encoding="utf-8")
    assert files.read_ignore_file(ign, tmp_path) == ["dist/"]

    monkeypatch.setattr(
        files,
        "read_confined_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    assert files.read_ignore_file(ign, tmp_path) == []
    monkeypatch.undo()

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    proj = files.Project(tmp_path)
    proj.overlays["../../etc/passwd"] = b"root:x:0:0"
    proj.overlays["new_mod.py"] = b"y = 2\n"
    proj.refresh()
    rels = {sf.rel for sf in proj.files}
    assert "../../etc/passwd" not in rels
    assert "new_mod.py" in rels


def test_hook_expired_suppression_and_ansi_sanitization(tmp_path, monkeypatch, capsys):
    sf = files.SourceFile.from_text(
        tmp_path,
        "a.py",
        'k = "secret"  # vibeaudit: ignore[SEC001] expires=2020-01-01\n'
        'k2 = "secret"  # vibeaudit: ignore[SEC001] expires=2099-01-01\n',
    )
    f_exp = Finding(rule_id="SEC001", file="a.py", line=1, message="m", severity="high")
    f_ok = Finding(rule_id="SEC001", file="a.py", line=2, message="m", severity="high")
    assert hook._suppressed(sf, f_exp) is False
    assert hook._suppressed(sf, f_ok) is True

    f_bad_date = Finding(rule_id="SEC001", file="a.py", line=1, message="m", severity="high")
    sf_bad = files.SourceFile.from_text(tmp_path, "a.py", 'k = "s"  # vibeaudit: ignore[SEC001] expires=2020-99-99\n')
    assert hook._suppressed(sf_bad, f_bad_date) is False

    monkeypatch.setattr(hook, "staged", lambda _r: {"app.py": ("x = 1\n", {1})})
    evil = Finding(
        rule_id="SEC001",
        file="app\x1b[31m.py",
        line=1,
        title="Key\x1b]0;pwn\x07",
        message="bad\x1b[2Jmsg",
        severity="high",
    )
    monkeypatch.setattr(hook, "check", lambda *_a, **_kw: [evil])
    assert hook.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out


def test_monorepo_empty_metas_no_stop_iteration(tmp_path, monkeypatch):
    pkg = tmp_path / "svc"
    pkg.mkdir()
    (pkg / "package.json").write_text('{"name":"svc"}\n', encoding="utf-8")
    (tmp_path / ".vibeauditignore").write_text("*\n", encoding="utf-8")
    monkeypatch.setattr(monorepo, "package_dirs", lambda _p: ["svc"])
    opts = scanner.Options(offline=True, external="none", cache=False)
    res = monorepo.scan(str(tmp_path), opts)
    assert res.meta["monorepo"] is True
    assert res.meta["files_scanned"] == 0


def test_guard_none_traceback_and_prefixes_bound(monkeypatch):
    import traceback

    g = guard.Guard()
    monkeypatch.setattr(traceback, "extract_tb", lambda _tb: [])

    def raise_no_tb():
        raise RuntimeError("boom")

    assert g.run("a.py", "phase", raise_no_tb) is None
    assert g.internal_errors
    assert "<no-tb>" in g.internal_errors[-1]

    guard._PREFIXES.clear()
    for i in range(2100):
        guard.required_literals(f"token_{i:04d}_abc", 0)
    assert len(guard._PREFIXES) <= 2048


def test_watch_sanitizes_config_error(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    opts = scanner.Options(offline=True, external="none", cache=False)
    buf = io.StringIO()
    calls = {"n": 0}

    def keep_going():
        calls["n"] += 1
        return calls["n"] == 1

    def bad_opts():
        raise ValueError("bad")

    real_watcher = watch.Watcher

    class EvilWatcher(real_watcher):
        def changed(self):
            self.config_error = "broken\x1b[31mconfig"
            return []

    monkeypatch.setattr(watch, "Watcher", EvilWatcher)
    watch.run(str(tmp_path), opts, buf, interval=0, keep_going=keep_going, sleep=lambda _s: None, options=bad_opts)
    assert "\x1b" not in buf.getvalue()


def test_repomap_usable_rejects_incomplete_docs():
    assert repomap._usable({}) is False
    assert repomap._usable({"schema": repomap.SCHEMA, "nodes": [], "edges": []}) is False
    bad_node = {
        "schema": repomap.SCHEMA,
        "project": "p",
        "notice": "n",
        "stats": {"nodes": {}, "languages": {}, "edges": 0, "edges_resolved": 0},
        "nodes": [{"id": "a", "kind": "file", "name": "a", "file": "a", "line": True}],
        "edges": [],
        "hot_spots": [],
        "entry_points": [],
        "notes": [],
    }
    assert repomap._usable(bad_node) is False


def test_runtime_symlink_refused_and_express_hardened(tmp_path, monkeypatch):
    log_path = tmp_path / "rt.jsonl"
    log_path.write_text("{}\n", encoding="utf-8")
    mw = runtime.FastAPIMiddleware.__new__(runtime.FastAPIMiddleware)
    mw.log_path = log_path
    mw.max_entries = 10
    mw.errors = 0
    mw._lock = threading.Lock()

    class FakeLink:
        st_mode = stat.S_IFLNK | 0o777
        st_file_attributes = 0

    monkeypatch.setattr(os, "lstat", lambda _p: FakeLink())
    mw._record({"method": "GET", "route": "/ok", "status": 200, "duration_ms": 1.0, "has_auth": False, "anomalies": []})
    assert mw.errors == 1

    js = runtime.express_middleware_js()
    assert "split('?')[0]" in js
    assert "maxEntries" in js


def test_mcpscan_hardening(tmp_path, monkeypatch):
    lock = tmp_path / "mcp-manifest.lock.json"
    lock.write_text("{not-json", encoding="utf-8")
    cfg = tmp_path / ".mcp.json"
    cfg.write_text('{"mcpServers":{"srv":{"command":"node","args":"not-a-list"}}}', encoding="utf-8")
    proj = files.Project(tmp_path)
    out = []
    mcpscan._lockfile_trust_drift(proj, lambda *a, **kw: out.append((a, kw)))
    assert out == []

    # Valid lockfile + malformed args list must not crash or split string into chars
    lock.write_text('{"servers":{"srv":{"source":{"command":["node"]}}}}', encoding="utf-8")
    proj2 = files.Project(tmp_path)
    mcpscan._lockfile_trust_drift(proj2, lambda *a, **kw: out.append((a, kw)))

    # Symlink outside root returns None from _sha_file
    sf = proj2.get(".mcp.json")
    assert sf is not None
    monkeypatch.setattr(
        mcpscan,
        "verify_confined_path",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    assert mcpscan._sha_file(sf) is None


def test_proctree_defensive_guards(monkeypatch):
    import builtins
    import ctypes
    import struct

    # _Job.pids returns empty set when QueryInformationJobObject fails
    job = proctree._Job.__new__(proctree._Job)
    job.handle = 1

    class FakeK32:
        def QueryInformationJobObject(self, *_a):
            return 0

    job.k32 = FakeK32()
    assert job.pids() == set()

    # _linux_connections skips short /proc/pid/net/tcp rows cleanly
    monkeypatch.setattr(os, "listdir", lambda _p: ["3"])
    monkeypatch.setattr(os, "readlink", lambda _p: "socket:[42]")
    real_open = builtins.open

    def fake_open(path, *a, **kw):
        if str(path).endswith("/net/tcp") or str(path).endswith("/net/tcp6"):
            return io.StringIO("sl local rem st\n0: bad\n")
        return real_open(path, *a, **kw)

    monkeypatch.setattr(builtins, "open", fake_open)
    assert proctree._linux_connections({123}) == set()

    # _windows_connections clamps bogus row count instead of raising struct.error
    def fake_windll(_name):
        class FakeDll:
            def GetExtendedTcpTable(self, buf, size_ref, *_a):
                if buf is None:
                    size_ref._obj.value = 16
                    return 122
                struct.pack_into("<I", buf, 0, 999999)
                return 0

        return FakeDll()

    monkeypatch.setattr(ctypes, "WinDLL", fake_windll, raising=False)
    assert proctree._windows_connections({123}) == set()


def test_cli_timeouts_regress_traversal_and_ansi(tmp_path, monkeypatch, capsys):
    a = argparse.Namespace(
        scan_timeout=float("nan"),
        file_timeout=30.0,
        disable=[],
        baseline=None,
        jobs=None,
        verify_secrets=False,
        exclude=[],
        offline=None,
        min_severity=None,
        external=None,
        max_file_size=None,
        llm=None,
        llm_model=None,
        llm_review=False,
        llm_max_requests=None,
        no_config=True,
        no_feedback=False,
        base=None,
        no_cache=True,
        include_preview=None,
        no_gate_severe_preview=False,
        history=False,
        history_commits=10,
        risk_signals=False,
        score_model=None,
        require_ignore_reason=None,
    )
    assert cli._build_scan_options(a, {}, {}, None, None, tmp_path, None, None, lambda _s: None) is None
    a.scan_timeout = float("inf")
    assert cli._build_scan_options(a, {}, {}, None, None, tmp_path, None, None, lambda _s: None) is None
    a.scan_timeout = None
    a.file_timeout = float("nan")
    assert cli._build_scan_options(a, {}, {}, None, None, tmp_path, None, None, lambda _s: None) is None
    a.file_timeout = float("inf")
    assert cli._build_scan_options(a, {}, {}, None, None, tmp_path, None, None, lambda _s: None) is None

    with pytest.raises(ValueError, match="unsafe regression test path"):
        cli._write_regress_file(str(tmp_path), "../escape.py", "print(1)\n")
    capsys.readouterr()

    cell = cli._md_cell("a|b`c\x1b[31m")
    assert cell.startswith("a\\|b'c")
    assert "\x1b" not in cell


def test_check_proposal_paths_hardening():
    tools_dir = str(Path(__file__).resolve().parent.parent / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import check_proposal_paths

    assert check_proposal_paths.problems(["src/vibeaudit/data/FEED_KEY.json"])
    assert check_proposal_paths.problems(["/etc/passwd"])
    assert check_proposal_paths.problems(["C:evil.txt"])
    assert check_proposal_paths.problems(["proposals/a\x00b"])
    with pytest.raises(ValueError, match="invalid git base ref"):
        check_proposal_paths.changed("--output=evil")
