"""Phase 4 stress and hardening tests: concurrent scancache & MCP server, corrupt cache recovery, audit events."""
import concurrent.futures
import io
import json
import os
import subprocess
import sys

from vibeaudit import mcp_server, scancache, store
from vibeaudit.files import Project
from vibeaudit.model import Finding
from vibeaudit.scanner import Options


def test_scancache_concurrent_threads_and_processes_and_tamper_recovery(tmp_path, monkeypatch):
    cache_home = tmp_path / "cache_home"
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(cache_home))
    monkeypatch.setattr(store, "ENABLED", True)

    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    project = Project(proj_dir)
    opts = Options(offline=True, external="none", cache=True)
    pm = {"go": "tree-sitter", "rust": "tree-sitter", "java": "tree-sitter", "js": "tree-sitter", "ts": "tree-sitter", "tsx": "tree-sitter"}
    fp = scancache.project_fingerprint(project, opts, pm)
    sample = [Finding("BE001", "app.py", 1, "sqli", "high", evidence={"source": {"file": "app.py", "line": 1}})]

    def worker(_i: int):
        scancache.save_snapshot_info(project, fp, sample, [])
        loaded, info = scancache.load_snapshot_info(project, fp)
        return loaded is not None and info["hit"] is True

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(worker, range(12)))
    assert all(results)

    # Multi-process concurrent writers + readers via isolated subprocesses
    script = (
        "from pathlib import Path\n"
        "from vibeaudit import scancache\n"
        "from vibeaudit.files import Project\n"
        "from vibeaudit.model import Finding\n"
        "from vibeaudit.scanner import Options\n"
        f"p = Project(Path({repr(str(proj_dir))}))\n"
        "opts = Options(offline=True, external='none', cache=True)\n"
        f"fp = scancache.project_fingerprint(p, opts, {repr(pm)})\n"
        "scancache.save_snapshot_info(p, fp, [Finding('BE001', 'app.py', 1, 'sqli', 'high')], [])\n"
        "loaded, info = scancache.load_snapshot_info(p, fp)\n"
        "assert loaded is not None and info['hit']\n"
    )
    env = {**os.environ, "VIBEAUDIT_CACHE_DIR": str(cache_home)}
    procs = [subprocess.Popen([sys.executable, "-c", script], env=env) for _ in range(3)]
    for pr in procs:
        assert pr.wait(timeout=20) == 0

    # Corrupt JSON recovery
    snap_path = scancache._snapshot_path(project.root)
    snap_path.write_text("{truncated", encoding="utf-8")
    loaded, info = scancache.load_snapshot_info(project, fp)
    assert loaded is None and info["reason"] == "corrupt"

    # Tampered nested evidence path escape is rejected
    bad_findings = [Finding("BE001", "app.py", 1, "sqli", "high", evidence={"source": {"file": "../../etc/passwd", "line": 1}})]
    scancache.save_snapshot_info(project, fp, bad_findings, [])
    loaded_bad, info_bad = scancache.load_snapshot_info(project, fp)
    assert loaded_bad is None and info_bad["reason"] == "corrupt"

    # Explicit invalidation when config, ignore, or parser mode changes
    fp_nocfg = scancache.project_fingerprint(project, Options(offline=True, external="none", no_config=True), pm)
    fp_nofb = scancache.project_fingerprint(project, Options(offline=True, external="none", feedback=False), pm)
    fp_ign = scancache.project_fingerprint(project, Options(offline=True, external="none", ignore_lines=("*.py",)), pm)
    fp_rx = scancache.project_fingerprint(project, opts, {**pm, "go": "regex"})
    assert len({fp, fp_nocfg, fp_nofb, fp_ign, fp_rx}) == 5


def test_mcp_server_adversarial_concurrency_and_audit_events(tmp_path, monkeypatch):
    root = tmp_path / "ws"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (outside / "secret.txt").write_text("topsecret\n", encoding="utf-8")

    monkeypatch.setattr(mcp_server, "_EXPLICIT_ROOTS", [root.resolve()])
    mcp_server.clear_audit_events()

    # Malformed JSON, oversized line, and oversized batch
    out = io.StringIO()
    mcp_server._dispatch_line("{not json", out)
    assert json.loads(out.getvalue())["error"]["code"] == -32700

    out = io.StringIO()
    with monkeypatch.context() as mp:
        mp.setattr(mcp_server, "MAX_LINE_BYTES", 64)
        mcp_server._dispatch_line("x" * 100, out)
    assert json.loads(out.getvalue())["error"]["message"] == "Request too large"

    out = io.StringIO()
    with monkeypatch.context() as mp:
        mp.setattr(mcp_server, "MAX_BATCH", 2)
        mcp_server._dispatch_line(json.dumps([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(4)]), out)
    assert json.loads(out.getvalue())["error"]["message"] == "Batch too large"

    # Denied path traversal & remote UNC path trigger audit events
    resp = mcp_server.handle({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {"name": "scan_project", "arguments": {"path": str(outside)}},
    })
    assert resp is not None and resp["result"]["isError"] is True
    resp_unc = mcp_server.handle({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "scan_file", "arguments": {"file": "\\\\evil-host\\share\\x.py", "project": str(root)}},
    })
    assert resp_unc is not None and resp_unc["result"]["isError"] is True

    events = mcp_server.denied_audit_events()
    reasons = {e["reason"] for e in events}
    assert "outside_allowed_roots" in reasons
    assert "remote_or_nul_path" in reasons

    # Concurrent multi-thread MCP requests + tight execution budget telemetry
    monkeypatch.setenv("VIBEAUDIT_MCP_TOOL_TIMEOUT", "0.000001")
    reqs = [
        {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "explain_rule", "arguments": {"rule_id": "BE001"}}}
        for i in range(10)
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        resps = list(pool.map(mcp_server.handle, reqs))
    assert all(r is not None and not r["result"]["isError"] for r in resps)
    assert any(e["event"] == "tool_budget_exceeded" for e in mcp_server.denied_audit_events())
