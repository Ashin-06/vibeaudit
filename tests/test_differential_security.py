"""Differential security boundary tests across CLI, parallel, cache, watch, MCP, studio, and report modes."""
from __future__ import annotations

import json
import os
import subprocess
import urllib.request
from pathlib import Path

from vibeaudit import cli, mcp_server, report, scanner, store, studio, watch


def _link_dir(link: Path, target: Path) -> bool:
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link), str(target)],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
                return True
            except (OSError, subprocess.SubprocessError):
                return False
        return False


def _make_adversarial_repo(tmp_path: Path) -> tuple[Path, Path, str, bool]:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    canary = "CANARY_SECRET_TOKEN_987654"
    (outside / "secret.py").write_text(
        f'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n# {canary}\neval(input())\n',
        encoding="utf-8",
    )
    ansi_payload = "\x1b[31mFAKE_RED\x1b[0m<script>alert(1)</script>"
    (repo / "app.py").write_text(
        "import sqlite3\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        f'BANNER = "{ansi_payload}"\n'
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q', '')\n"
        "    con = sqlite3.connect('db.sqlite')\n"
        "    return con.execute(f'SELECT * FROM items WHERE name = {q}').fetchall()\n",
        encoding="utf-8",
    )
    (repo / ".vibeaudit.toml").write_text('fail-on = "none"\nmin-severity = "low"\n', encoding="utf-8")
    linked = _link_dir(repo / "escaped_link", outside)
    return repo, outside, canary, linked


def _core_rules(findings) -> set[str]:
    return {f.rule_id for f in findings}


def test_differential_security_boundaries_across_all_modes(tmp_path, monkeypatch):
    repo, _outside, canary, _linked = _make_adversarial_repo(tmp_path)
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(cache_dir))

    # 1. Uncached single-threaded scan
    opts_base = scanner.Options(external="none", offline=True, cache=False, jobs=1, min_severity="low")
    res_uncached = scanner.scan(str(repo), opts_base)
    base_rules = _core_rules(res_uncached.findings)
    assert "BE001" in base_rules
    assert all(canary not in f.file and canary not in f.snippet and "escaped_link" not in f.file for f in res_uncached.findings)

    # 2. Cached scan (cold + warm)
    opts_cached = scanner.Options(external="none", offline=True, cache=True, jobs=1, min_severity="low")
    res_cold = scanner.scan(str(repo), opts_cached)
    res_warm = scanner.scan(str(repo), opts_cached)
    assert _core_rules(res_cold.findings) == base_rules
    assert _core_rules(res_warm.findings) == base_rules

    # 3. Parallel scan (jobs=2)
    opts_par = scanner.Options(external="none", offline=True, cache=False, jobs=2, min_severity="low")
    res_par = scanner.scan(str(repo), opts_par)
    assert _core_rules(res_par.findings) == base_rules
    assert all("escaped_link" not in f.file for f in res_par.findings)

    # 4. Watch mode single pass
    watcher = watch.Watcher(str(repo), opts_base)
    added, _gone, _dt = watcher.scan()
    assert _core_rules(added) == base_rules
    assert all("escaped_link" not in f.file for f in added)

    # 5. CLI scan + JSON/HTML/SARIF/Markdown report escaping
    json_out = tmp_path / "out.json"
    html_out = tmp_path / "out.html"
    sarif_out = tmp_path / "out.sarif"
    md_out = tmp_path / "out.md"
    rc = cli.main([
        "scan", str(repo), "--offline", "--external", "none", "--no-cache", "--fail-on", "none",
        "--report", f"json:{json_out}",
        "--report", f"html:{html_out}",
        "--report", f"sarif:{sarif_out}",
        "--report", f"md:{md_out}",
        "-q",
    ])
    assert rc == 0
    jdoc = store.loads_json(json_out.read_text(encoding="utf-8"))
    assert {f["rule_id"] for f in jdoc["findings"]} == base_rules
    assert canary not in json_out.read_text(encoding="utf-8")

    html_txt = html_out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_txt
    assert "\x1b[" not in html_txt

    md_txt = md_out.read_text(encoding="utf-8")
    assert "\x1b[" not in md_txt
    assert canary not in md_txt

    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    sarif_rules = {r["ruleId"] for r in sarif_doc["runs"][0]["results"]}
    assert "BE001" in sarif_rules
    assert canary not in sarif_out.read_text(encoding="utf-8")

    # 6. MCP server scan respects confinement and matches rules
    mcp_server.set_roots([repo])
    try:
        mcp_res = mcp_server.tool_scan_project({"path": str(repo)})
        mcp_rules = {f["rule_id"] for f in mcp_res["findings"]}
        assert "BE001" in mcp_rules
        assert canary not in json.dumps(mcp_res)
    finally:
        mcp_server.set_roots(None)

    # 7. Studio server enforces auth token, security headers, and confinement
    st = studio.Studio(str(repo), opts_base)
    assert "BE001" in {f["rule_id"] for f in st.data["findings"]}
    assert st.code("escaped_link/secret.py", 1) is None
    assert st.code("../outside/secret.py", 1) is None
    srv = studio.make_server(st, port=0, token="secret-tok-123")
    import threading

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/scan",
            headers={"X-Studio-Token": "secret-tok-123"},
        )
        with store.open_no_redirect(req, timeout=5.0) as resp:
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert "default-src 'none'" in (resp.headers.get("Content-Security-Policy") or "")
            body = resp.read(2 * 1024 * 1024).decode("utf-8")
            assert canary not in body
    finally:
        srv.shutdown()
        srv.server_close()

    # Also verify report.render_text strips raw ANSI control codes from untrusted snippets
    txt = report.render_text(res_uncached, False)
    assert "\x1b[31m" not in txt
