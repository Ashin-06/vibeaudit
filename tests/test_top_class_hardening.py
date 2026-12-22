"""Regression tests for top-class hardening across store, config, deps, feedback, mcppin, prove, LSP, MCP, studio, probe, LLM, review, impact, attest, bundle, reports, fix, scancache, and plugins."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from vibeaudit import (
    attest,
    bundle,
    config,
    deps,
    docexport,
    feedback,
    fix,
    impact,
    llm,
    lockfiles,
    lsp,
    mcp_server,
    mcppin,
    plugins,
    probe,
    prove,
    report,
    review,
    scancache,
    secretverify,
    store,
    studio,
    supaprobe,
)
from vibeaudit.model import Finding


# ------------------------------------------------------------------ store primitives
def test_store_url_controls_private_redirects_reserved_names_and_git_hardening(monkeypatch):
    for bad in (
        "https://example.com/\x07bell",
        "https://example.com/\x1b[31m",
        "https://example.com/\x7fdel",
        "https://example.com/\ttab",
    ):
        with pytest.raises(ValueError, match="control characters"):
            store.validate_http_url(bad)

    handler = store.SafeHttpsRedirectHandler._build_base(max_redirects=2)()
    req = urllib.request.Request(
        "https://api.example.com/v1/resource",
        headers={
            "Authorization": "Bearer secret",
            "apikey": "k1",
            "Api-Key": "k2",
            "X-Auth-Token": "t1",
            "X-Access-Token": "t2",
            "X-GitHub-Token": "ghp_1",
            "User-Agent": "vibeaudit",
        },
    )
    for blocked in (
        "https://127.0.0.1/admin",
        "https://[::1]/admin",
        "https://localhost/admin",
        "https://sub.localhost/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://192.168.1.1/router",
        "https://0.0.0.0/",
    ):
        with pytest.raises(urllib.error.URLError, match="private or loopback"):
            handler.redirect_request(req, None, 302, "Found", {}, blocked)

    cross = handler.redirect_request(req, None, 302, "Found", {}, "https://cdn.other.example/file")
    assert cross is not None
    hdrs = {k.lower() for k, _ in cross.header_items()}
    assert not (hdrs & {"authorization", "apikey", "api-key", "x-auth-token", "x-access-token", "x-github-token"})
    assert "user-agent" in hdrs

    monkeypatch.setattr(store.os, "name", "nt")
    for reserved in ("CON", "NUL", "COM1.txt", "lpt9.json", "aux .py"):
        with pytest.raises(PermissionError, match="outside_root"):
            store._validate_rel_parts(Path(reserved))

    assert "GIT_EDITOR" in store._GIT_STRIP_ENV
    assert "GIT_SEQUENCE_EDITOR" in store._GIT_STRIP_ENV
    assert "GIT_CONFIG_SYSTEM" in store._GIT_STRIP_ENV
    assert "core.editor=false" in store._GIT_HARDEN_CONFIG
    assert "gpg.program=false" in store._GIT_HARDEN_CONFIG


def test_store_sha256_file_rejects_non_regular_file(tmp_path, monkeypatch):
    with pytest.raises(OSError):
        store.sha256_file(tmp_path)

    blob = tmp_path / "f.bin"
    blob.write_bytes(b"abc")
    real_fstat = store.os.fstat

    class FakeStat:
        st_mode = 0o010644  # S_IFIFO

    monkeypatch.setattr(store.os, "fstat", lambda _fd: FakeStat())
    with pytest.raises(OSError, match="not a regular file"):
        store.sha256_file(blob)
    monkeypatch.setattr(store.os, "fstat", real_fstat)


# ------------------------------------------------------------------ config hardening
def test_config_rejects_inf_timeout_symlink_and_oversized(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".vibeaudit.toml").write_text("file_timeout = inf\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="file_timeout"):
        config.load(repo)

    (repo / ".vibeaudit.toml").write_text('fail_on = "high"\n', encoding="utf-8")
    monkeypatch.setattr(config, "MAX_CONFIG_BYTES", 4)
    with pytest.raises(config.ConfigError, match="cannot read TOML"):
        config.load(repo)

    monkeypatch.undo()
    monkeypatch.setattr(
        config,
        "read_confined_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    with pytest.raises(config.ConfigError, match="cannot read TOML"):
        config.load(repo)


# ------------------------------------------------------------------ deps & lockfiles
def test_deps_and_lockfiles_skip_symlink_or_oversized(tmp_path, monkeypatch):
    lock = tmp_path / "requirements.txt"
    lock.write_text("requests==2.31.0\n", encoding="utf-8")
    monkeypatch.setattr(deps, "MAX_LOCK_BYTES", 4)
    assert deps._read_confined_lock(tmp_path, "requirements.txt") == ""
    assert lockfiles.read(lock) == ""

    monkeypatch.undo()
    monkeypatch.setattr(
        deps,
        "read_confined_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    assert deps._read_confined_lock(tmp_path, "requirements.txt") == ""


# ------------------------------------------------------------------ feedback injection & confinement
def test_feedback_export_tests_blocks_python_code_injection(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".vibeaudit").mkdir(parents=True)
    malicious = {
        "version": 1,
        "entries": [{
            "fingerprint": "a" * 32,
            "rule": "BE001",
            "file": "app.py",
            "line": 10,
            "verdict": "confirmed",
            "note": "ok\n__import__('os').system('id')\n# end",
        }],
    }
    (repo / ".vibeaudit" / "feedback.json").write_text(json.dumps(malicious), encoding="utf-8")
    exported = feedback.export_tests(repo)
    assert "\n__import__" not in exported
    assert "# confirmed: ok __import__('os').system('id') # end" in exported

    # Corrupt non-dict entry in memory.json must not crash remember()
    mem = tmp_path / "memory.json"
    mem.write_text(json.dumps({"version": 1, "entries": ["not-a-dict", 123]}), encoding="utf-8")
    monkeypatch.setenv("VIBEAUDIT_MEMORY", str(mem))
    feedback.remember("BE001", "cur.execute(x)", "repo-a", "note")
    saved = json.loads(mem.read_text(encoding="utf-8"))
    assert any(isinstance(e, dict) and e.get("rule") == "BE001" for e in saved["entries"])


# ------------------------------------------------------------------ mcppin & prove hardening
def test_mcppin_and_prove_escape_ansi_and_confine_paths(tmp_path, capsys, monkeypatch):
    evil_label = "srv\x1b[2J\x1b[31m"
    evil_cmd = ["python", "srv.py\x1b[H"]
    assert mcppin.consent({evil_label: {"command": evil_cmd}}, str(tmp_path), "cfg\x1b[32m", True) is True
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\\x1b" in err

    with pytest.raises(mcppin.PinError, match="escapes lockfile directory"):
        mcppin._resolve({"config": "../outside.mcp.json", "server": "s"}, str(tmp_path))
    with pytest.raises(mcppin.PinError, match="escapes lockfile directory"):
        mcppin._resolve({"config": str(tmp_path / "abs.mcp.json"), "server": "s"}, str(tmp_path))

    assert prove.consent(["pytest\x1b[31m --flag"], True) is True
    err2 = capsys.readouterr().err
    assert "\x1b" not in err2 and "\\x1b" in err2

    (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"pytest": "1"}}), encoding="utf-8")
    monkeypatch.setattr(
        prove,
        "read_confined_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    assert prove.js_runner(tmp_path) is None


# ------------------------------------------------------------------ LSP & MCP server hardening
def test_lsp_blocks_remote_paths_and_enforces_utf8_byte_budget(tmp_path, monkeypatch):
    srv = lsp.Server(io.BytesIO())
    for params in (
        {"rootUri": "file://attacker/share"},
        {"rootUri": "file:////attacker/share"},
        {"rootPath": r"\\attacker\share"},
        {"rootUri": f"file://{tmp_path}\x00bad"},
    ):
        assert srv._safe_init_root(params) is None

    srv.root = tmp_path.resolve()
    assert srv.rel_of("file://attacker/share/a.py") is None
    assert srv.rel_of("file:////attacker/share/a.py") is None
    assert srv.rel_of(f"file://{tmp_path}/a.py\x00.txt") is None

    monkeypatch.setattr(lsp, "MAX_TOTAL_DOC_BYTES", 10)
    monkeypatch.setattr(lsp, "MAX_MESSAGE", 100)
    # 3 emoji = 3 chars, but 12 UTF-8 bytes (> MAX_TOTAL_DOC_BYTES=10)
    assert srv._store_doc("a.py", "\U0001f600" * 3) is False
    assert srv._store_doc("a.py", "hello") is True
    assert srv._doc_bytes["a.py"] == 5

    srv.document("textDocument/didClose", {"textDocument": {"uri": (tmp_path / "a.py").as_uri()}})
    assert "a.py" not in srv._doc_bytes


def test_mcp_server_rejects_remote_roots(monkeypatch):
    mcp_server.reset_session()
    try:
        with pytest.raises(mcp_server.ToolError, match="network, device and NUL"):
            mcp_server.set_roots([Path(r"\\attacker\share")])
        monkeypatch.setenv("VIBEAUDIT_MCP_ROOTS", r"\\attacker\share")
        with pytest.raises(mcp_server.ToolError, match="no valid directory"):
            mcp_server._allowed_roots()
    finally:
        mcp_server.reset_session()


# ------------------------------------------------------------------ studio & probe hardening
def test_studio_triage_rejects_deep_json_and_long_note():
    assert studio.Handler.timeout == 30.0

    class DummyStudio:
        def triage(self, *_args):
            raise AssertionError("should not be called")

    responses: list[tuple[int, dict]] = []
    handler = studio.Handler.__new__(studio.Handler)
    handler.studio = DummyStudio()  # type: ignore[assignment]
    handler._json = lambda code, data: responses.append((code, data))  # type: ignore[method-assign]

    deep = b"[" * 550 + b"0" + b"]" * 550
    handler.headers = {"Content-Length": str(len(deep))}  # type: ignore[assignment]
    handler.rfile = io.BytesIO(deep)
    handler._triage()
    assert responses[-1][0] == 400

    long_body = json.dumps({"fingerprint": "a" * 32, "verdict": "confirmed", "note": "x" * 501}).encode("utf-8")
    handler.headers = {"Content-Length": str(len(long_body))}  # type: ignore[assignment]
    handler.rfile = io.BytesIO(long_body)
    handler._triage()
    assert responses[-1][0] == 400


def test_probe_canary_exclusive_and_graphql_handles_non_dict_schema():
    c = probe.Canary()
    try:
        assert c.server.allow_reuse_address is False
        assert c.server.daemon_threads is True
        assert c.server.RequestHandlerClass.timeout == 10.0  # type: ignore[attr-defined]
    finally:
        c.close()

    class FakeTarget:
        def request(self, *_a, **_kw):
            return 200, {}, json.dumps({"data": {"__schema": "not-a-dict"}}), 0.01

    class FakeRoute:
        framework = "graphql"
        path = "/graphql"

    p = probe.Prober.__new__(probe.Prober)
    p.t = FakeTarget()  # type: ignore[assignment]
    p.auth = {}
    p.all_routes = [FakeRoute()]  # type: ignore[list-item]
    probe._graphql(p, c) if False else None  # canary closed above; verify no crash with fresh dummy
    class DummyCanary:
        hits: list[str] = []
        url = "http://127.0.0.1:9/canary"
    probe._graphql(p, DummyCanary())  # must not raise


# ------------------------------------------------------------------ llm, review, impact, attest
def test_llm_model_validation_and_malformed_response(monkeypatch):
    for bad in ("gemini-2.5-flash/../../secret", "model?key=leak", "model#frag", "bad model", "m\r\n"):
        with pytest.raises(llm.LLMError, match="invalid"):
            llm.Provider("gemini", model=bad, api_key="k")

    p = llm.Provider("openai", model="gpt-4.1-mini", api_key="k")
    monkeypatch.setattr(llm, "_post", lambda *_a, **_kw: {"choices": [None]})
    with pytest.raises(llm.LLMError, match="unexpected OpenAI"):
        p.complete("hi")

    p_gem = llm.Provider("gemini", model="gemini-2.5-flash", api_key="k")
    monkeypatch.setattr(llm, "_post", lambda *_a, **_kw: {"candidates": [{"content": {"parts": ["bad"]}}]})
    with pytest.raises(llm.LLMError, match="unexpected Gemini"):
        p_gem.complete("hi")

    p_ant = llm.Provider("anthropic", model="claude-sonnet-5-5", api_key="k")
    monkeypatch.setattr(llm, "_post", lambda *_a, **_kw: {"content": ["bad"]})
    with pytest.raises(llm.LLMError, match="unexpected Anthropic"):
        p_ant.complete("hi")


def test_review_dynamic_fence_and_github_context_validation(tmp_path):
    f = Finding("BE001", "app.py", 1, "msg", "high", title="SQLi", why="why", fix="fix")
    c = review.comment_for(f, (1, 1, "const s = ````\nfoo\n````;"), "")
    assert "`````suggestion" in c["body"]

    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 1, "head": {"sha": "a" * 40}}}), encoding="utf-8")
    with pytest.raises(review.ReviewError, match="https"):
        review.github_context({
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_API_URL": "https://user:pass@api.github.com",
            "GITHUB_EVENT_PATH": str(ev),
        })


def test_impact_markdown_neutralises_mentions_and_html_comments():
    rep = {
        "base": "main",
        "score": {"base": 90, "head": 80},
        "controls_weakened": [],
        "routes_weakened": [{
            "methods": ["GET"], "path": "/@admin <!-- fake -->",
            "file": "a.py", "line": 1, "was": "@auth",
        }],
        "new_unauthenticated_routes": [],
        "new_agent_tools": [],
        "new_tool_actions": [],
        "new_capabilities": [],
        "dependencies": {"added": [], "removed": [], "changed": []},
        "new_attack_paths": [],
        "new_findings": [],
        "resolved_findings": [],
    }
    md = impact.to_markdown(rep)
    assert "<!-- fake -->" not in md
    assert "@admin" not in md
    assert "@<!-- -->admin" in md


def test_attest_limits_signatures_guards_types_and_strips_at_in_password():
    assert attest._strip_remote_creds("https://user:p@ss@github.com/org/repo.git") == "https://github.com/org/repo.git"
    assert attest._strip_remote_creds("git@github.com:org/repo.git") == "https://github.com/org/repo.git"

    stmt = {
        "_type": attest.STATEMENT_TYPE,
        "predicateType": attest.PREDICATE_TYPE,
        "subject": [],
        "predicate": {"verificationResult": "PASSED"},
    }
    payload = base64.b64encode(json.dumps(stmt).encode("utf-8")).decode("ascii")
    with pytest.raises(attest.AttestError, match="too many signatures"):
        attest.verify({"payloadType": attest.PAYLOAD_TYPE, "payload": payload, "signatures": [{}] * 17})

    with pytest.raises(attest.AttestError, match="malformed sigstoreBundle"):
        attest.verify(
            {"payloadType": attest.PAYLOAD_TYPE, "payload": payload,
             "signatures": [{"keyid": "sigstore", "sigstoreBundle": "not-a-dict"}]},
            cert_identity="id",
            cert_issuer="https://accounts.google.com",
        )

    bad_stmt = {
        "_type": attest.STATEMENT_TYPE,
        "predicateType": attest.PREDICATE_TYPE,
        "subject": [],
        "predicate": "not-a-dict",
    }
    bad_payload = base64.b64encode(json.dumps(bad_stmt).encode("utf-8")).decode("ascii")
    with pytest.raises(attest.AttestError, match="no verificationResult"):
        attest.verify({"payloadType": attest.PAYLOAD_TYPE, "payload": bad_payload, "signatures": []}, allow_unsigned=True)


# ------------------------------------------------------------------ supaprobe, secretverify, bundle, reports, fix, scancache, plugins
def test_supaprobe_and_secretverify_edge_cases():
    b64_list = base64.urlsafe_b64encode(b'["not","a","dict"]').decode("ascii").rstrip("=")
    assert supaprobe.jwt_role(f"h.{b64_list}.s") == ""

    assert secretverify.check("github", "ghp_bad\r\nInjected: 1")[0] == "unknown"
    status, _ = secretverify.check("slack", "xoxb-fake", fetch=lambda _r: (200, b'["list"]'))
    assert status == "unknown"
    with pytest.raises(ValueError, match="non-official"):
        secretverify._request("github", "https://api.github.com:444/user", {})


def test_bundle_import_checks_manifest_size_field(tmp_path):
    raw_data = b"not-used"
    manifest = {
        "format": bundle.FORMAT,
        "vibeaudit": "1.0.0",
        "created": "2026-01-01T00:00:00+00:00",
        "files": {
            "data/retired_models.txt": {
                "sha256": hashlib.sha256(raw_data).hexdigest(),
                "size": len(raw_data) + 99,
            }
        },
    }
    zpath = tmp_path / "bad_size.zip"
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("data/retired_models.txt", raw_data)
    with pytest.raises(bundle.BundleError, match="size in the manifest"):
        bundle.import_bundle(zpath, lambda _m: None)


def test_docexport_pdf_and_report_md_strip_control_chars():
    pdf = docexport.to_pdf("line1\x00\x07\x1b(test)")
    assert b"\x00(" not in pdf and b"\x1b" not in pdf
    assert "\r" not in report._md("hello\r\nworld")
    assert "\r" not in report._code("a\r\nb")


def test_fix_patches_skips_symlink_outside_root(tmp_path, monkeypatch):
    class DummyProvider:
        requests = 0

        def complete(self, _prompt):
            raise AssertionError("must not call provider for skipped file")

    f = Finding("BE001", "app.py", 1, "sqli", "high", title="SQLi", category="backend", source="vibeaudit")
    monkeypatch.setattr(
        fix,
        "read_confined_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    diff, count = fix.patches(tmp_path, [(f, "no codemod")], DummyProvider(), 1, lambda _m: None)
    assert diff == "" and count == 0


def test_scancache_disk_unchanged_rejects_excessive_entries(tmp_path):
    class DummyProject:
        root = tmp_path

    with pytest.raises(ValueError, match="bounded list"):
        scancache._disk_unchanged(DummyProject(), [[]] * (scancache.MAX_DISK_FACTS + 1))  # type: ignore[arg-type]


def test_plugins_load_cleans_sys_modules_on_failure(tmp_path):
    bad = tmp_path / "broken_plugin_xyz.py"
    bad.write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    before = set(sys.modules)
    with pytest.raises(RuntimeError, match="boom"):
        plugins.load(str(bad))
    after = set(sys.modules)
    assert not {m for m in (after - before) if m.startswith("vibeaudit_plugin_")}


def test_action_yml_hardens_git_and_bot_comment_check():
    text = Path("action.yml").read_text(encoding="utf-8")
    assert "core.fsmonitor=false" in text
    assert "--no-ext-diff --no-textconv" in text
    assert '.user.type == "Bot"' in text
    assert '"${cfg[@]}"' in text
    assert '"${base_flag[@]}"' in text
