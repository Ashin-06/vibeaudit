"""Regression tests for surface hardening across HTTP redirects, bounds, archives, external staging, studio, and LSP."""
from __future__ import annotations

import http.client
import io
import json
import os
import tarfile
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from vibeaudit import bundle, deps, external, gitdiff, impact, lsp, store, studio
from vibeaudit.scanner import Options


# ------------------------------------------------------------------ safe HTTPS redirects
def test_safe_https_redirect_rejects_downgrade_and_strips_cross_origin_secrets():
    handler = store.SafeHttpsRedirectHandler._build_base(max_redirects=2)()
    assert handler.max_redirections == 2

    req = urllib.request.Request(
        "https://api.example.com/v1/pkg",
        headers={
            "Authorization": "Bearer secret-token",
            "Cookie": "session=abc",
            "Proxy-Authorization": "Basic xyz",
            "X-Api-Key": "k-123",
            "X-Goog-Api-Key": "g-456",
            "User-Agent": "vibeaudit-test",
            "Accept": "application/json",
        },
    )

    for bad_dest in (
        "http://api.example.com/v1/pkg",
        "http://127.0.0.1:8080/internal",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@other.example/p",
        "https://other.example/p\r\nInjected: 1",
    ):
        with pytest.raises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, bad_dest)

    same = handler.redirect_request(req, None, 302, "Found", {}, "https://api.example.com/v2/pkg")
    assert same is not None
    assert {k.lower(): v for k, v in same.header_items()}["authorization"] == "Bearer secret-token"

    cross = handler.redirect_request(req, None, 302, "Found", {}, "https://cdn.other.example/v2/pkg")
    assert cross is not None
    lower_hdrs = {k.lower() for k, _ in cross.header_items()}
    assert not (lower_hdrs & {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-goog-api-key"})
    assert "user-agent" in lower_hdrs and "accept" in lower_hdrs


def test_open_safe_https_enforces_max_redirects(monkeypatch):
    import email.message

    handler_cls = store.SafeHttpsRedirectHandler._build_base(max_redirects=2)
    seen_urls: list[str] = []

    class LoopHandler(urllib.request.BaseHandler):
        handler_order = 100

        def https_open(self, req):
            seen_urls.append(req.full_url)
            hdrs = email.message.Message()
            hdrs["Location"] = req.full_url + "/next"
            return self.parent.error("http", req, io.BytesIO(b""), 302, "Found", hdrs)

    opener = urllib.request.build_opener(handler_cls(), LoopHandler())
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: opener)
    req = urllib.request.Request("https://api.example.com/start")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        store.open_safe_https(req, timeout=5.0, max_redirects=2)
    assert exc_info.value.code == 302
    assert len(seen_urls) == 3  # initial + 2 redirects, 3rd redirect rejected by max_redirections=2


# ------------------------------------------------------------------ deps bounded JSON reads
def test_deps_get_json_rejects_oversized_response_and_unsafe_redirect(monkeypatch):
    class OversizedResp:
        status = 200

        def __init__(self, body: bytes):
            self.body = body

        def read(self, n: int = -1) -> bytes:
            return self.body if n is None or n < 0 else self.body[:n]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    deps.BREAKER.reset()
    monkeypatch.setattr(deps, "MAX_JSON_RESPONSE", 64)
    monkeypatch.setattr(deps.time, "sleep", lambda _s: None)
    monkeypatch.setattr(deps, "open_safe_https", lambda _req, timeout=10: OversizedResp(b'{"a": "' + b"x" * 200 + b'"}'))
    assert deps._get_json("https://pypi.org/pypi/requests/json") == (0, None)

    deps.BREAKER.reset()

    def unsafe_redir(_req, timeout=10):
        raise urllib.error.URLError("unsafe redirect destination: https only")

    monkeypatch.setattr(deps, "open_safe_https", unsafe_redir)
    assert deps._get_json("https://pypi.org/pypi/requests/json") == (0, None)


# ------------------------------------------------------------------ bundle dump & download hardening
def _make_osv_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, payload in entries.items():
            z.writestr(name, payload)
    return buf.getvalue()


def test_bundle_build_index_rejects_member_and_uncompressed_caps(monkeypatch):
    sample = json.dumps({
        "id": "PYSEC-2026-1",
        "summary": "demo",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-pkg"}, "versions": ["1.0.0"]}],
    }).encode("utf-8")
    good_zip = _make_osv_zip({"a.json": sample})
    gz, counts = bundle.build_index(good_zip, "PyPI")
    assert counts["used"] == 1 and len(gz) > 0

    many_zip = _make_osv_zip({f"a{i}.json": b"{}" for i in range(4)})
    monkeypatch.setattr(bundle, "MAX_DUMP_MEMBERS", 3)
    with pytest.raises(bundle.BundleError, match="too many entries"):
        bundle.build_index(many_zip, "PyPI")

    monkeypatch.undo()
    big_zip = _make_osv_zip({"a.json": sample, "b.json": sample})
    monkeypatch.setattr(bundle, "MAX_DUMP_UNCOMPRESSED", len(sample) + 5)
    with pytest.raises(bundle.BundleError, match="uncompressed size"):
        bundle.build_index(big_zip, "PyPI")


def test_bundle_download_uses_safe_https_and_caps_size(monkeypatch):
    class Resp:
        def __init__(self, body: bytes):
            self.body = body

        def read(self, n: int = -1) -> bytes:
            return self.body if n is None or n < 0 else self.body[:n]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(bundle, "MAX_DUMP", 16)
    monkeypatch.setattr(bundle, "open_safe_https", lambda _req, timeout=300: Resp(b"x" * 32))
    with pytest.raises(bundle.BundleError, match="larger than expected"):
        bundle._download("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip")


# ------------------------------------------------------------------ impact tar extraction bounds
def _tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_impact_safe_tar_members_enforces_paths_and_caps(monkeypatch):
    raw = _tar_bytes([
        ("safe/app.py", b"x = 1\n"),
        ("../escape.py", b"bad"),
        ("/abs.py", b"bad"),
        ("C:drive.py", b"bad"),
    ])
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        members = impact._safe_tar_members(tar)
        assert [m.name for m in members] == ["safe/app.py"]

    monkeypatch.setattr(impact, "MAX_ARCHIVE_MEMBERS", 2)
    many = _tar_bytes([(f"f{i}.py", b"x") for i in range(3)])
    with tarfile.open(fileobj=io.BytesIO(many)) as tar, pytest.raises(gitdiff.DiffError, match="file count"):
        impact._safe_tar_members(tar)

    monkeypatch.undo()
    monkeypatch.setattr(impact, "MAX_ARCHIVE_MEMBER_BYTES", 8)
    big = _tar_bytes([("big.py", b"x" * 16)])
    with tarfile.open(fileobj=io.BytesIO(big)) as tar, pytest.raises(gitdiff.DiffError, match="oversized file"):
        impact._safe_tar_members(tar)

    monkeypatch.undo()
    monkeypatch.setattr(impact, "MAX_ARCHIVE_TOTAL_BYTES", 10)
    tot = _tar_bytes([("a.py", b"123456"), ("b.py", b"123456")])
    with tarfile.open(fileobj=io.BytesIO(tot)) as tar, pytest.raises(gitdiff.DiffError, match="uncompressed size"):
        impact._safe_tar_members(tar)


# ------------------------------------------------------------------ external path & semgrep staging hardening
def test_external_run_tool_resolves_dash_prefixed_root(tmp_path, monkeypatch):
    weird = tmp_path / "-weird-root"
    weird.mkdir()
    (weird / "app.py").write_text("x = 1\n", encoding="utf-8")
    seen_cmds: list[list[str]] = []

    def fake_run(cmd, cwd=None):
        seen_cmds.append(list(cmd))
        return "{}"

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(external, "_run", fake_run)
    external.run_tool("bandit", Path("-weird-root"), no_config=True)
    assert seen_cmds
    assert "-weird-root" not in seen_cmds[0]
    assert str(weird.resolve()) in seen_cmds[0]


def test_external_stage_semgrep_tree_omits_configs_and_skips_links(tmp_path, monkeypatch):
    src = tmp_path / "repo"
    dest = tmp_path / "stage"
    src.mkdir()
    (src / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (src / ".semgrepignore").write_text("*.py\n", encoding="utf-8")
    (src / ".semgrep.yml").write_text("rules: []\n", encoding="utf-8")

    err = external._stage_semgrep_tree(src, dest)
    assert err is None
    assert (dest / "app.py").read_text(encoding="utf-8") == "print('ok')\n"
    assert (dest / ".semgrepignore").read_text(encoding="utf-8") == ""
    assert not (dest / ".semgrep.yml").exists()

    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    link = src / "link.py"
    try:
        os.symlink(outside, link)
    except OSError:
        link_created = False
    else:
        link_created = True

    dest2 = tmp_path / "stage2"
    assert external._stage_semgrep_tree(src, dest2) is None
    if link_created:
        assert not (dest2 / "link.py").exists()

    monkeypatch.setattr(external, "MAX_ISOLATION_STAGE_BYTES", 5)
    assert external._stage_semgrep_tree(src, tmp_path / "stage3") == "repository exceeded staging limit"


# ------------------------------------------------------------------ studio Origin / Sec-Fetch-Site / TE hardening
def test_studio_rejects_cross_origin_and_transfer_encoding(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    st = studio.Studio(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False))
    srv = studio.make_server(st, 0, token="studio-test-token")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        base_hdrs = {"Host": f"127.0.0.1:{port}", "X-Studio-Token": "studio-test-token"}

        def _req(method: str, path: str, extra: dict[str, str], body: bytes | None = None) -> int:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            hdrs = {**base_hdrs, **extra}
            conn.request(method, path, body=body, headers=hdrs)
            status = conn.getresponse().status
            conn.close()
            return status

        assert _req("GET", "/api/scan", {"Origin": "https://evil.example"}) == 403
        assert _req("GET", "/api/scan", {"Sec-Fetch-Site": "cross-site"}) == 403
        assert _req("POST", "/api/triage", {"Origin": "https://evil.example"}, b"{}") == 403
        assert _req("POST", "/api/triage", {"Transfer-Encoding": "chunked"}, b"0\r\n\r\n") == 400
        assert _req("GET", "/api/scan", {"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"}) == 200
        assert _req("GET", "/", {"Sec-Fetch-Site": "none"}) == 200
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------------------ LSP open-document & didChange caps
def test_lsp_enforces_didchange_size_and_total_open_doc_caps(tmp_path, monkeypatch):
    srv = lsp.Server(io.BytesIO())
    srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": tmp_path.as_uri()}})

    monkeypatch.setattr(lsp, "MAX_MESSAGE", 32)
    uri_a = (tmp_path / "a.py").as_uri()
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri_a, "text": "x = 1\n"}}})
    assert srv.docs["a.py"] == "x = 1\n"
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didChange",
                "params": {"textDocument": {"uri": uri_a}, "contentChanges": [{"text": "y = '" + "a" * 80 + "'\n"}]}})
    assert srv.docs["a.py"] == "x = 1\n"  # oversized didChange dropped

    monkeypatch.undo()
    monkeypatch.setattr(lsp, "MAX_OPEN_DOCS", 2)
    uri_b = (tmp_path / "b.py").as_uri()
    uri_c = (tmp_path / "c.py").as_uri()
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri_b, "text": "b = 1\n"}}})
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri_c, "text": "c = 1\n"}}})
    assert set(srv.docs) == {"a.py", "b.py"}

    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didClose",
                "params": {"textDocument": {"uri": uri_b}}})
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri_c, "text": "c = 1\n"}}})
    assert set(srv.docs) == {"a.py", "c.py"}

    monkeypatch.undo()
    monkeypatch.setattr(lsp, "MAX_TOTAL_DOC_BYTES", 20)
    uri_d = (tmp_path / "d.py").as_uri()
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri_d, "text": "d" * 15}}})
    assert "d.py" not in srv.docs
