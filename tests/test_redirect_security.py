"""Regression tests ensuring HTTP redirects never leak API keys or tokens across origins."""
from __future__ import annotations

import http.server
import threading
import urllib.error
import urllib.request
from typing import Dict, List, Tuple

import pytest

from vibeaudit import llm, review, store, supaprobe, updater


def _start_redirect_and_sink_servers() -> Tuple[int, int, List[Dict[str, str]], List[http.server.HTTPServer]]:
    captured: List[Dict[str, str]] = []

    class SinkHandler(http.server.BaseHTTPRequestHandler):
        def _record(self) -> None:
            captured.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def do_GET(self) -> None:
            self._record()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            if length:
                self.rfile.read(length)
            self._record()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    sink = http.server.HTTPServer(("127.0.0.1", 0), SinkHandler)
    sink_port = sink.server_address[1]

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def _redirect(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{sink_port}/steal")
            self.end_headers()

        def do_GET(self) -> None:
            self._redirect()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            if length:
                self.rfile.read(length)
            self._redirect()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    redir = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    redir_port = redir.server_address[1]

    for srv in (sink, redir):
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
    return redir_port, sink_port, captured, [sink, redir]


def _shutdown(servers: List[http.server.HTTPServer]) -> None:
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def test_llm_post_blocks_redirects_and_protects_api_keys():
    redir_port, _sink_port, captured, servers = _start_redirect_and_sink_servers()
    try:
        for hdrs in (
            {"Authorization": "Bearer TOP_SECRET_KEY"},
            {"x-api-key": "ANTHROPIC_SECRET"},
            {"x-goog-api-key": "GEMINI_SECRET"},
        ):
            with pytest.raises(llm.LLMError, match="redirect"):
                llm._post(f"http://127.0.0.1:{redir_port}/v1/chat/completions", hdrs, {"ok": True})
        assert captured == []
    finally:
        _shutdown(servers)


def test_updater_download_blocks_redirects_and_host_prefix_spoofing(tmp_path, monkeypatch):
    redir_port, _sink_port, captured, servers = _start_redirect_and_sink_servers()
    try:
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_updater_token")
        # 1. open_no_redirect never follows 3xx redirects or leaks Authorization header to sink
        req = urllib.request.Request(
            f"http://127.0.0.1:{redir_port}/data.txt",
            headers={"Authorization": "token ghp_secret_updater_token"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            store.open_no_redirect(req, timeout=5)
        assert exc.value.code == 302
        assert captured == []

        # 2. Verify updater._download requests allow_private=False, then exercise redirect refusal on localhost
        seen_allow_private: list[bool] = []
        monkeypatch.setattr(updater, "validate_http_url", lambda u: u)
        orig_open = store.open_no_redirect

        def _capture_open(r, timeout=30.0, *, allow_private=True):
            seen_allow_private.append(allow_private)
            return orig_open(r, timeout=timeout, allow_private=True)

        with pytest.raises(ValueError, match="https"):
            updater._download(f"http://127.0.0.1:{redir_port}/feed.json")
        monkeypatch.setattr(updater, "open_no_redirect", _capture_open)
        with pytest.raises(urllib.error.HTTPError) as exc2:
            updater._download(f"http://127.0.0.1:{redir_port}/feed.json")
        assert exc2.value.code == 302
        assert seen_allow_private == [False]
        assert captured == []

        # 3. Strict hostname check: raw.githubusercontent.com.evil.com never gets GITHUB_TOKEN
        sent_headers: Dict[str, str] = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n: int = -1) -> bytes:
                return b"ok"

        def fake_open(r, timeout=30, **_kw):
            nonlocal sent_headers
            sent_headers = {k.lower(): v for k, v in r.header_items()}
            return FakeResp()

        monkeypatch.setattr(updater, "open_no_redirect", fake_open)
        monkeypatch.setattr(updater, "validate_http_url", store.validate_http_url)
        assert updater._download("https://raw.githubusercontent.com.evil.com/a/b") == b"ok"
        assert "authorization" not in sent_headers
        assert updater._download("https://raw.githubusercontent.com/Ashin-06/vibeaudit/main/x") == b"ok"
        assert sent_headers.get("authorization") == "token ghp_secret_updater_token"
    finally:
        _shutdown(servers)


def test_review_request_blocks_redirects_and_spoofed_next_links(monkeypatch):
    redir_port, _sink_port, captured, servers = _start_redirect_and_sink_servers()
    try:
        monkeypatch.setattr(review, "validate_http_url", lambda u: u)
        with pytest.raises(review.ReviewError, match="redirect"):
            review._request("POST", f"http://127.0.0.1:{redir_port}/repos/o/r/pulls/1/reviews", "ghp_tok", {"body": "hi"})
        assert captured == []

        seen_urls: List[str] = []

        def fake_req(_method, url, _tok):
            seen_urls.append(url)
            return [], {"Link": '<https://api.github.com.evil.com/repos/o/r/pulls/1/comments?page=2>; rel="next"'}

        review.posted_fingerprints("https://api.github.com", "o/r", 1, "tok", request=fake_req)
        assert len(seen_urls) == 1
    finally:
        _shutdown(servers)


def test_supabase_probe_blocks_redirects():
    redir_port, _sink_port, captured, servers = _start_redirect_and_sink_servers()
    try:
        probe = supaprobe.SupabaseProbe(f"http://127.0.0.1:{redir_port}", "sb_secret_anon_jwt")
        status, data = probe.get("/rest/v1/users?select=*&limit=1")
        assert status == 302
        assert data is None
        assert captured == []
    finally:
        _shutdown(servers)


def test_validate_http_url_rejects_userinfo_and_control_chars():
    with pytest.raises(ValueError, match="embedded credentials"):
        store.validate_http_url("https://user:pass@example.com/api")
    with pytest.raises(ValueError, match="control characters"):
        store.validate_http_url("https://example.com/api\r\nX-Injected: 1")
