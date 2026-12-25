"""SSRF and DNS-rebinding regression suite for store.resolve_safe_ips, open_safe_https, and open_no_redirect."""
from __future__ import annotations

import email.message
import io
import socket
import ssl
import urllib.error
import urllib.request

import pytest

from vibeaudit import store


def _addrinfo(ip: str, port: int = 443):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sa = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
    return (fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sa)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104 - test input, not a bind
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "localhost",
        "sub.localhost",
        "localhost.",
    ],
)
def test_resolve_safe_ips_rejects_private_loopback_and_mapped_ipv6(ip):
    with pytest.raises(urllib.error.URLError):
        store.resolve_safe_ips(ip, 443, allow_private=False)


def test_resolve_safe_ips_rejects_mixed_public_and_private_records(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [_addrinfo("93.184.216.34"), _addrinfo("169.254.169.254")],
    )
    with pytest.raises(urllib.error.URLError, match="private or loopback"):
        store.resolve_safe_ips("dual.example.com", 443, allow_private=False)


def test_resolve_safe_ips_rejects_empty_host_and_dns_failure(monkeypatch):
    with pytest.raises(urllib.error.URLError, match="empty host"):
        store.resolve_safe_ips("", 443, allow_private=False)

    def boom(*_a, **_kw):
        raise OSError("temporary failure")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    with pytest.raises(urllib.error.URLError, match="cannot resolve"):
        store.resolve_safe_ips("nx.example.com", 443, allow_private=False)


def test_pinned_https_handler_resolves_once_and_pins_ip_with_sni(monkeypatch):
    """Simulate classic DNS rebinding: call 1 returns public IP, call 2 would return 127.0.0.1."""
    dns_calls: list[str] = []
    connected_to: list[tuple[str, int]] = []
    sni_hosts: list[str | None] = []

    def fake_getaddrinfo(host, port, proto=0):
        dns_calls.append(host)
        if len(dns_calls) == 1:
            return [_addrinfo("93.184.216.34", port)]
        return [_addrinfo("127.0.0.1", port)]

    class FakeSock:
        def __init__(self):
            self.closed = False

        def settimeout(self, _t):
            pass

        def makefile(self, *_a, **_kw):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

        def sendall(self, _data):
            pass

        def close(self):
            self.closed = True

    class FakeSSLContext:
        post_handshake_auth = None
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def set_alpn_protocols(self, _protocols):
            pass

        def wrap_socket(self, sock, server_hostname=None):
            sni_hosts.append(server_hostname)
            return sock

    def fake_create_connection(addr, timeout=None, source_address=None):
        connected_to.append(addr)
        return FakeSock()

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(ssl, "create_default_context", lambda: FakeSSLContext())
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda: FakeSSLContext())

    req = urllib.request.Request("https://rebind.example.com/data")
    resp = store.open_safe_https(req, timeout=5.0, max_redirects=2)
    try:
        assert resp.read(16) == b"ok"
    finally:
        resp.close()

    assert dns_calls == ["rebind.example.com"]
    assert connected_to == [("93.184.216.34", 443)]
    assert sni_hosts == ["rebind.example.com"]


def test_open_safe_https_blocks_http_scheme_and_downgrade(monkeypatch):
    with pytest.raises(ValueError, match="https"):
        store.open_safe_https(urllib.request.Request("http://example.com/x"), timeout=5.0)

    handler = store.SafeHttpsRedirectHandler._build_base(max_redirects=3)()
    orig = urllib.request.Request("https://api.example.com/a", headers={"Authorization": "Bearer secret"})
    for bad in (
        "http://api.example.com/downgrade",
        "https://127.0.0.1/admin",
        "https://localhost./admin",
        "https://[::1]/admin",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(urllib.error.URLError, match="unsafe redirect"):
            handler.redirect_request(orig, io.BytesIO(b""), 302, "Found", email.message.Message(), bad)


def test_cross_origin_redirect_strips_all_sensitive_headers(monkeypatch):
    monkeypatch.setattr(store, "_is_blocked_redirect_host", lambda _h: False)
    handler = store.SafeHttpsRedirectHandler._build_base(max_redirects=3)()
    headers = {
        "Authorization": "Bearer top-secret",
        "Proxy-Authorization": "Basic abc",
        "Cookie": "sid=xyz",
        "X-API-Key": "k1",
        "X-Goog-Api-Key": "k2",
        "X-Auth-Token": "t1",
        "X-Access-Token": "t2",
        "X-GitHub-Token": "ghp_x",
        "User-Agent": "vibeaudit-test",
    }
    orig = urllib.request.Request("https://origin-a.example.com/v1", headers=headers)
    same = handler.redirect_request(orig, io.BytesIO(b""), 302, "Found", email.message.Message(), "https://origin-a.example.com/v2")
    assert same is not None
    assert {k.lower() for k, _ in same.header_items()} >= {"authorization", "cookie", "x-api-key"}

    cross = handler.redirect_request(orig, io.BytesIO(b""), 302, "Found", email.message.Message(), "https://origin-b.example.com/v2")
    assert cross is not None
    cross_hdrs = {k.lower() for k, _ in cross.header_items()}
    assert not (cross_hdrs & store._SENSITIVE_REDIRECT_HEADERS)
    assert "user-agent" in cross_hdrs


def test_open_no_redirect_allow_private_false_blocks_private_and_http(monkeypatch):
    with pytest.raises(ValueError, match="https"):
        store.open_no_redirect(urllib.request.Request("http://127.0.0.1:8080/x"), timeout=5.0, allow_private=False)

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_kw: [_addrinfo("127.0.0.1")])
    with pytest.raises(urllib.error.URLError, match="private or loopback"):
        store.open_no_redirect(urllib.request.Request("https://evil.example.com/x"), timeout=5.0, allow_private=False)
