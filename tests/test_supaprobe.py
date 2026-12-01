"""`vibeaudit probe --supabase` against a local stand-in for Supabase's REST and storage APIs."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vibeaudit.cli import main
from vibeaudit.supaprobe import SupabaseProbe, jwt_role


def _jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{enc({'alg': 'HS256'})}.{enc({'role': role, 'iss': 'supabase'})}.c2lnbmF0dXJlc2lnbmF0dXJl"


class Fake(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        Fake.seen.append((self.command, self.path))
        if self.path.startswith("/rest/v1/profiles?"):
            body = [{"id": 1, "email": "a@example.com"}]
        elif self.path.startswith("/rest/v1/products?"):
            body = [{"id": 1, "name": "Mug", "price": 9}]  # a public catalogue
        elif self.path.startswith("/rest/v1/posts?"):
            body = []  # RLS hides every row
        elif self.path == "/storage/v1/bucket":
            body = [{"name": "avatars", "public": True}, {"name": "private", "public": False}]
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)


def _server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_probe_finds_readable_tables_public_buckets_and_never_writes():
    srv = _server()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        found = SupabaseProbe(url, _jwt("anon"), rate=1000).run(["profiles", "posts", "products"])
        msgs = [(f.rule_id, f.message) for f in found]
        assert any(r == "AUTH005" and "`profiles`" in m and "email" in m and "a@example.com" not in m for r, m in msgs)
        sev = {f.message.split("`")[1]: f.severity for f in found if f.rule_id == "AUTH005"}
        assert sev == {"profiles": "critical", "products": "medium"}  # personal columns make it a leak
        assert not any("`posts`" in m for _, m in msgs)  # empty result: RLS works or no rows
        assert any(r == "AUTH006" and "avatars" in m for r, m in msgs) and not any("`private`" in m for _, m in msgs)
        assert {c for c, _ in Fake.seen} == {"GET"} and all("limit=1" in p for c, p in Fake.seen if "/rest/" in p)
    finally:
        srv.shutdown()


def test_service_role_key_is_flagged_and_cli_requires_ownership_for_remote(tmp_path, capsys):
    assert jwt_role(_jwt("service_role")) == "service_role"
    srv = _server()
    try:
        found = SupabaseProbe(f"http://127.0.0.1:{srv.server_address[1]}", _jwt("service_role"), rate=1000).run([])
        assert any(f.rule_id == "SEC009" for f in found)
    finally:
        srv.shutdown()
    code = main(["probe", "--supabase", "--supabase-url", "https://abcdefghijklmnop.supabase.co", "--anon-key",
                 _jwt("anon"), "--path", str(tmp_path)])
    assert code == 2 and "--i-own-this-target" in capsys.readouterr().err
