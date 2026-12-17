"""Phase 4 tests: isolated dynamic verification, hardened Docker isolation args, and reproducible test generation."""
import ast
import http.server
import threading
import urllib.parse
import urllib.request

import pytest

from vibeaudit.model import Finding, Route
from vibeaudit.verify import (
    CONFIRMED,
    REFUTED,
    Verifier,
    docker_isolation_command,
    make_target,
    reproducible_test_case,
)


def _start_local_server():
    canary_hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            origin = self.headers.get("Origin")
            if parsed.path == "/admin/panel":
                body = b"admin panel stats"
                self.send_response(200)
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif parsed.path.startswith("/notes/"):
                if not self.headers.get("Authorization"):
                    self.send_response(401)
                    self.end_headers()
                    return
                nid = parsed.path.rsplit("/", 1)[-1]
                body = f"secret note payload for record {nid}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif parsed.path == "/redirect":
                nxt = (qs.get("next") or ["/"])[0]
                self.send_response(302)
                self.send_header("Location", nxt)
                self.end_headers()
            elif parsed.path == "/proxy":
                target = (qs.get("url") or [""])[0]
                canary_hits.append(target)
                try:
                    with urllib.request.urlopen(target, timeout=2) as r:
                        data = r.read()
                except Exception:
                    data = b"err"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404)
                self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def test_dynamic_verify_auth_idor_ssrf_redirect_cors():
    srv, port = _start_local_server()
    try:
        base_url = f"http://127.0.0.1:{port}"
        target = make_target(base_url, allow_host="")
        routes = [
            Route("app.py", 10, "/admin/panel", ["GET"], "def admin(): pass", "flask", False, []),
            Route("app.py", 20, "/notes/<id>", ["GET"], "def note(id): pass", "flask", True, ["id"]),
            Route("app.py", 30, "/redirect", ["GET"], "def redir(): pass", "flask", False, []),
            Route("app.py", 40, "/proxy", ["GET"], "def proxy(): return request.args.get('url')", "flask", False, ["url"]),
        ]
        findings = [
            Finding("AUTH029", "app.py", 10, "missing auth", "high"),
            Finding("AUTH027", "app.py", 20, "idor", "high"),
            Finding("BE008", "app.py", 30, "open redirect", "high"),
            Finding("BE005", "app.py", 40, "ssrf", "high"),
            Finding("BE012", "app.py", 10, "cors", "medium"),
        ]
        v = Verifier(
            target,
            routes,
            user1={"Authorization": "Bearer u1"},
            user2={"Authorization": "Bearer u2"},
            other_tenant={"Authorization": "Bearer other"},
            admin={"Authorization": "Bearer admin"},
        )
        v.run(findings)
        out = {f.rule_id: f.verification for f in findings}
        assert out["AUTH029"]["status"] == CONFIRMED
        assert out["AUTH029"]["evidence"] and "admin panel stats" in str(out["AUTH029"]["evidence"])
        assert out["AUTH027"]["status"] == CONFIRMED
        assert out["AUTH027"]["evidence"] and "secret note payload" in str(out["AUTH027"]["evidence"])
        assert out["BE008"]["status"] == CONFIRMED
        assert out["BE008"]["evidence"] and "location" in str(out["BE008"]["evidence"]).lower()
        assert out["BE005"]["status"] == CONFIRMED
        assert out["BE005"]["evidence"]
        assert out["BE012"]["status"] == CONFIRMED
        assert out["BE012"]["evidence"] and "access-control-allow-origin" in str(out["BE012"]["evidence"]).lower()
        assert out["BE008"]["status"] != REFUTED
    finally:
        srv.shutdown()
        srv.server_close()


def test_docker_isolation_command_and_reproducible_test_case():
    cmd = docker_isolation_command("myapp:latest", 8080, ["python", "app.py"], mem_limit="256m", pids_limit=64)
    assert cmd[:4] == ["docker", "run", "--rm", "--read-only"]
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--user=65534:65534" in cmd
    assert "--memory=256m" in cmd and "--pids-limit=64" in cmd
    assert "127.0.0.1:8080:8080" in cmd

    with pytest.raises(ValueError):
        docker_isolation_command("bad;image", 8080)
    with pytest.raises(ValueError):
        docker_isolation_command("myapp:latest", 70000)

    f = Finding("AUTH029", "routes/admin.py", 12, "Missing auth", "high")
    src = reproducible_test_case(
        f,
        {"check": "auth", "method": "GET", "path": "/admin/panel", "target": "http://127.0.0.1:8080", "detail": "200 OK"},
    )
    tree = ast.parse(src)
    assert any(isinstance(n, ast.FunctionDef) and n.name.startswith("test_reproduce_auth029") for n in tree.body)
    assert "127.0.0.1" in src and "/admin/panel" in src
