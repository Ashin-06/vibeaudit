"""Studio API: token and Host checks on every route, input validation, and concurrent requests."""
from __future__ import annotations

import http.client
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from vibeaudit import studio
from vibeaudit.scanner import Options

APP = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.get('/f')\ndef f():\n" \
      "    os.system('ls ' + request.args.get('d', ''))\n    return 'ok'\n"


@pytest.fixture()
def server(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    srv = studio.make_server(studio.Studio(str(tmp_path), Options(offline=True, external="none", cache=False)), token="t" * 32)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def call(srv, method, path, token="t" * 32, host=None, body=None):
    port = srv.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if token is not None:
        headers["X-Studio-Token"] = token
    data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        headers["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    out = r.status, r.read()
    c.close()
    return out


@pytest.mark.parametrize("method,path", [("GET", "/api/scan"), ("GET", "/api/code?file=app.py&line=1"),
                                         ("POST", "/api/rescan"), ("POST", "/api/triage")])
def test_auth_on_every_api_route(server, method, path):
    assert call(server, method, path, token=None)[0] == 403
    assert call(server, method, path, token="t" * 31 + "u")[0] == 403
    assert call(server, method, path, token="\u00e9" * 32)[0] == 403
    assert call(server, method, path, host="evil.example:80")[0] == 403


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b"x" * 5000, {"fingerprint": "../../etc", "verdict": "confirmed"},
                                  {"fingerprint": "a" * 32, "verdict": "drop table"}, {"fingerprint": "a" * 32, "verdict": "accepted",
                                                                                      "expires": "tomorrow"},
                                  {"fingerprint": ["a"], "verdict": "accepted"}, {"fingerprint": "a" * 32, "verdict": "accepted", "note": 5}])
def test_triage_validation(server, body):
    assert call(server, "POST", "/api/triage", body=body)[0] in (400, 404)


@pytest.mark.parametrize("path", ["/api/code?file=../../etc/passwd&line=1", "/api/code?file=C:\\Windows\\win.ini&line=1",
                                  "/api/code?file=app.py&line=-1", "/api/code?file=app.py&line=99999999999",
                                  "/api/explain?fingerprint=zz", "/api/code?" + "&".join(f"a{i}=1" for i in range(50))])
def test_no_path_or_bad_query_reaches_the_disk(server, path):
    assert call(server, "GET", path)[0] in (400, 404)


def test_concurrent_reads_rescans_and_triage(server):
    status, raw = call(server, "GET", "/api/scan")
    fps = [f["fingerprint"] for f in json.loads(raw)["findings"] if f["severity"] != "critical"]
    jobs = [("GET", "/api/scan", None)] * 12 + [("POST", "/api/rescan", None)] * 4
    jobs += [("POST", "/api/triage", {"fingerprint": fp, "verdict": "accepted", "note": "n"}) for fp in fps[:4]]
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda j: call(server, j[0], j[1], body=j[2])[0], jobs))
    assert all(s == 200 for s in got), got
    triaged = json.loads(call(server, "GET", "/api/scan")[1]).get("triaged") or []
    assert len({t.get("fingerprint") for t in triaged}) >= len(fps[:4])  # no triage write was lost
