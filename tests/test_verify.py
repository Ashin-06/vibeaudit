"""vibeaudit verify: per-finding runtime verification (confirmed, refuted, inconclusive) and the attack graph, against
small Flask and FastAPI apps started in-process on 127.0.0.1."""
import importlib.util
import json
import threading
import time

import pytest

from vibeaudit import attackgraph
from vibeaudit.cli import main
from vibeaudit.exploit import ExploitError
from vibeaudit.model import Finding
from vibeaudit.scanner import Options, scan
from vibeaudit.verify import CONFIRMED, INCONCLUSIVE, NOT_TESTED, REFUTED, STATIC, Verifier, load_users, make_target

flask = pytest.importorskip("flask")

COMMON = '''import os, urllib.request, urllib.parse
from flask import Flask, request, redirect, abort
app = Flask(__name__)
NOTES = {"1": "alice: private note number one", "2": "bob: private note number two"}
OWNERS = {"Bearer test-user-1": "1", "Bearer test-user-2": "2"}
HITS = []
'''
VULNERABLE = COMMON + '''
@app.after_request
def cors(resp):
    if request.headers.get("Origin"):
        resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

@app.route("/notes/<nid>")
def note(nid):
    if not request.headers.get("Authorization"):
        abort(401)
    return NOTES[nid]

@app.route("/admin/stats")
def stats():
    return "revenue: 12345, users: 678"

@app.route("/file")
def file():
    name = request.args.get("name", "")
    return open(os.path.join("docs", name)).read()

@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    urllib.request.urlopen(url).read()
    return "fetched"

@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))

@app.route("/login", methods=["POST"])
def login():
    return "bad credentials", 401
'''
SAFE = COMMON + '''
@app.route("/notes/<nid>")
def note(nid):
    who = request.headers.get("Authorization")
    if not who:
        abort(401)
    if OWNERS.get(who) != nid:
        abort(404)
    return NOTES[nid]

@app.route("/admin/stats")
def stats():
    who = request.headers.get("Authorization")
    if not who:
        abort(401)
    if who == "Bearer test-admin":
        return "revenue: 12345"
    abort(403)

@app.route("/file")
def file():
    name = request.args.get("name", "")
    if ".." in name or os.path.isabs(name) or ":" in name:
        abort(400)
    return "ok"

@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if urllib.parse.urlsplit(url).hostname != "api.example.com":
        abort(400)
    return "ok"

@app.route("/go")
def go():
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//"):
        abort(400)
    return redirect(nxt)

@app.route("/login", methods=["POST"])
def login():
    HITS.append(1)
    if len(HITS) > 3:
        return "slow down", 429
    return "bad credentials", 401
'''
USERS = ({"Authorization": "Bearer test-user-1"}, {"Authorization": "Bearer test-user-2"})
FAST = {"burst": 5, "sustained_gap": 0}


def _load(tmp_path, source, name):
    (tmp_path / "app.py").write_text(source)
    spec = importlib.util.spec_from_file_location(name, tmp_path / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.app


@pytest.fixture
def flask_app(tmp_path, request):
    from werkzeug.serving import make_server

    app = _load(tmp_path, request.param, f"verify_flask_{id(tmp_path)}")
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", tmp_path
    srv.shutdown()


def _findings(tmp_path, *wanted):
    """One finding per (rule, route path), placed on the route the scanner found, as a static scan would."""
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False))
    out = []
    for rule, path in wanted:
        r = next(r for r in res.routes if r.path == path)
        f = Finding(rule, r.file, r.line + 1, f"{rule} on {path}", "high", title=rule)
        f.compute_fingerprint()
        out.append(f)
    return out, res.routes


CASES = [("AUTH003", "/notes/<nid>"), ("AUTH002", "/admin/stats"), ("BE006", "/file"), ("BE005", "/fetch"),
         ("BE008", "/go"), ("BE012", "/go"), ("AUTH010", "/login")]


@pytest.mark.parametrize("flask_app", [VULNERABLE], indirect=True)
def test_flask_vulnerable_app_is_confirmed_with_redacted_evidence(flask_app):
    url, tmp_path = flask_app
    findings, routes = _findings(tmp_path, *CASES)
    counts = Verifier(make_target(url, allow_writes=True), routes, *USERS, **FAST).run(findings)
    got = {f.rule_id: f.verification for f in findings}
    assert all(v["status"] == CONFIRMED for v in got.values()), {k: (v["status"], v["reason"]) for k, v in got.items()}
    assert counts[CONFIRMED] == len(CASES)
    assert all(f.confirmed and f.verification["evidence"] for f in findings)  # never confirmed without a recorded probe
    dumped = json.dumps([f.to_dict() for f in findings])
    assert "test-user-1" not in dumped and "test-user-2" not in dumped and "<REDACTED>" in dumped
    assert all(f.verification["evidence"][0]["reproduce"].startswith("curl ") for f in findings)
    assert "test-user" not in json.dumps([f.verification["evidence"] for f in findings])
    graph = attackgraph.build(findings, routes)  # no data-flow evidence on these findings: associations, not paths
    assert graph["paths"] == [] and graph["associations"]
    assert all(e["evidence_type"] == "same_route_association" for e in graph["edges"])


@pytest.mark.parametrize("flask_app", [SAFE], indirect=True)
def test_flask_safe_app_is_refuted(flask_app):
    url, tmp_path = flask_app
    findings, routes = _findings(tmp_path, *CASES)
    Verifier(make_target(url, allow_writes=True), routes, *USERS,
             admin={"Authorization": "Bearer test-admin"}, **FAST).run(findings)
    got = {f.rule_id: f.verification for f in findings}
    assert all(v["status"] == REFUTED for v in got.values()), {k: (v["status"], v["reason"]) for k, v in got.items()}
    assert not any(f.confirmed for f in findings)
    graph = attackgraph.build(findings, routes)
    assert all(p["score"] == 0 for p in graph["paths"])  # refuted steps add nothing to a path's rank
    assert all(v["conditions"] and v["scope"].startswith("refuted only for the conditions tested") for v in got.values())
    assert "not tested: other tenant" in got["AUTH003"]["reason"]
    assert "an admin is served" in got["AUTH002"]["reason"]


@pytest.mark.parametrize("flask_app", [VULNERABLE], indirect=True)
def test_inconclusive_without_users_writes_or_route(flask_app):
    url, tmp_path = flask_app
    findings, routes = _findings(tmp_path, ("AUTH003", "/notes/<nid>"), ("AUTH010", "/login"))
    stray = Finding("BE005", "elsewhere.py", 3, "no route", "high")
    other = Finding("SEC001", "app.py", 1, "a secret", "high")
    Verifier(make_target(url), routes).run(findings + [stray, other])  # no users, no --allow-writes
    assert [f.verification["status"] for f in findings + [stray]] == [INCONCLUSIVE] * 3
    assert "two synthetic test users" in findings[0].verification["reason"]
    assert "VIBEAUDIT_USER1" in findings[0].verification["missing"]
    assert "--allow-writes" in findings[1].verification["reason"] and findings[1].verification["missing"].startswith("--allow-writes")
    assert "HTTP route" in stray.verification["missing"]
    assert other.verification["status"] == NOT_TESTED and other.verification_status == NOT_TESTED
    assert Finding("SEC001", "a.py", 1, "m", "high").verification_status == STATIC  # never verified


@pytest.mark.parametrize("flask_app", [VULNERABLE], indirect=True)
def test_cli_verify_writes_json_html_and_attack_graph(flask_app, tmp_path_factory, monkeypatch):
    url, tmp_path = flask_app
    monkeypatch.setenv("VIBEAUDIT_USER1", "Authorization: Bearer test-user-1")
    monkeypatch.setenv("VIBEAUDIT_USER2", "Authorization: Bearer test-user-2")
    out = tmp_path_factory.mktemp("out")
    code = main(["verify", "--target", url, "--path", str(tmp_path), "--format", "json", "-o", str(out / "v.json"),
                 "--sustained-gap", "0"])
    data = json.loads((out / "v.json").read_text())
    statuses = {f["verification"]["status"] for f in data["findings"]}
    assert statuses <= {NOT_TESTED, CONFIRMED, REFUTED, INCONCLUSIVE} and data["meta"]["verify"]["requests"] > 0
    assert code == (1 if CONFIRMED in statuses else 0)
    assert "paths" in data["meta"]["attack_graph"] and data["meta"]["attack_graph"]["nodes"]
    main(["verify", "--target", url, "--path", str(tmp_path), "--format", "html", "-o", str(out / "v.html"),
          "--sustained-gap", "0"])
    assert "Verification:" in (out / "v.html").read_text()


def test_fastapi_app_confirmed_refuted_inconclusive(tmp_path):
    pytest.importorskip("fastapi")
    uvicorn = pytest.importorskip("uvicorn")
    (tmp_path / "main.py").write_text('''from fastapi import FastAPI, Header, HTTPException
app = FastAPI()

@app.post("/items")
def create_item():
    return {"created": True, "id": 1}

@app.get("/me")
def me(authorization: str = Header(default="")):
    if not authorization:
        raise HTTPException(401)
    return {"user": authorization}

@app.get("/download")
def download(path: str = ""):
    raise HTTPException(500)
''')
    spec = importlib.util.spec_from_file_location("verify_fastapi_app", tmp_path / "main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    server = uvicorn.Server(uvicorn.Config(mod.app, host="127.0.0.1", port=0, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        port = server.servers[0].sockets[0].getsockname()[1]
        findings, routes = _findings(tmp_path, ("AUTH001", "/items"), ("AUTH001", "/me"), ("BE006", "/download"))
        Verifier(make_target(f"http://127.0.0.1:{port}", allow_writes=True), routes,
                 user1={"Authorization": "Bearer test-user-1"}).run(findings)
        assert [f.verification["status"] for f in findings] == [CONFIRMED, REFUTED, INCONCLUSIVE], \
            [f.verification["reason"] for f in findings]
    finally:
        server.should_exit = True


def test_target_safety_boundaries(tmp_path, monkeypatch):
    with pytest.raises(ExploitError, match="--allow-host example.com"):
        make_target("http://example.com")
    with pytest.raises(ExploitError):
        make_target("http://example.com", allow_host="other.example")
    t = make_target("https://staging.example.com", allow_host="staging.example.com")
    assert t.own and t.methods == ("GET", "HEAD", "OPTIONS")
    assert "DELETE" in make_target("http://127.0.0.1:1", allow_writes=True).methods
    with pytest.raises(ExploitError, match="not sent"):
        t.request("POST", "/x")
    (tmp_path / "u.json").write_text(json.dumps({"user1": {"Authorization": "Bearer a"}, "user2": {"Cookie": "s=b"}}))
    assert load_users(str(tmp_path / "u.json")) == {"user1": {"Authorization": "Bearer a"}, "user2": {"Cookie": "s=b"},
                                                    "other_tenant": {}, "admin": {}}
    monkeypatch.setenv("VIBEAUDIT_USER1", "no colon here")
    with pytest.raises(ExploitError):
        load_users()
