"""vibeaudit verify: anonymous / regular-user / admin auth contexts, owner / non-owner / other-tenant IDOR, burst and
sustained rate limits, SSRF redirect and private-address cases against local canaries, the target-host-only rule and
the generated coverage matrix."""
import importlib.util
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from vibeaudit.exploit import ExploitError
from vibeaudit.model import Finding, Route
from vibeaudit.verify import CHECKS, CONFIRMED, INCONCLUSIVE, PROBES, REFUTED, Verifier, make_target

flask = pytest.importorskip("flask")
ROOT = Path(__file__).resolve().parent.parent

APP = '''import urllib.request
from flask import Flask, request, abort
app = Flask(__name__)
USERS = {"Bearer u1": ("1", "t1"), "Bearer u2": ("2", "t1"), "Bearer t2": ("3", "t2"), "Bearer adm": ("9", "t1")}
NOTES = {"1": "alice: private note number one"}
HITS = []

@app.route("/admin/a")
def admin_a():
    who = USERS.get(request.headers.get("Authorization", ""))
    if not who:
        abort(401)
    if who[0] != "9":
        abort(403)
    return "admin page"

@app.route("/admin/b")
def admin_b():
    if not request.headers.get("Authorization"):
        abort(401)
    abort(403)

@app.route("/notes/<nid>")
def note(nid):
    who = USERS.get(request.headers.get("Authorization", ""))
    if not who:
        abort(401)
    if who[1] == "t1" and who[0] != nid:
        abort(404)
    return NOTES[nid]

@app.route("/login")
def login():
    HITS.append(1)
    if len(HITS) > 7:
        return "slow down", 429
    return "bad credentials", 401

@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if "127.0.0.1" in url and "redirect" not in url:
        abort(400)
    urllib.request.urlopen(url).read()
    return "ok"
'''
USERS = {"user1": {"Authorization": "Bearer u1"}, "user2": {"Authorization": "Bearer u2"},
         "other_tenant": {"Authorization": "Bearer t2"}, "admin": {"Authorization": "Bearer adm"}}


@pytest.fixture(scope="module")
def url(tmp_path_factory):
    from werkzeug.serving import make_server

    d = tmp_path_factory.mktemp("ctx")
    (d / "app.py").write_text(APP)
    spec = importlib.util.spec_from_file_location("verify_ctx_app", d / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = make_server("127.0.0.1", 0, mod.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _check(url, rule, path, params=(), **users):
    r = Route("app.py", 1, path, ["GET"], "\n".join(f"request.args.get('{p}')" for p in params), "flask", "py",
              params=list(params))
    f = Finding(rule, "app.py", 1, rule, "high")
    v = Verifier(make_target(url, rate=200), [r], users.get("user1"), users.get("user2"), burst=5, sustained_gap=0,
                 admin=users.get("admin"), other_tenant=users.get("other_tenant"))
    v.run([f])
    return f.verification


def test_role_check_uses_anonymous_regular_user_and_admin_contexts(url):
    v = _check(url, "AUTH002", "/admin/a", **USERS)
    assert v["status"] == REFUTED and "an admin is served" in v["reason"]
    assert {c.split(" GET")[0] for c in v["conditions"]} == {"anonymous", "regular user", "admin"}
    v = _check(url, "AUTH002", "/admin/b", **USERS)  # refuses everyone: a broken route, not a role check
    assert v["status"] == INCONCLUSIVE and "admin context" in v["missing"]
    v = _check(url, "AUTH002", "/admin/a", user1=USERS["user1"])
    assert v["status"] == REFUTED and "admin context was not tested" in v["reason"]


def test_idor_uses_owner_non_owner_and_other_tenant(url):
    v = _check(url, "AUTH016", "/notes/<nid>", **USERS)
    assert v["status"] == CONFIRMED and "other tenant" in v["reason"]
    assert [e["context"] for e in v["evidence"]][:3] == ["owner", "non-owner", "other tenant"]
    v = _check(url, "AUTH003", "/notes/<nid>", user1=USERS["user1"], user2=USERS["user2"])
    assert v["status"] == REFUTED and "not tested: other tenant" in v["reason"]
    v = _check(url, "AUTH003", "/notes/<nid>", user1=USERS["user1"])
    assert v["status"] == INCONCLUSIVE and "VIBEAUDIT_OTHER_TENANT" in v["missing"]


def test_rate_limit_burst_then_sustained(url):
    v = _check(url, "AUTH010", "/login")  # the limit starts at the 8th request: after the 5-request burst
    assert v["status"] == REFUTED and "sustained" in v["reason"]
    assert {c.split(" GET")[0] for c in v["conditions"]} == {"rate burst", "rate sustained"}


def test_ssrf_private_address_and_redirect_cases_hit_local_canaries_only(url):
    v = _check(url, "BE005", "/fetch", params=["url"])
    assert v["status"] == CONFIRMED and "private host name" in v["reason"] and "redirect" in v["reason"]
    assert "private address via url" not in v["reason"]  # the app blocks the literal loopback address
    for e in v["evidence"]:
        fetched = e["request"]["params"]["url"]
        assert fetched.startswith(("http://127.0.0.1:", "http://localhost:"))
        assert e["reproduce"].startswith("curl ") and url.split("//")[1] in e["reproduce"]


def test_only_the_target_host_is_probed(url):
    v = Verifier(make_target(url), [])
    with pytest.raises(ExploitError, match="target's host"):
        v.send("GET", "http://example.com/x")
    with pytest.raises(ExploitError, match="target's host"):
        v.send("GET", "//example.com/x")
    assert v.t.sent == 0
    staging = Verifier(make_target("https://staging.example.com", allow_host="staging.example.com"),
                       [Route("app.py", 1, "/fetch", ["GET"], "request.args.get('url')", "flask", "py")])
    f = Finding("BE005", "app.py", 1, "ssrf", "high")
    staging.canary_file = None
    staging.canary = None
    assert staging.verify(f)["status"] == INCONCLUSIVE and "local target" in staging.verify(f)["missing"]
    assert staging.t.sent == 0


def test_coverage_matrix_is_generated_and_current():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_verify_coverage.py"), "--check"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    doc = (ROOT / "docs" / "VERIFY_COVERAGE.md").read_text(encoding="utf-8")
    assert all(f"| {rid} |" in doc for rid in CHECKS) and set(CHECKS.values()) <= set(PROBES)
