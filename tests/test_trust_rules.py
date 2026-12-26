"""Trust-boundary rules TRUST001-TRUST005: a vulnerable fixture and its fixed twin for each, plus the voice
ground-truth manifest and its scorer (the live recall run is `python tools/voice_recall.py`, or `-m network`)."""
import json
import sys
from pathlib import Path

import pytest

from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parents[1]
NEW = ("TRUST001", "TRUST002", "TRUST003", "TRUST004", "TRUST005")


def found(tmp_path, files, rules=NEW):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="info", cache=False))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if f.rule_id in rules)


def test_rules_are_experimental():
    comp = json.loads((ROOT / "src/vibeaudit/data/compliance_map.json").read_text(encoding="utf-8"))
    ev = json.loads((ROOT / "src/vibeaudit/data/rule_evidence.json").read_text(encoding="utf-8"))
    for r in NEW:
        assert RULES[r].maturity == "experimental" and RULES[r].preview_reason
        assert r in comp["rules"] and r in ev


# ------------------------------------------------------------------ TRUST001
FASTAPI_AUTH = '''from fastapi import FastAPI, Depends
from app.auth import require_admin
app = FastAPI()


@app.get("/api/audit")
def audit(_=Depends(require_admin)):
    return ledger.entries()


@app.get("/api/audit/verify")
def audit_verify():
    return ledger.verify()


@app.post("/api/login")
def login(body: dict):
    return issue(body)
'''

NO_AUTH = '''from fastapi import FastAPI
app = FastAPI()


@app.post("/api/consent/revoke")
def revoke(req: dict):
    return guard.revoke(req["id"])


@app.get("/api/consent/list")
def consents():
    return guard.all()
'''

EXPRESS = '''const express = require("express");
const { requireAuth } = require("./auth");
const app = express();
app.get("/api/profile", requireAuth, (req, res) => res.json(req.user));
app.post("/api/roles/assign", (req, res) => { roles.set(req.body.user, req.body.role); res.sendStatus(204); });
app.listen(3000);
'''

FLASK = '''from flask import Flask
from flask_login import login_required
app = Flask(__name__)


@app.route("/api/notes")
@login_required
def notes():
    return []


@app.route("/api/keys", methods=["POST"])
def create_key():
    return make_key()
'''


def test_trust001_sensitive_route_without_auth(tmp_path):
    assert found(tmp_path / "a", {"app/main.py": FASTAPI_AUTH}) == [("app/main.py", 12, "TRUST001")]
    assert found(tmp_path / "b", {"app/main.py": NO_AUTH}) == [("app/main.py", 6, "TRUST001")]  # GET list: not state-changing
    assert ("server.js", 5, "TRUST001") in found(tmp_path / "c", {"server.js": EXPRESS})
    assert found(tmp_path / "d", {"app.py": FLASK}) == [("app.py", 13, "TRUST001")]


# a guard the route model does not classify is still a guard: the route was not left out (corpus: PraisonAI,
# anything-llm, 9router)
UNMODELLED_DEP = FASTAPI_AUTH.replace("def audit_verify():", "def audit_verify(user=Depends(require_workspace_member)):")
EXPRESS_LIST = EXPRESS.replace('app.post("/api/roles/assign", (req',
                               'app.post("/api/roles/assign", [validatedRequest, isSingleUserMode], (req')
NEXT_SESSION = '''import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
export async function POST(request) {
  if (!(await getSession(request))) return NextResponse.json({}, { status: 401 });
  return NextResponse.json({ ok: true });
}
'''
NEXT_KEYS = '''import { NextResponse } from "next/server";
export async function DELETE(request, { params }) {
  await deleteApiKey((await params).id);
  return NextResponse.json({ ok: true });
}
'''
NEXT_PROXY = r'''import { proxy as dashboardProxy } from "./dashboardGuard";
export default async function proxy(request) { return dashboardProxy(request); }
export const config = { matcher: ["/((?!_next/static|_next/image|favicon\\.ico).*)"] };
'''


def test_trust001_route_with_a_guard_the_route_model_does_not_know(tmp_path):
    assert found(tmp_path / "a", {"app/main.py": UNMODELLED_DEP}) == []
    assert ("server.js", 5, "TRUST001") not in found(tmp_path / "b", {"server.js": EXPRESS_LIST})
    app = {"src/app/api/session/route.js": NEXT_SESSION, "src/app/api/keys/[id]/route.js": NEXT_KEYS}
    assert found(tmp_path / "c", app) == [("src/app/api/keys/[id]/route.js", 2, "TRUST001")]
    assert found(tmp_path / "d", {**app, "src/proxy.js": NEXT_PROXY}) == []  # Next 16's middleware covers /api/keys


def test_trust001_fixed(tmp_path):
    fixed = FASTAPI_AUTH.replace("def audit_verify():", "def audit_verify(_=Depends(require_admin)):")
    assert found(tmp_path / "a", {"app/main.py": fixed}) == []
    assert found(tmp_path / "b", {"server.js": EXPRESS.replace('"/api/roles/assign", (', '"/api/roles/assign", requireAuth, (')}) == []


# ------------------------------------------------------------------ TRUST002
SIM = '''from fastapi import FastAPI
from app.guard import ChallengeGuard
app = FastAPI()
guard = ChallengeGuard()


@app.post("/api/challenge")
def challenge():
    return guard.public(guard.issue_challenge())


@app.post("/api/sim/challenge")
def sim_challenge():
    return guard.issue_challenge().model_dump()
'''

GUARD = '''class ChallengeGuard:
    def __init__(self):
        self.live = {}

    def issue_challenge(self):
        c = Challenge.new()
        self.live[c.id] = c
        return c

    def public(self, c):
        return {"id": c.id}
'''


def test_trust002_sim_route_shares_state(tmp_path):
    assert found(tmp_path, {"app/main.py": SIM, "app/guard.py": GUARD}) == [("app/main.py", 13, "TRUST002")]


def test_trust002_fixed(tmp_path):
    separate = SIM.replace("def sim_challenge():\n    return guard.", "def sim_challenge():\n    return ChallengeGuard().")
    assert found(tmp_path / "a", {"app/main.py": separate, "app/guard.py": GUARD}) == []
    gated = SIM.replace('@app.post("/api/sim/challenge")\ndef sim_challenge():\n    return',
                        'if settings.debug:\n    @app.post("/api/sim/challenge")\n    def sim_challenge():\n        return')
    assert found(tmp_path / "b", {"app/main.py": gated, "app/guard.py": GUARD}) == []
    # the test route builds its own `guard` (potato's webhook test sends through a local emitter)
    local = SIM.replace("def sim_challenge():\n    return guard.", "def sim_challenge():\n    guard = get_guard()\n    return guard.")
    assert found(tmp_path / "c", {"app/main.py": local, "app/guard.py": GUARD}) == []
    # a demo route that only reads a stateless analyzer is not flagged
    stateless = SIM.replace("guard.issue_challenge().model_dump()", "guard.public(None)")
    assert found(tmp_path / "c", {"app/main.py": stateless, "app/guard.py": GUARD}) == []


# ------------------------------------------------------------------ TRUST003
LABELS = '''from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()


class ToolReq(BaseModel):
    tool: str
    source_channel: str = "direct_mic"
    sensitivity: str = "high"


@app.post("/api/tools/run")
def run_tool(req: ToolReq):
    decision = policy.evaluate(req.tool, sensitivity=req.sensitivity)
    return decision
'''

EXPRESS_ROLE = '''const express = require("express");
const app = express();
app.post("/api/users", (req, res) => {
  if (req.body.role === "admin") grantAdmin(req.body.email);
  res.sendStatus(201);
});
'''


def test_trust003_client_trust_label(tmp_path):
    assert found(tmp_path / "a", {"app/main.py": LABELS}) == [("app/main.py", 14, "TRUST003")]
    assert found(tmp_path / "b", {"server.js": EXPRESS_ROLE}) == [("server.js", 4, "TRUST003")]


def test_trust003_fixed(tmp_path):
    fixed = LABELS.replace("sensitivity=req.sensitivity", "sensitivity=registry.sensitivity(req.tool)")
    assert found(tmp_path / "a", {"app/main.py": fixed}) == []
    logged_only = EXPRESS_ROLE.replace('if (req.body.role === "admin") grantAdmin(req.body.email);', "console.log(req.body.role);")
    assert found(tmp_path / "b", {"server.js": logged_only}) == []


# ------------------------------------------------------------------ TRUST004
KEYS = '''import os
import secrets

TOKEN_KEY = (os.environ.get("APP_TOKEN_SECRET") or secrets.token_hex(32)).encode()
JWT_KEY = os.environ.get("JWT_SECRET") or "changeme"


class Signer:
    def __init__(self, secret=None):
        env = os.environ.get("SIGNING_SECRET")
        if secret:
            key = secret
        elif env:
            key = env
        else:
            key = secrets.token_hex(32)
        self.key = key
'''


def test_trust004_ephemeral_or_placeholder_key(tmp_path):
    assert found(tmp_path, {"app/keys.py": KEYS}) == [
        ("app/keys.py", 4, "TRUST004"), ("app/keys.py", 5, "TRUST004"), ("app/keys.py", 16, "TRUST004")]


ANNOUNCED_TOKEN = '''import os
import secrets
import sys

AUTH_TOKEN = os.environ.get("APP_API_TOKEN") or None
if not AUTH_TOKEN:
    AUTH_TOKEN = secrets.token_urlsafe(32)
    print(f"generated API token (set APP_API_TOKEN to override): {AUTH_TOKEN}", file=sys.stderr)
'''


def test_trust004_access_token_shown_to_the_operator_is_not_a_signing_key(tmp_path):
    # a bearer token generated at startup and printed (PraisonAI api_server): fail-closed, nothing is signed with it
    assert found(tmp_path / "a", {"app/server.py": ANNOUNCED_TOKEN}) == []
    signing = ANNOUNCED_TOKEN.replace("APP_API_TOKEN", "APP_SIGNING_SECRET")
    assert found(tmp_path / "b", {"app/server.py": signing}) == [("app/server.py", 7, "TRUST004")]


def test_trust004_fixed(tmp_path):
    fixed = '''import os

TOKEN_KEY = os.environ["APP_TOKEN_SECRET"].encode()
SESSION_ID = os.environ.get("SESSION_NAME") or "sid"
'''
    assert found(tmp_path, {"app/keys.py": fixed}) == []


# ------------------------------------------------------------------ TRUST005
STATE = '''import sqlite3

_revoked_tokens: dict = {}
issued_tokens = set()


class RevocationStore:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path)
'''


def test_trust005_in_memory_security_state(tmp_path):
    assert found(tmp_path, {"app/revocation.py": STATE}) == [
        ("app/revocation.py", 3, "TRUST005"), ("app/revocation.py", 4, "TRUST005"), ("app/revocation.py", 8, "TRUST005")]


def test_trust005_local_variable_is_not_process_state(tmp_path):
    # django-filer builds `deny_list = set()` inside a method on every call
    local = '''class FolderPermissionManager:
    revoked_tokens = {}

    def id_list(self, user, perms):
        if perms:
            deny_list = set()
            for p in perms:
                deny_list.add(p)
            return deny_list
'''
    assert found(tmp_path, {"app/perms.py": local}) == [("app/perms.py", 2, "TRUST005")]


def test_trust005_not_security_state(tmp_path):
    files = {
        # `otp` inside another word (kicad-mcp-pro footprints, unleash timelineDotProps)
        "app/board.py": "footprints = {}\n\ndef add(ref, fp):\n    footprints[ref] = fp\n",
        # a fixed denylist, not state filled at run time (ruflo)
        "app/validate.ts": 'export const DENYLISTED_ENV_NAMES = new Set(["PATH", "HOME"]);\n',
        # replaced on every render, not grown (prompty)
        "app/render.ts": "let lastNonces = new Map();\nexport function render(n) {\n  lastNonces = n;\n}\n",
        # locals of a function with a multi-line signature, and of a JS function (prompty, pretix)
        "app/prep.py": "def prepare(\n    agent,\n) -> dict:\n    nonces: dict[str, str] = {}\n    return nonces\n",
        "app/prep.ts": "export function prep() {\n  const nonces = new Map();\n  var consent = {};\n  return nonces;\n}\n",
    }
    assert found(tmp_path, files) == []


def test_trust005_fixed(tmp_path):
    fixed = '''import sqlite3
from cachetools import TTLCache

_revoked_tokens = TTLCache(maxsize=100_000, ttl=3600)
tokenizer_vocab = {}


class RevocationStore:
    def __init__(self, path="/var/lib/app/revocations.db"):
        self.db = sqlite3.connect(path)
'''
    assert found(tmp_path / "a", {"app/revocation.py": fixed}) == []
    pruned = '''issued_tokens = {}


def expire(tid):
    issued_tokens.pop(tid, None)
'''
    assert found(tmp_path / "b", {"app/tokens.py": pruned}) == []


# ------------------------------------------------------------------ voice ground truth
def _manifest():
    return json.loads((ROOT / "benchmark/voice_manifest.json").read_text(encoding="utf-8"))


def test_voice_manifest_shape():
    m = _manifest()
    ids = [e["id"] for e in m["flaws"]]
    assert len(ids) == len(set(ids)) == 21
    assert sum(i.startswith("VS-") for i in ids) == 10 and sum(i.startswith("VF-") for i in ids) == 6
    for e in m["flaws"]:
        assert {"id", "repo", "tag", "commit", "file", "line", "anchor", "flaw", "expected_rule", "class"} <= set(e)
        assert e["class"] in m["classes"] and len(e["commit"]) == 40
        assert e["expected_rule"] is None or e["expected_rule"] in RULES


def test_voice_scorer():
    sys.path.insert(0, str(ROOT / "tools"))
    import voice_recall

    class F:
        def __init__(self, rule_id, file, line):
            self.rule_id, self.file, self.line = rule_id, file, line

    m = _manifest()
    vs = m["flaws"][0]
    rows = voice_recall.score(m, {vs["repo"]: [F("TRUST002", vs["file"], vs["line"] + 1), F("TRUST001", vs["file"], vs["line"])]})
    by = {r["id"]: r for r in rows}
    assert by["VS-01"]["found"] == "TRUST002"
    assert by["VS-05"]["found"] == ""  # scored, missed
    assert by["VF-01"]["skipped"]  # repo not fetched: not counted


@pytest.mark.network
def test_voice_recall_live():
    sys.path.insert(0, str(ROOT / "tools"))
    import voice_recall

    res = voice_recall.run()
    if not res["scored"]:
        pytest.skip("voice repos unreachable: " + "; ".join(res["problems"]))
    assert not [p for p in res["problems"] if "no longer reads" in p]
    assert res["found"] >= 21, res["flaws"]
    assert res["fixed_fp"] == [], res["fixed_fp"]  # the v5.8.0 releases fixed these: their classes stay quiet


def test_trust004_generated_key_saved_to_disk_is_stable(tmp_path):
    saved = '''import os
import secrets

KEY = os.getenv("APP_SESSION_KEY")
if KEY is None:
    KEY = secrets.token_hex(32)
    with open(".env", "a") as f:
        f.write(f"APP_SESSION_KEY={KEY}")
'''
    assert found(tmp_path, {"app/config.py": saved}) == []


# ------------------------------------------------------------------ external review: scope and fail-closed guards
SIM_SAME_FILE = '''from fastapi import FastAPI, Depends
from app.auth import require_admin
from app.guard import ChallengeGuard
guard = ChallengeGuard()
app = FastAPI()


@app.get("/api/audit")
def audit(_=Depends(require_admin)):
    return guard.log()


@app.post("/api/challenge")
def challenge(_=Depends(require_admin)):
    return guard.issue()


def create_sim_app():
    sim = FastAPI()
    sim_guard = ChallengeGuard()

    @sim.post("/api/sim/challenge")
    def sim_challenge(source_channel: str):
        return sim_guard.issue(source_channel)

    @sim.post("/api/revoke")
    def sim_revoke(req: dict):
        return sim_guard.revoke(req)

    return sim
'''


def test_sim_app_in_same_file_is_its_own_app(tmp_path):
    assert found(tmp_path, {"app/api.py": SIM_SAME_FILE}, NEW + ("DATA025",)) == []


SHARED_STATE = '''from fastapi import FastAPI, Depends
from app.auth import require_admin
from app.memory import SessionMemory
app = FastAPI()
memory = SessionMemory()


@app.get("/api/memory")
def read_memory(_=Depends(require_admin)):
    memory.clear()
    return {"ok": True}


@app.post("/api/analyze")
def analyze(session_id: str):
    memory.record(session_id)
    return {"ok": True}
'''


def test_trust001_unauthed_route_writes_state_an_authed_route_guards(tmp_path):
    assert ("app/api.py", 15, "TRUST001") in found(tmp_path, {"app/api.py": SHARED_STATE})


NO_AUTH_MODEL = '''from fastapi import FastAPI
from transformers import pipeline
app = FastAPI()


@app.post("/api/run")
def run(text: str):
    clf = pipeline("text-classification")
    return clf(text)
'''


def test_trust001_open_app_loading_a_model_per_call(tmp_path):
    assert [r for *_, r in found(tmp_path, {"app/api.py": NO_AUTH_MODEL})] == ["TRUST001"]


FAIL_CLOSED = '''import os
import secrets

if os.environ.get("APP_ENV") == "production":
    if not os.environ.get("APP_ADMIN_TOKEN"):
        raise SystemExit("APP_ADMIN_TOKEN is required in production")

ADMIN_TOKEN = os.environ.get("APP_ADMIN_TOKEN") or secrets.token_urlsafe(24)
'''


def test_trust004_fail_closed_production_guard_downgrades_to_low(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app/config.py").write_text(FAIL_CLOSED, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="info", cache=False))
    got = [(f.rule_id, f.severity) for f in res.findings if f.rule_id == "TRUST004"]
    assert got == [("TRUST004", "low")]


def test_trust004_broadened_fail_closed_variants(tmp_path):
    strict_code = '''import os
import secrets

if not is_dev:
    if not os.environ.get("JWT_SIGNING_SECRET"):
        raise RuntimeError("missing JWT_SIGNING_SECRET")

JWT_SIGNING_SECRET = os.environ.get("JWT_SIGNING_SECRET") or secrets.token_hex(32)
'''
    (tmp_path / "a").mkdir()
    (tmp_path / "a/cfg.py").write_text(strict_code, encoding="utf-8")
    res_a = scan(str(tmp_path / "a"), Options(offline=True, external="none", min_severity="info", cache=False))
    assert [(f.rule_id, f.severity) for f in res_a.findings if f.rule_id == "TRUST004"] == [("TRUST004", "low")]

    collection_code = '''import os
import secrets

REQUIRED_PROD_VARS = ("SIGNING_KEY", "AUTH_HMAC")
if env not in ("dev", "development"):
    for name in REQUIRED_PROD_VARS:
        if not os.environ.get(name):
            raise SystemExit(name)

SIGNING_KEY = os.environ.get("SIGNING_KEY") or secrets.token_hex(32)
'''
    (tmp_path / "b").mkdir()
    (tmp_path / "b/cfg.py").write_text(collection_code, encoding="utf-8")
    res_b = scan(str(tmp_path / "b"), Options(offline=True, external="none", min_severity="info", cache=False))
    assert [(f.rule_id, f.severity) for f in res_b.findings if f.rule_id == "TRUST004"] == [("TRUST004", "low")]


def test_trust003_vs04_header_and_bare_param_variants(tmp_path):
    hdr_app = '''from fastapi import FastAPI, Request
app = FastAPI()


@app.post("/api/analyze")
def analyze(request: Request):
    return pipeline.route(request.headers.get("X-Channel"))
'''
    param_app = '''from fastapi import FastAPI
app = FastAPI()


@app.post("/api/analyze")
def analyze(source_channel: str = "direct_mic"):
    return pipeline.evaluate(source_channel)
'''
    log_only_app = '''import logging
from fastapi import FastAPI
logger = logging.getLogger(__name__)
app = FastAPI()


@app.post("/api/analyze")
def analyze(source_channel: str = "direct_mic"):
    logger.info("channel=%s", source_channel)
    return {"ok": True}
'''
    assert found(tmp_path / "hdr", {"app/main.py": hdr_app}, ("TRUST003",)) == [("app/main.py", 7, "TRUST003")]
    assert found(tmp_path / "param", {"app/main.py": param_app}, ("TRUST003",)) == [("app/main.py", 7, "TRUST003")]
    assert found(tmp_path / "log", {"app/main.py": log_only_app}, ("TRUST003",)) == []


def test_voice_fixed_commit_gate():
    sys.path.insert(0, str(ROOT / "tools"))
    import voice_recall

    class F:
        def __init__(self, rule_id, file, line, severity=""):
            self.rule_id, self.file, self.line, self.severity = rule_id, file, line, severity

    m = _manifest()
    vs = m["flaws"][0]
    assert {e["repo"] for e in m["flaws"]} == set(m["pairs"])
    hits = voice_recall.fixed_hits(m, {vs["repo"]: [F("TRUST002", vs["file"], 1), F("TRUST002", vs["file"], 2, "low"),
                                                    F("TRUST002", "other.py", 3)]})
    assert hits and {h["line"] for h in hits} == {1} and "VS-01" in {h["id"] for h in hits}


# ------------------------------------------------------------------ REL029
LIMITER = '''import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_requests=60, window=60.0):
        self.max_requests, self.window = max_requests, window
        self._lock = threading.Lock()
        self._hits = {}

    def check(self, key):
        now = time.time()
        with self._lock:
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] < now - self.window:
                dq.popleft()
            if len(dq) >= self.max_requests:
                raise RuntimeError("rate limited")
            dq.append(now)
'''

FAILED_LOGINS = '''failed_attempts = {}


def note_failure(ip):
    failed_attempts[ip] = failed_attempts.get(ip, 0) + 1
'''


def test_rel029_per_client_map_that_only_grows(tmp_path):
    assert found(tmp_path, {"app/limits.py": LIMITER, "app/auth.py": FAILED_LOGINS}, ("REL029",)) == [
        ("app/auth.py", 1, "REL029"), ("app/limits.py", 10, "REL029")]


def test_rel029_fixed_evicts_or_caps(tmp_path):
    capped = LIMITER.replace("            dq = self._hits.setdefault", "            if len(self._hits) > 10000:\n"
                             "                self._hits.clear()\n            dq = self._hits.setdefault")
    pruned = FAILED_LOGINS + "\n\ndef note_success(ip):\n    failed_attempts.pop(ip, None)\n"
    assert found(tmp_path, {"app/limits.py": capped, "app/auth.py": pruned}, ("REL029",)) == []
