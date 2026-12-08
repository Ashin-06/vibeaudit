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
    assert res["found"] >= 20, res["flaws"]  # TRUST rules 11, logic-flaw rules 9; IVS-01 still missed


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
