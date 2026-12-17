"""Logic-flaw rules DATA025, REL025, REL026, AUTH025, AUTH026, DATA026, REL027, DATA027, REL028: the vuln_logic fixture
has each flaw marked with `expect:`, fixed_logic is the same app with each one fixed, plus near-misses."""
import pytest

from helpers import actual, expected, materialize
from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan

NEW = ("DATA025", "REL025", "REL026", "AUTH025", "AUTH026", "DATA026", "REL027", "DATA027", "REL028")


def _scan(root):
    res = scan(str(root), Options(offline=True, external="none", min_severity="info", cache=False))
    assert res.meta.get("internal_errors", []) == []
    return res


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("logic")
    return actual(_scan(materialize("vuln_logic", tmp))), actual(_scan(materialize("fixed_logic", tmp)))


def found(tmp_path, files, rules=NEW):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return sorted((f.file, f.line, f.rule_id) for f in _scan(tmp_path).findings if f.rule_id in rules)


def test_rules_are_experimental():
    for r in NEW:
        assert RULES[r].preview and RULES[r].preview_reason and RULES[r].maturity == "experimental", r


@pytest.mark.parametrize("rule", NEW)
def test_vulnerable_fixture(rule, fixtures):
    want = {e for e in expected("vuln_logic") if e[2] == rule}
    assert want, f"vuln_logic marks no {rule} case"
    assert {e for e in fixtures[0] if e[2] == rule} == want


@pytest.mark.parametrize("rule", NEW)
def test_fixed_fixture(rule, fixtures):
    assert [e for e in fixtures[1] if e[2] == rule] == []


def test_response_model_and_public_fields_are_not_secrets(tmp_path):
    app = '''from fastapi import FastAPI
from pydantic import BaseModel, Field
app = FastAPI()


class Out(BaseModel):
    signature_valid: bool
    voiceprint_similarity: float
    embedding_model: str
    signature: str = Field(exclude=True)


def build() -> Out:
    return Out(signature_valid=True, voiceprint_similarity=0.9, embedding_model="x", signature="s")


@app.get("/check", response_model=Out)
def check():
    return {"signature": "s"}


@app.get("/check2")
def check2():
    return build().model_dump()


@app.post("/embeddings")
def embed():
    return {"embedding": [0.1, 0.2]}
'''
    assert found(tmp_path, {"main.py": app}, ("DATA025",)) == []


def test_loop_bound_is_not_a_bound_but_a_clamp_is(tmp_path):
    loose = '''from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()


class Req(BaseModel):
    num_steps: int = 10


@app.post("/run")
def run(req: Req):
    out = []
    while len(out) < req.num_steps:
        out.append(1)
    return out
'''
    assert found(tmp_path / "a", {"main.py": loose}, ("REL025",)) == [("main.py", 6, "REL025")]
    clamped = loose.replace("while len(out) < req.num_steps:", "if req.num_steps > 50:\n        raise ValueError\n    for _ in range(req.num_steps):")
    assert found(tmp_path / "b", {"main.py": clamped}, ("REL025",)) == []


def test_admin_route_may_revoke_by_id(tmp_path):
    app = '''from fastapi import Depends, FastAPI
app = FastAPI()


@app.post("/tokens/revoke")
def revoke(body: dict, admin_id: str = Depends(require_permission("revoke_token"))):
    store.revoke_token(body.token_id)
'''
    assert found(tmp_path, {"main.py": app}, ("AUTH025",)) == []


def test_short_ids_that_are_not_capabilities(tmp_path):
    code = '''import uuid, secrets
run_id = f"run-{uuid.uuid4().hex[:8]}"
trace = secrets.token_hex(4)
api_key = secrets.token_hex(32)
'''
    assert found(tmp_path, {"jobs.py": code}, ("AUTH026",)) == []


def test_javascript_parse_and_short_ids(tmp_path):
    app = '''const express = require("express");
const crypto = require("crypto");
const app = express();

app.post("/import", (req, res) => {
  const items = JSON.parse(req.body.items);
  res.json(items);
});

app.post("/import-safe", (req, res) => {
  try {
    res.json(JSON.parse(req.body.items));
  } catch (e) {
    res.status(400).end();
  }
});

const inviteCode = crypto.randomBytes(4).toString("hex");
const resetToken = crypto.randomBytes(32).toString("hex");
module.exports = app;
'''
    assert found(tmp_path, {"server.js": app}, ("REL027", "AUTH026")) == [("server.js", 5, "REL027"), ("server.js", 18, "AUTH026")]


def test_cached_or_startup_model_is_not_per_request(tmp_path):
    app = '''from functools import lru_cache
from fastapi import FastAPI
from transformers import AutoModel
app = FastAPI()


@lru_cache
def get_model():
    return AutoModel.from_pretrained("bert-base-uncased")


@app.post("/embed")
def embed(text: str):
    return get_model()(text)


@app.post("/embed-slow")
def embed_slow(text: str):
    model = AutoModel.from_pretrained("bert-base-uncased")
    return model(text)
'''
    assert found(tmp_path, {"main.py": app}, ("REL028",)) == [("main.py", 18, "REL028")]


def test_pillow_and_zip_caps(tmp_path):
    app = '''import io, zipfile
from fastapi import FastAPI, UploadFile
from PIL import Image
app = FastAPI()


@app.post("/avatar")
async def avatar(file: UploadFile):
    img = Image.open(io.BytesIO(await file.read()))
    return {"mode": img.mode}


@app.post("/bundle")
async def bundle(file: UploadFile):
    zf = zipfile.ZipFile(io.BytesIO(await file.read()))
    if sum(i.file_size for i in zf.infolist()) > 50_000_000:
        raise ValueError("too big")
    return zf.namelist()
'''
    assert found(tmp_path, {"main.py": app}, ("REL026",)) == [("main.py", 9, "REL026")]


def test_data025_vf03_response_model_await_and_js_variants(tmp_path):
    py_app = '''from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()


class ConsentRecord(BaseModel):
    consent_id: str
    voiceprint_embedding: list[float]


async def create_consent() -> ConsentRecord:
    return ConsentRecord(consent_id="c1", voiceprint_embedding=[0.1, 0.2])


@app.post("/api/consent/create", response_model=ConsentRecord)
async def issue():
    rec: ConsentRecord = await create_consent()
    return rec


@app.post("/api/consent/async")
async def issue_async():
    rec = await create_consent()
    return rec.model_dump()
'''
    js_app = '''const express = require("express");
const app = express();
app.post("/api/voice/enroll", (req, res) => {
  res.json({ id: "u1", voiceprint: req.body.vec });
});
'''
    assert found(tmp_path / "py", {"main.py": py_app}, ("DATA025",)) == [("main.py", 16, "DATA025"), ("main.py", 24, "DATA025")]
    assert found(tmp_path / "js", {"server.js": js_app}, ("DATA025",)) == [("server.js", 3, "DATA025")]


def test_data027_vf06_multiline_decoded_audio_vs_raw_upload(tmp_path):
    bad_ev = '''import hashlib
import librosa


def record_evidence(upload_path):
    samples, sr = librosa.load(upload_path, sr=16000)
    pcm = samples.astype("float32")
    digest = hashlib.sha256(pcm).hexdigest()
    return digest
'''
    good_ev = '''import hashlib


def record_evidence(raw_upload_bytes):
    digest = hashlib.sha256(raw_upload_bytes).hexdigest()
    return digest
'''
    assert found(tmp_path / "bad", {"evidence.py": bad_ev}, ("DATA027",)) == [("evidence.py", 8, "DATA027")]
    assert found(tmp_path / "good", {"evidence.py": good_ev}, ("DATA027",)) == []
