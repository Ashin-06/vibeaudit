"""A voice service with nine logic flaws; each line marked expect: is one."""
import json

from fastapi import FastAPI, File, Form, UploadFile
from pydantic import BaseModel

from app.audio import load_audio
from app.consent import ConsentStore
from app.guard import ChallengeGuard
from app.registry import SpeakerRegistry
from app.search import Searcher
from app.silence import SilenceInspector

app = FastAPI()
guard = ChallengeGuard()
consents = ConsentStore()
registry = SpeakerRegistry()
inspector = SilenceInspector()
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class SearchReq(BaseModel):  # expect: REL025
    seed_prompt: str
    generations: int = 5
    population_size: int = 8


class RevokeReq(BaseModel):
    consent_id: str
    reason: str = "user_revoked"


async def read_bounded(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("upload too large")
    return data


@app.get("/health")
def health():  # expect: DATA026
    return {"status": "ok", "enrolled_speakers": registry.list_speakers()}


@app.post("/api/challenge")
def challenge(session_id: str = Form(...)):
    ch = guard.issue_challenge(session_id)
    return ch.model_dump()  # expect: DATA025


@app.post("/api/search")
def search(req: SearchReq):
    return Searcher().search(req.seed_prompt, req.generations, req.population_size)


@app.post("/api/consent/revoke")
def revoke(req: RevokeReq):  # expect: AUTH025
    consents.revoke_consent(req.consent_id, req.reason)
    return {"status": "revoked"}


@app.post("/api/consent/issue")
async def issue(purposes_json: str = Form(...), file: UploadFile = File(...)):
    raw = await read_bounded(file)
    audio, sr = load_audio(raw)
    purposes = json.loads(purposes_json)  # expect: REL027
    return {"consent_id": consents.issue(purposes, audio, sr)}


@app.post("/api/silence/analyze")
async def silence(file: UploadFile = File(...)):  # expect: REL028
    audio, sr = load_audio(await read_bounded(file))
    return inspector.inspect_with_asr(audio, sr)
