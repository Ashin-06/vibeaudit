"""The vuln_logic voice service with each of the nine logic flaws fixed."""
import json

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.audio import load_audio
from app.auth import current_user
from app.consent import ConsentStore
from app.guard import ChallengeGuard
from app.registry import SpeakerRegistry
from app.search import Searcher
from app.silence import SilenceInspector

app = FastAPI()
guard = ChallengeGuard()
consents = ConsentStore()
registry = SpeakerRegistry()
inspector = SilenceInspector()  # loads the model once, at startup
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


class SearchReq(BaseModel):
    seed_prompt: str = Field(max_length=2000)
    generations: int = Field(5, ge=1, le=20)
    population_size: int = Field(8, ge=2, le=32)


class RevokeReq(BaseModel):
    consent_id: str
    reason: str = "user_revoked"


async def read_bounded(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="upload too large")
    return data


@app.get("/health")
def health():
    return {"status": "ok", "enrolled_count": len(registry.list_speakers())}


@app.post("/api/challenge")
def challenge(session_id: str = Form(...)):
    ch = guard.issue_challenge(session_id)
    return guard.to_public(ch).model_dump()


@app.post("/api/search")
def search(req: SearchReq):
    return Searcher().search(req.seed_prompt, req.generations, req.population_size)


@app.post("/api/consent/revoke")
def revoke(req: RevokeReq, user=Depends(current_user)):
    record = consents.get(req.consent_id)
    if record is None or record["owner_id"] != user.id:
        raise HTTPException(status_code=404, detail="no such consent")
    consents.revoke_consent(req.consent_id, req.reason)
    return {"status": "revoked"}


@app.post("/api/consent/issue")
async def issue(purposes_json: str = Form(...), file: UploadFile = File(...), user=Depends(current_user)):
    raw = await read_bounded(file)
    audio, sr = load_audio(raw)
    try:
        purposes = json.loads(purposes_json)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="purposes_json is not JSON") from exc
    return {"consent_id": consents.issue(purposes, raw, audio, sr, owner_id=user.id)}


@app.post("/api/silence/analyze")
async def silence(file: UploadFile = File(...)):
    audio, sr = load_audio(await read_bounded(file))
    return inspector.inspect_with_asr(audio, sr)
