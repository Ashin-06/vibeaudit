"""Voice-AI rules VOICE001-VOICE008: a vulnerable fixture and its fixed twin for each, plus the external voice manifest
and its function-level scorer (the live run is `python tools/voice_external.py`, or `-m network`)."""
import json
import re
import sys
from pathlib import Path

import pytest

from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parents[1]
NEW = tuple(f"VOICE00{i}" for i in range(1, 9))
HEAD = "from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile\napp = FastAPI()\n\n"


def found(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="info", cache=False))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if f.rule_id in NEW)


def rules(tmp_path, files):
    return {r for _, _, r in found(tmp_path, files)}


def test_rules_are_experimental_and_mapped():
    comp = json.loads((ROOT / "src/vibeaudit/data/compliance_map.json").read_text(encoding="utf-8"))
    ev = json.loads((ROOT / "src/vibeaudit/data/rule_evidence.json").read_text(encoding="utf-8"))
    for r in NEW:
        assert RULES[r].maturity == "experimental" and RULES[r].preview_reason
        assert r in comp["rules"] and r in ev
        assert re.search(r"not seen|cannot|not decided|not visible", RULES[r].why)  # each doc says what static analysis cannot decide


SPEAKER_LOGIN = HEAD + '''
@app.post("/voice-login")
async def voice_login(username: str = Form(...), audio: UploadFile = File(...)):
    data = await audio.read()
    if detect_spoof(data):
        raise HTTPException(401)
    score = speaker_similarity(embed(data), load_voiceprint(username))
    if score >= THRESHOLD:
        return {"token": create_access_token(username)}
    raise HTTPException(401)
'''


def test_voice001_speaker_match_as_login(tmp_path):
    assert ("app.py", 11, "VOICE001") in found(tmp_path / "a", {"app.py": SPEAKER_LOGIN})
    fixed = SPEAKER_LOGIN.replace("username: str = Form(...)", "username: str = Form(...), otp: str = Form(...)").replace(
        "    if score >= THRESHOLD:", "    if score >= THRESHOLD and verify_otp(username, otp):")
    assert "VOICE001" not in rules(tmp_path / "b", {"app.py": fixed})


REPLAY = '''import whisper
model = whisper.load_model("base")


def voice_unlock(user_id, audio_path):
    text = model.transcribe(audio_path)["text"].strip().lower()
    if text == load_passphrase(user_id):
        return grant_access(user_id)
    return None
'''


def test_voice002_replayable_voice_auth(tmp_path):
    assert found(tmp_path / "a", {"unlock.py": REPLAY}) == [("unlock.py", 5, "VOICE002")]
    fixed = REPLAY.replace("load_passphrase(user_id)", "pop_challenge(user_id)")  # a single-use random challenge
    assert "VOICE002" not in rules(tmp_path / "b", {"unlock.py": fixed})


ENROLL = HEAD + '''voiceprints = {}


@app.post("/voice/enroll")
async def enroll(user_id: str = Form(...), audio: UploadFile = File(...)):
    voiceprints[user_id] = embed(await audio.read())
    return {"enrolled": user_id}
'''


def test_voice003_enrollment_without_auth(tmp_path):
    assert found(tmp_path / "a", {"app.py": ENROLL}) == [("app.py", 8, "VOICE003")]
    fixed = ENROLL.replace("async def enroll(user_id: str = Form(...),", "async def enroll(user=Depends(get_current_user),").replace(
        "voiceprints[user_id]", "voiceprints[user.id]").replace('{"enrolled": user_id}', '{"enrolled": user.id}')
    assert "VOICE003" not in rules(tmp_path / "b", {"app.py": fixed})


VERIFY = HEAD + '''
@app.post("/speaker/check")
async def check_speaker(speaker_id: str = Form(...), audio: UploadFile = File(...)):
    data = await audio.read()
    sim = cosine(embed(data), voiceprints[speaker_id])
    return {"verified": sim >= 0.75}
'''


def test_voice004_no_liveness_check(tmp_path):
    assert found(tmp_path / "a", {"app.py": VERIFY}) == [("app.py", 9, "VOICE004")]
    fixed = VERIFY.replace("    sim = cosine", "    if antispoof.is_spoof(data):\n        raise HTTPException(401)\n    sim = cosine")
    assert "VOICE004" not in rules(tmp_path / "b", {"app.py": fixed})


STATIC = '''CHALLENGE_PHRASE = "my voice is my password, verify me"


def consent_prompt(speaker):
    return {"say": CHALLENGE_PHRASE, "speaker": speaker}
'''


def test_voice005_static_challenge_phrase(tmp_path):
    assert found(tmp_path / "a", {"consent.py": STATIC}) == [("consent.py", 1, "VOICE005")]
    fixed = STATIC.replace('CHALLENGE_PHRASE = "my voice is my password, verify me"',
                           'import secrets\nWORDS = ["red", "seven", "river", "lamp"]').replace(
        "CHALLENGE_PHRASE,", '" ".join(secrets.choice(WORDS) for _ in range(4)),')
    assert "VOICE005" not in rules(tmp_path / "b", {"consent.py": fixed})


CROSS = HEAD + '''
@app.get("/voiceprints/{user_id}")
def get_voiceprint(user_id: str, current_user=Depends(get_current_user)):
    return {"embedding": db.get_embedding(user_id)}
'''


def test_voice006_cross_user_voice_data(tmp_path):
    assert found(tmp_path / "a", {"app.py": CROSS}) == [("app.py", 6, "VOICE006")]
    fixed = CROSS.replace("    return {", "    if user_id != current_user.id:\n        raise HTTPException(404)\n    return {")
    assert "VOICE006" not in rules(tmp_path / "b", {"app.py": fixed})


TTS_JS = '''const express = require("express");
const { requireAuth } = require("./auth");
const app = express();

app.post("/api/tts", async (req, res) => {
  const audio = await tts.synthesize(req.body.text);
  res.send(audio);
});
'''


def test_voice007_unauthenticated_inference(tmp_path):
    assert found(tmp_path / "a", {"server.js": TTS_JS}) == [("server.js", 5, "VOICE007")]
    fixed = TTS_JS.replace('app.post("/api/tts", async', 'app.post("/api/tts", requireAuth, async')
    assert "VOICE007" not in rules(tmp_path / "b", {"server.js": fixed})


INJECT = '''import whisper
model = whisper.load_model("base")


def answer_call(audio_path):
    transcript = model.transcribe(audio_path)["text"]
    prompt = f"You are a bank assistant. The caller said: {transcript}. Decide whether to approve the transfer."
    return llm.complete(prompt)
'''


def test_voice008_audio_prompt_injection(tmp_path):
    assert found(tmp_path / "a", {"agent.py": INJECT}) == [("agent.py", 7, "VOICE008")]
    fixed = INJECT.replace(
        '    prompt = f"You are a bank assistant. The caller said: {transcript}. Decide whether to approve the transfer."\n'
        '    return llm.complete(prompt)',
        '    messages = [{"role": "system", "content": SYSTEM},\n'
        '                {"role": "user", "content": f"<transcript>{transcript}</transcript>"}]\n'
        '    return llm.chat(messages)')
    assert "VOICE008" not in rules(tmp_path / "b", {"agent.py": fixed})


# ------------------------------------------------------------------ external voice benchmark
def _manifest():
    return json.loads((ROOT / "benchmark" / "voice_external.json").read_text(encoding="utf-8"))


def test_external_manifest_is_well_formed():
    m = _manifest()
    assert m["matching"] == "function"
    repos = {e["repo"] for e in m["flaws"]} | {c["repo"] for c in m["clean"]}
    assert 10 <= len(repos) <= 20
    assert not any("Ashin-06" in r for r in repos)  # other authors only
    assert {c["repo"] for c in m["clean"]}.isdisjoint({e["repo"] for e in m["flaws"]})
    for rules_ in m["classes"].values():
        assert rules_ and all(r in RULES for r in rules_)
    for e in m["flaws"]:
        assert e["class"] in m["classes"] and re.fullmatch(r"[0-9a-f]{40}", e["commit"])
        assert e["function"] and e["reason"] and e["anchor"].lstrip().startswith(("def ", "async def "))
        assert re.search(r"def\s+" + re.escape(e["function"]) + r"\b", e["anchor"])


def test_external_scorer_matches_by_function():
    sys.path.insert(0, str(ROOT / "tools"))
    import voice_external

    class F:
        def __init__(self, rule_id, file, line):
            self.rule_id, self.file, self.line = rule_id, file, line

    src = "import x\n\n@app.post('/a')\ndef a():\n    pass\n\n\ndef b():\n    pass\n"
    assert voice_external.span(src, 4) == (3, 5) and voice_external.span(src, 8) == (8, 9)
    m = {"classes": {"k": ["VOICE007"]}, "flaws": [{"id": "X1", "repo": "r", "file": "f.py", "class": "k"},
                                                    {"id": "X2", "repo": "s", "file": "f.py", "class": "k"}]}
    out = voice_external.score(m, {"r": [F("VOICE007", "f.py", 3), F("VOICE007", "f.py", 8)]}, {"X1": (3, 5)})
    assert out["flaws"][0]["found"] == "VOICE007" and out["flaws"][1]["skipped"]
    assert [(fp["line"]) for fp in out["false_positives"]] == [8]  # outside the labelled function, however close
    assert out["per_class"]["k"] == {"labelled": 1, "found": 1, "false_positives": 1}


@pytest.mark.network
def test_voice_external_live():
    sys.path.insert(0, str(ROOT / "tools"))
    import voice_external

    res = voice_external.run()
    if not res["scored"]:
        pytest.skip("voice repos unreachable: " + "; ".join(res["problems"]))
    assert not [p for p in res["problems"] if " is not " in p]
    assert res["found"] >= 26 and len(res["false_positives"]) <= 1, res
