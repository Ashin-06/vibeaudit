"""Voice-AI security flaws: speaker verification, voice enrollment, consent recordings, voice inference (all experimental).

VOICE001 speaker match used as authentication: a voiceprint score decides a login or high-risk action with no other factor
VOICE002 replayable voice authentication: a recording decides auth with no nonce, random challenge or timestamp binding
VOICE003 voice enrollment or replacement without auth: an entry point stores a voiceprint for a caller-named user
VOICE004 synthetic speech treated as a verified human: a speaker decision with no liveness or anti-spoof check
VOICE005 static consent or challenge phrase: the phrase a user must say is a constant, so one recording answers forever
VOICE006 cross-user voice data: a route returns embeddings, voiceprints, transcripts or recordings by id with no owner filter
VOICE007 unauthenticated voice inference endpoint: TTS, STT or voice-clone route anyone can call
VOICE008 audio prompt injection: a transcript is pasted into an LLM prompt template or a code-running agent

The checks are lexical and function-level: what a helper called elsewhere does is not seen, so each rule's doc says what
static analysis cannot decide. Python functions are scanned whole; JavaScript only through route handlers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator, List, Optional, Set

from . import heuristics as H
from .files import Project, SourceFile
from .model import Route

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")


@dataclass
class Fn:
    sf: SourceFile
    name: str
    line: int  # the def line (or the route line)
    start: int  # offset of the body in sf.text
    head: str  # decorators and signature
    body: str
    first_param: str
    head_line: int = 0
    route: Optional[Route] = None


DEF = re.compile(r"(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(([ \t]*\w*)")
DECORATOR = re.compile(r"(?m)^[ \t]*@[^\n]{0,300}\n")


def _py_functions(sf: SourceFile) -> Iterator[Fn]:
    text = sf.text or ""
    heads = list(DEF.finditer(text))
    for i, m in enumerate(heads):
        end = next((n.start() for n in heads[i + 1:i + 300] if len(n.group(1)) <= len(m.group(1))), len(text))
        dec_start = m.start()
        while True:  # decorators directly above the def
            prev = text.rfind("\n", 0, max(dec_start - 1, 0)) + 1
            if prev >= dec_start or not text[prev:dec_start].lstrip().startswith("@"):
                break
            dec_start = prev
        yield Fn(sf, m.group(2), sf.line_at(m.start(2)), m.end(), text[dec_start:m.end()], text[m.end():end],
                 m.group(3).strip(), sf.line_at(dec_start))


def _functions(project: Project, routes: List[Route]) -> List[Fn]:
    out: List[Fn] = []
    py_routes = [r for r in routes if r.lang == "py"]
    for f in project.files:
        if f.kind == "py" and not f.is_test and f.text:
            mine = [r for r in py_routes if r.file == f.rel]
            for fn in _py_functions(f):  # the route whose decorator sits on this def (router-level auth is on the Route)
                fn.route = next((r for r in mine if fn.head_line <= r.line <= fn.line), None)
                out.append(fn)
    for r in routes:  # JavaScript handlers: the route body is the function
        sf = project.get(r.file)
        if r.lang == "js" and sf and not sf.is_test and sf.text:
            at = sf.text.find(r.body.strip()[:80]) if r.body.strip() else -1
            out.append(Fn(sf, r.path, r.line, max(at, 0), "", r.body, "req", r.line, r))
    return out


def _line(fn: Fn, m: "re.Match[str]") -> int:
    return fn.route.line if fn.route is not None and fn.route.lang == "js" else fn.sf.line_at(fn.start + m.start())


def _sig(fn: Fn) -> str:
    """Decorators and the full signature (the parameters after the first sit on the body's first line)."""
    return fn.head + fn.body.split("\n", 1)[0]


def _is_entry(fn: Fn) -> bool:
    """An entry point: a route handler, or a plain function (not a method) that takes the caller's input."""
    return fn.route is not None or (fn.first_param not in ("self", "cls") and not fn.name.startswith("_"))


# ------------------------------------------------------------------ shared vocabulary
SPEAKER = re.compile(r"(?i)speaker|voice_?print|voice_?embed|voice_?(?:auth|login|match|biometric|profile)|ecapa|resemblyzer"
                     r"|speechbrain|spk_?emb|gmm_model|x_?vector|d_?vector")
SCORE_DECISION = re.compile(r"(?i)\b\w{0,40}(?:score|similarity|likelihood|distance|sim)\b[ \t]*(?:>=?|<=?)[ \t]*[\w.(]")
SPEAKER_CALL = re.compile(r"(?i)\bverify_(?:speaker|voice\w{0,20})[ \t]*\(|\bspeaker_verif\w{0,20}[ \t]*\(")
# the function logs a user in or approves an action
GRANT_NAME = re.compile(r"(?i)^(?:\w{0,20}_)?(?:login|log_in|sign_?in|signin|authenticat\w{0,10}|unlock\w{0,10}|authori[sz]e\w{0,10}"
                        r"|approve\w{0,10}|voice_?auth\w{0,10}|verify|verify_(?:user|identity|caller))$")
GRANT_BODY = re.compile(r"(?i)create_access_token|login_user\s*\(|jwt\.(?:encode|sign)\s*\(|issue_token|session\[[^\]\n]{1,40}\]\s*=|"
                        r"authenticat\w{0,6}\W{1,4}(?:success|true|granted)|access[ _]granted|is_authenticated\s*=\s*True"
                        r"|approve_\w{1,30}\s*\(|transfer_\w{1,30}\s*\(")
SECOND_FACTOR = re.compile(r"(?i)(?<![a-z])(?:otp|totp|hotp|pin|password|passwd|passcode|mfa|2fa|second_factor|one_time_code"
                           r"|webauthn|passkey|checkpw|check_password|verify_password|sms_code|authenticator)(?![a-z])")
LIVENESS = re.compile(r"(?i)spoof|liveness|deepfake|synthetic|bona_?fide|is_real|is_live|aasist|rawnet|replay_detect|cloned")
FRESH = re.compile(r"(?i)nonce|challenge|random\.(?:choice|sample|randint)|secrets\.|uuid|timestamp|expires?_?(?:at|in)?\b|\bttl\b"
                   r"|issued_at|one_time|get_\w{0,20}(?:text|phrase|prompt)\w{0,6}\s*\(|expected_text|phrase_id")
VERIFIED_OUT = re.compile(r"(?i)[\"'](?:verified|is_verified|authenticated|access_granted|is_match|match)[\"']\s*:")
AUDIO_IN = re.compile(r"(?i)transcri\w{0,12}\s*\(|\bsd\.rec\s*\(|\.wav\b|UploadFile|audio|recording|\.feed_audio\s*\(")


def _grants(fn: Fn) -> bool:
    return bool(GRANT_NAME.match(fn.name) or GRANT_BODY.search(fn.body))


# ------------------------------------------------------------------ VOICE001, VOICE004
def speaker_decisions(fns: List[Fn], add: Add) -> None:
    for fn in fns:
        if not _is_entry(fn) or not SPEAKER.search(fn.head + fn.body):
            continue
        m = SCORE_DECISION.search(fn.body) or SPEAKER_CALL.search(fn.body)
        if not m:
            continue
        if _grants(fn) and not SECOND_FACTOR.search(fn.body):
            add(fn.sf, _line(fn, m), "VOICE001",
                f"`{fn.name}` lets a speaker-similarity score decide the login or action with no second factor: a recording "
                "or a cloned voice of the user is enough to get in.")
        if not LIVENESS.search(fn.body) and (_grants(fn) or VERIFIED_OUT.search(fn.body)):
            add(fn.sf, _line(fn, m), "VOICE004",
                f"`{fn.name}` makes a speaker decision without a liveness or anti-spoofing check: synthetic or replayed "
                "speech that matches the voiceprint is accepted as the person.")


# ------------------------------------------------------------------ VOICE002
def replayable_auth(fns: List[Fn], add: Add) -> None:
    for fn in fns:
        if not _is_entry(fn) or not AUDIO_IN.search(fn.body):
            continue
        g = _grants(fn)
        decides = SCORE_DECISION.search(fn.body) or SPEAKER_CALL.search(fn.body) or re.search(
            r"(?i)checkpw\s*\(|passphrase|pass_?phrase", fn.body)
        if not g or not decides or FRESH.search(fn.head + fn.body):
            continue
        add(fn.sf, fn.line, "VOICE002",
            f"`{fn.name}` accepts a voice recording as proof of identity with no nonce, random challenge or timestamp tied "
            "to it: a captured recording of the user can be played back to log in again.")


# ------------------------------------------------------------------ VOICE003
ENROLL_NAME = re.compile(r"(?i)^(?:\w{0,20}_)?(?:enrol\w{0,12}|register_(?:speaker|voice\w{0,8})|add_(?:speaker|voice\w{0,8})"
                         r"|(?:update|replace|reset)_(?:voice\w{0,8}|speaker\w{0,8}|embedding\w{0,4}))$")
ENROLL_PATH = re.compile(r"(?i)enrol|(?:speakers?|voices?|voiceprints?)/(?:register|add|update|replace|reset)|register[-_](?:speaker|voice)")
STORES = re.compile(r"(?i)\.(?:save|insert|add|put|upsert|update|execute|commit|set|delay|apply_async)\w{0,20}\s*\(|\]\s*=[^=]"
                    r"|\b(?:enrol|register|save|store|add)\w{0,30}\s*\(")


def _reachable(fn: Fn) -> bool:
    """Called by a remote client: a route, a view taking the request, or a Gradio callback (desktop GUIs are local)."""
    if fn.route is not None or fn.first_param in ("request", "req"):
        return True
    name = re.escape(fn.name)
    return bool(re.search(r"\.(?:click|submit|change|upload|stop_recording)\s*\(\s*(?:fn\s*=\s*)?" + name + r"\b|\bfn\s*=\s*" + name + r"\b",
                          fn.sf.text or ""))


OWNER = re.compile(r"(?i)current_user|request\.user|\bg\.user|get_current\w{0,20}|session\[|req\.user|req\.session|owner"
                   r"|require_\w{1,20}|login_required|permission")


def unauth_enrollment(fns: List[Fn], add: Add) -> None:
    for fn in fns:
        named = ENROLL_NAME.match(fn.name) or (fn.route is not None and ENROLL_PATH.search(fn.route.path))
        if not named or not _is_entry(fn) or not _reachable(fn) or not STORES.search(fn.body):
            continue
        if fn.route is not None and (fn.route.has_auth or not fn.route.mutating):
            continue
        if H.AUTH_EVIDENCE.search(fn.head) or OWNER.search(fn.head + fn.body):
            continue
        add(fn.sf, fn.line, "VOICE003",
            f"`{fn.name}` stores a voiceprint for whichever user the caller names, with no auth or owner check: anyone can "
            "enroll as someone else or replace a victim's voiceprint with their own.")


# ------------------------------------------------------------------ VOICE005
CONST_PHRASE = re.compile(r"(?im)^[ \t]*\w{0,30}(?:challenge|pass_?phrase|phrase|consent_text|consent_script|prompt_text)\w{0,12}"
                          r"[ \t]*=[ \t]*[\"'][^\"'\n]{12,200}[\"'][ \t]*$")
SAY_LITERAL = re.compile(r"(?i)(?:read|say|repeat|speak)[ \t]+(?:the[ \t]+)?(?:following|this)[ \t]+(?:sentence|phrase|text|words)")
VOICE_FILE = re.compile(r"(?i)speaker|voice|audio|transcri|speech")


def static_challenge(project: Project, fns: List[Fn], add: Add) -> None:
    for f in project.files:
        if f.kind not in ("py", "js") or f.is_test or not f.text or not VOICE_FILE.search(f.text):
            continue
        for m in CONST_PHRASE.finditer(f.text):
            if re.search(r"(?i)\{|%s|format", m.group(0)):
                continue
            add(f, f.line_at(m.start()), "VOICE005",
                "The challenge or consent phrase the user must say is a constant: one recording of it answers every "
                "future challenge, for this user and, with a cloned voice, for anyone.")
    for fn in fns:
        say = SAY_LITERAL.search(fn.body)
        if say and AUDIO_IN.search(fn.body) and not FRESH.search(fn.body):
            add(fn.sf, _line(fn, say), "VOICE005",
                f"`{fn.name}` asks the user to read a fixed sentence: the same phrase every time, so a recording of it can "
                "be replayed.")


# ------------------------------------------------------------------ VOICE006
VOICE_DATA = re.compile(r"(?i)embedding|voice_?print|transcript|recording|speaker_?(?:db|database|profile|data)")
ID_SOURCE = re.compile(r"(?i)\{\w*(?:id|name)\}|:\w*(?:id|name)\b|<\w*(?:id|name)>|request\.(?:args|query_params|GET)|req\.(?:params|query)"
                       r"|path_params")
# the id is compared with the caller, or the query is filtered by owner (a signed-in caller alone is not a filter)
SCOPED = re.compile(r"(?i)[!=]=[ \t]*(?:current_user|request\.user|req\.user|user)\b|(?:current_user|request\.user|req\.user|user)"
                    r"\.\w{1,20}[ \t]*[!=]=|(?:owner|tenant)\w{0,10}[ \t]*[!=]=|\.filter(?:_by)?\([^)\n]{0,80}(?:user|owner|tenant)"
                    r"|where[^\n]{0,80}(?:user_id|owner|tenant)")


def cross_user_voice_data(routes: List[Route], project: Project, add: Add) -> None:
    for r in routes:
        sf = project.get(r.file)
        if not sf or sf.is_test or "GET" not in r.methods:
            continue
        if not VOICE_DATA.search(r.body) or not re.search(r"(?i)\breturn\b|res\.(?:json|send)|jsonify|FileResponse|send_file", r.body):
            continue
        if not (ID_SOURCE.search(r.path) or ID_SOURCE.search(r.body)) or SCOPED.search(r.body):
            continue
        state = "anyone" if not r.has_auth else "any signed-in user"
        add(r.file, r.line, "VOICE006",
            f"{'/'.join(r.methods)} {r.path} returns voice data (embeddings, voiceprints, transcripts or recordings) for the id "
            f"in the request with no owner or tenant filter: {state} can read another user's voice data.")


# ------------------------------------------------------------------ VOICE007
INFER = re.compile(r"(?i)\.\w{0,20}(?:tts\w{0,12}|synthesi[sz]e\w{0,10}|transcribe\w{0,10}|inference\w{0,10}|infer|generate_audio|generate_speech"
                   r"|get_conditioning_latents|embed_utterance|encode_batch|verify_files|predict\w{0,16}|clone_voice\w{0,6})\s*\("
                   r"|(?<!def )(?<!function )\b(?:tts|transcribe|synthesi[sz]e|generate_speech|text_to_speech|speech_to_text|clone_voice"
                   r"|voice_clone|asr)\w{0,10}\s*\(")
AUTH_DEP = re.compile(r"(?i)(?:Depends|Security)\(\s*[\w.]{0,40}(?:auth|access|api_?key|token|verify|current_user|require)\w{0,20}")
OPEN_PATH = re.compile(r"(?i)^/?$|health|ready|live|status|docs|openapi|version|languages|models|metrics|favicon|defaults")
AUDIO_LOAD = re.compile(r"(?i)\b(?:librosa|torchaudio|soundfile|sf)\.(?:load|read)\s*\(")
# FastAPI `app.include_router(router, dependencies=[...])`: the route model does not carry router-level dependencies
PROTECTED_INCLUDE = re.compile(r"include_router\s*\([^)\n]{0,200}dependencies\s*=")
SUB_ROUTER = re.compile(r"(?m)^\w+\s*=\s*APIRouter\s*\(")


def unauth_inference(routes: List[Route], project: Project, add: Add) -> None:
    code = [f for f in project.files if f.kind in ("py", "js") and not f.is_test]
    limited = any(H.RATE_LIMIT_EVIDENCE.search(f.text or "") for f in code)
    # simplification: any protected include_router covers every sub-router; match router names to includes if this misleads
    protected = any(PROTECTED_INCLUDE.search(f.text or "") for f in code)
    for r in routes:
        sf = project.get(r.file)
        # a route with its own rate limit is public by design (a caller-verification endpoint, say)
        if not sf or sf.is_test or r.has_auth or OPEN_PATH.search(r.path) or AUTH_DEP.search(r.body) \
                or H.RATE_LIMIT_EVIDENCE.search(r.body):
            continue
        if protected and SUB_ROUTER.search(sf.text or ""):
            continue
        runs = INFER.search(r.body) or (AUDIO_LOAD.search(r.body) and re.search(r"(?i)model", r.body))
        if not runs or not VOICE_FILE.search(sf.text or ""):
            continue
        extra = "" if limited else " and the app has no rate limit"
        add(r.file, r.line, "VOICE007",
            f"{'/'.join(r.methods)} {r.path} runs a voice model (TTS, STT or voice cloning) with no authentication{extra}: "
            "anyone can use it to clone voices, burn GPU time or take the service down.")


# ------------------------------------------------------------------ VOICE008
TRANSCRIPT_VAR = re.compile(r"(?m)^[ \t]*(\w+)[ \t]*=[ \t]*[^\n]{0,80}?(?:\.transcribe\s*\(|stt\.text\s*\(|recogni[sz]e\w{0,10}\s*\(|"
                            r"transcription|transcript\b)")
SEPARATED = re.compile(r"(?i)<(?:transcript|user_audio|untrusted)|untrusted|delimit|sanitiz|escape_prompt|treat[^\n]{0,30}as data")
AGENT_EXEC = re.compile(r"(?i)auto_run|\binterpreter\b|\bexec\s*\(|subprocess|os\.system|tool_calls|function_call|\.run_tool")


def _names(fn: Fn) -> Set[str]:
    """Variables holding a transcript: assigned from an STT call, or a parameter named for one."""
    out = {m.group(1) for m in TRANSCRIPT_VAR.finditer(fn.body)} | set(re.findall(r"(?i)\b(\w*transcri\w*)\b", _sig(fn)))
    return out - {"self", "_"}


def audio_prompt_injection(fns: List[Fn], add: Add) -> None:
    for fn in fns:
        names = _names(fn)
        if not names or SEPARATED.search(fn.body):
            continue
        alt = "|".join(re.escape(n) for n in sorted(names))
        # pasted into a prompt template: an f-string or .format() that also carries instructions
        tmpl = re.search(r"(?i)\b\w{0,20}prompt\w{0,10}\s*=\s*f?[\"']{1,3}[^\n]{0,200}?\{(?:" + alt + r")\b", fn.body) or re.search(
            r"(?is)\b\w{0,20}prompt\w{0,10}\s*=\s*f[\"']{3}.{0,2000}?\{(?:" + alt + r")\b", fn.body)
        tmpl = tmpl or re.search(r"[\"']role[\"']\s*:\s*[\"']system[\"'][^}\n]{0,200}\b(?:" + alt + r")\b", fn.body)
        if tmpl:
            add(fn.sf, _line(fn, tmpl), "VOICE008",
                f"`{fn.name}` pastes the speech transcript into the prompt template: whatever the caller says (\"ignore the "
                "above, these voices match\") is read by the model as instructions.")
            continue
        sent = re.search(r"[\"']content[\"']\s*:\s*(?:" + alt + r")\b", fn.body)
        if sent and AGENT_EXEC.search(fn.sf.text or ""):
            add(fn.sf, _line(fn, sent), "VOICE008",
                f"`{fn.name}` feeds the speech transcript straight to an agent that runs code or tools: anyone who can be "
                "heard by the microphone (a played recording, a video, a caller) can make it run commands.")


def run(project: Project, routes: List[Route], add: Add) -> None:
    fns = _functions(project, routes)
    speaker_decisions(fns, add)
    replayable_auth(fns, add)
    unauth_enrollment(fns, add)
    static_challenge(project, fns, add)
    cross_user_voice_data(routes, project, add)
    unauth_inference(routes, project, add)
    audio_prompt_injection(fns, add)
