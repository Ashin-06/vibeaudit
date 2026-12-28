"""Paired vulnerable/fixed regression tests inspired by ChannelSeal audit findings."""
from __future__ import annotations

from pathlib import Path

from vibeaudit.scanner import Options, scan


def _scan(root: Path, files: dict[str, str], rules: set[str]) -> list[tuple[str, str]]:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    res = scan(str(root), Options(offline=True, external="none", min_severity="info", include_preview=True, cache=False))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.rule_id) for f in res.findings if f.rule_id in rules)


def test_trust003_and_llm001_message_role_spoofing(tmp_path):
    vuln = """from flask import Flask, request
app = Flask(__name__)

def sanitize_text(t):
    return t.replace("<", "")

def seal_messages(messages):
    sealed = []
    for msg in messages:
        role = msg.get("role")
        if role in ("system", "developer", "assistant"):
            sealed.append(msg)
        else:
            sealed.append(sanitize_text(msg.get("content", "")))
    return sealed

@app.post("/chat")
def chat():
    messages = request.json["messages"]
    return client.chat.completions.create(model="gpt-4o", messages=messages, max_tokens=200)
"""
    fixed = """from flask import Flask, request
app = Flask(__name__)

def sanitize_text(t):
    return t.replace("<", "")

def seal_messages(messages):
    return [{"role": "user", "content": sanitize_text(m.get("content", ""))} for m in messages]

@app.post("/chat")
def chat():
    text = sanitize_text(request.json["text"])
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": text}], max_tokens=200)
"""
    got = _scan(tmp_path / "bad", {"chat.py": vuln}, {"TRUST003", "LLM001"})
    assert ("chat.py", "TRUST003") in got
    assert ("chat.py", "LLM001") in got
    assert _scan(tmp_path / "ok", {"chat.py": fixed}, {"TRUST003", "LLM001"}) == []


def test_auth019_signing_oracle_accepts_caller_role(tmp_path):
    vuln = """from pydantic import BaseModel

class SignReq(BaseModel):
    role: str
    payload: str

def sign_control(req: SignReq):
    return issue_token(role=req.role, payload=req.payload)
"""
    fixed = """from pydantic import BaseModel

class SignReq(BaseModel):
    role: str
    payload: str

def sign_control(req: SignReq, current_user):
    if not current_user.is_admin:
        raise PermissionError("forbidden")
    return issue_token(role=req.role, payload=req.payload)
"""
    assert _scan(tmp_path / "bad", {"oracle.py": vuln}, {"AUTH019"}) == [("oracle.py", "AUTH019")]
    assert _scan(tmp_path / "ok", {"oracle.py": fixed}, {"AUTH019"}) == []


def test_trust007_hmac_missing_field_binding(tmp_path):
    vuln = """import hmac, hashlib

def sign_envelope(secret, role, session_id, nonce, payload):
    return hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()
"""
    fixed = """import hmac, hashlib, time

def sign_envelope(key_by_sender, role, session_id, nonce, expires_at, payload):
    key = key_by_sender(session_id)
    msg = f"{role}:{session_id}:{nonce}:{expires_at}:{payload}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()
"""
    assert ("bind.py", "TRUST007") in _scan(tmp_path / "bad", {"bind.py": vuln}, {"TRUST007"})
    assert _scan(tmp_path / "ok", {"bind.py": fixed}, {"TRUST007"}) == []


def test_llm039_approximate_tokenizer_fallback(tmp_path):
    vuln = """def count_tokens(text):
    try:
        return len(enc.encode(text))
    except ImportError:
        return len(text.split())
"""
    fixed = """def count_tokens(text):
    return len(enc.encode(text))
"""
    assert _scan(tmp_path / "bad", {"tok.py": vuln}, {"LLM039"}) == [("tok.py", "LLM039")]
    assert _scan(tmp_path / "ok", {"tok.py": fixed}, {"LLM039"}) == []


def test_be005_dns_rebinding_ssrf(tmp_path):
    vuln = """import ipaddress, socket, requests
from urllib.parse import urlparse

def fetch_safe(url):
    ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))
    if ip.is_private or ip.is_loopback:
        raise ValueError("blocked")
    return requests.get(url, timeout=5)
"""
    fixed = """import ipaddress, socket, requests
from urllib.parse import urlparse

def fetch_safe(url):
    ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))
    if ip.is_private or ip.is_loopback:
        raise ValueError("blocked")
    session = requests.Session()
    session.mount("https://", PinnedHTTPAdapter(str(ip)))
    return session.get(url, timeout=5, allow_redirects=False)
"""
    assert _scan(tmp_path / "bad", {"ssrf.py": vuln}, {"BE005"}) == [("ssrf.py", "BE005")]
    assert _scan(tmp_path / "ok", {"ssrf.py": fixed}, {"BE005"}) == []


def test_auth033_forwarded_upstream_authorization_header(tmp_path):
    vuln = """from flask import Flask, request
import requests

app = Flask(__name__)

@app.post("/proxy")
def proxy():
    auth = request.headers.get("X-Upstream-Authorization")
    return requests.get("https://api.example.com/data", headers={"Authorization": auth}, timeout=5)
"""
    fixed = """from flask import Flask
import os, requests

app = Flask(__name__)

@app.post("/proxy")
def proxy():
    token = os.environ["UPSTREAM_TOKEN"]
    return requests.get("https://api.example.com/data", headers={"Authorization": f"Bearer {token}"}, timeout=5)
"""
    assert _scan(tmp_path / "bad", {"proxy.py": vuln}, {"AUTH033"}) == [("proxy.py", "AUTH033")]
    assert _scan(tmp_path / "ok", {"proxy.py": fixed}, {"AUTH033"}) == []
