import hashlib
import hmac
import secrets

from pydantic import BaseModel


class Challenge(BaseModel):
    challenge_id: str
    prompt: str
    expected_tokens: list[str]
    signature: str


class PublicChallenge(BaseModel):
    challenge_id: str
    prompt: str


class ChallengeGuard:
    def __init__(self, secret: bytes = b"server-side"):
        self._secret = secret
        self._live: dict[str, Challenge] = {}

    def issue_challenge(self, session_id: str) -> Challenge:
        cid = f"vc-{secrets.token_urlsafe(16)}"
        words = ["amber", "river", "seven"]
        sig = hmac.new(self._secret, (session_id + " ".join(words)).encode(), hashlib.sha256).hexdigest()
        ch = Challenge(challenge_id=cid, prompt="Say: " + " ".join(words), expected_tokens=words, signature=sig)
        self._live[cid] = ch
        return ch

    def to_public(self, ch: Challenge) -> PublicChallenge:
        return PublicChallenge(challenge_id=ch.challenge_id, prompt=ch.prompt)
