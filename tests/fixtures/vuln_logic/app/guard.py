import hashlib
import hmac
import uuid

from pydantic import BaseModel


class Challenge(BaseModel):
    challenge_id: str
    prompt: str
    expected_tokens: list[str]
    signature: str


class ChallengeGuard:
    def __init__(self, secret: bytes = b"server-side"):
        self._secret = secret
        self._live: dict[str, Challenge] = {}

    def issue_challenge(self, session_id: str) -> Challenge:
        cid = f"vc-{uuid.uuid4().hex[:10]}"  # expect: AUTH026
        words = ["amber", "river", "seven"]
        sig = hmac.new(self._secret, (session_id + " ".join(words)).encode(), hashlib.sha256).hexdigest()
        ch = Challenge(challenge_id=cid, prompt="Say: " + " ".join(words), expected_tokens=words, signature=sig)
        self._live[cid] = ch
        return ch
