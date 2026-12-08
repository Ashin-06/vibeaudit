import hashlib
import uuid


class ConsentStore:
    """Consent records with a chain-of-custody log."""

    def __init__(self):
        self.records: dict[str, dict] = {}
        self.custody_log: list[dict] = []

    def issue(self, purposes, audio, sr) -> str:
        consent_id = uuid.uuid4().hex[:8]  # expect: AUTH026
        evidence_hash = hashlib.sha256(audio.astype("float32").tobytes()).hexdigest()  # expect: DATA027
        self.records[consent_id] = {"purposes": purposes, "sr": sr}
        self.custody_log.append({"consent_id": consent_id, "evidence_hash": evidence_hash})
        return consent_id

    def revoke_consent(self, consent_id: str, reason: str) -> None:
        self.records.pop(consent_id, None)
