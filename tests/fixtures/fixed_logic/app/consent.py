import hashlib
import uuid


class ConsentStore:
    """Consent records with a chain-of-custody log."""

    def __init__(self):
        self.records: dict[str, dict] = {}
        self.custody_log: list[dict] = []

    def issue(self, purposes, raw: bytes, audio, sr, owner_id: str) -> str:
        consent_id = uuid.uuid4().hex
        evidence_hash = hashlib.sha256(raw).hexdigest()  # the bytes that were received
        self.records[consent_id] = {"purposes": purposes, "sr": sr, "owner_id": owner_id, "frames": len(audio)}
        self.custody_log.append({"consent_id": consent_id, "evidence_hash": evidence_hash})
        return consent_id

    def get(self, consent_id: str):
        return self.records.get(consent_id)

    def revoke_consent(self, consent_id: str, reason: str) -> None:
        self.records.pop(consent_id, None)
