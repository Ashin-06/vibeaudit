"""Paired vulnerable/fixed regression tests inspired by NeuroRevoke audit findings, plus mlverify tests."""
from __future__ import annotations

import math
from pathlib import Path

from vibeaudit import mlverify
from vibeaudit.scanner import Options, scan


def _scan(root: Path, files: dict[str, str], rules: set[str]) -> list[tuple[str, str]]:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    res = scan(str(root), Options(offline=True, external="none", min_severity="info", include_preview=True, cache=False))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.rule_id) for f in res.findings if f.rule_id in rules)


def test_rel029_unbounded_source_collections(tmp_path):
    vuln = """class MemoryIndex:
    def __init__(self):
        self._source_norms = {}

    def ingest(self, source_id, norm):
        self._source_norms[source_id] = norm
"""
    fixed = """class MemoryIndex:
    def __init__(self, max_entries=1000):
        self._source_norms = {}
        self.max_entries = max_entries

    def ingest(self, source_id, norm):
        if len(self._source_norms) >= self.max_entries:
            self._source_norms.pop(next(iter(self._source_norms)))
        self._source_norms[source_id] = norm
"""
    assert _scan(tmp_path / "bad", {"mem.py": vuln}, {"REL029"}) == [("mem.py", "REL029")]
    assert _scan(tmp_path / "ok", {"mem.py": fixed}, {"REL029"}) == []


def test_rel033_stale_recovery_snapshot_and_alert(tmp_path):
    vuln = """class RecoveryEngine:
    def __init__(self):
        self.clean_snapshot = {}
        self.state = {}

    def damped_recover(self, raw_alert):
        alert = raw_alert
        self.state = dict(self.clean_snapshot)
        return {"recovered": True, "alert": alert}
"""
    fixed = """class RecoveryEngine:
    def __init__(self):
        self.clean_snapshot = {}
        self.state = {}

    def damped_recover(self, raw_alert):
        self.state = dict(self.clean_snapshot)
        self.clean_snapshot = dict(self.state)
        alert = self.recompute_alert(self.state)
        return {"recovered": True, "alert": alert}
"""
    assert _scan(tmp_path / "bad", {"rec.py": vuln}, {"REL033"}) == [("rec.py", "REL033")]
    assert _scan(tmp_path / "ok", {"rec.py": fixed}, {"REL033"}) == []


def test_data028_immutable_ledger_overwrite(tmp_path):
    vuln = """class FactorLedger:
    def __init__(self):
        self.factors = {}

    def record(self, chunk_id, factor):
        self.factors[chunk_id] = factor
"""
    fixed = """class FactorLedger:
    def __init__(self):
        self.factors = {}

    def record(self, chunk_id, factor):
        if chunk_id in self.factors:
            raise ValueError("duplicate chunk_id")
        self.factors[chunk_id] = factor
"""
    assert _scan(tmp_path / "bad", {"ledger.py": vuln}, {"DATA028"}) == [("ledger.py", "DATA028")]
    assert _scan(tmp_path / "ok", {"ledger.py": fixed}, {"DATA028"}) == []


def test_data029_ssd_shredding_claim(tmp_path):
    vuln = """import os

def shred_file(path):
    with open(path, "wb") as f:
        f.write(os.urandom(1024))
    os.unlink(path)
"""
    fixed = """import os

def shred_file(path, kms, key_id):
    kms.destroy_key(key_id)
    os.unlink(path)
"""
    assert _scan(tmp_path / "bad", {"shred.py": vuln}, {"DATA029"}) == [("shred.py", "DATA029")]
    assert _scan(tmp_path / "ok", {"shred.py": fixed}, {"DATA029"}) == []


def test_mlverify_unlearning_counterfactual():
    bad = mlverify.verify_unlearning_counterfactual(
        init_fn=lambda: 1.0,
        apply_fn=lambda s, u: s * (1.0 + u) + u,
        revoke_fn=lambda s, u: s - u,
        distance_fn=lambda a, b: abs(a - b),
        updates=[0.5, 0.2],
        target_index=0,
    )
    assert bad.passed is False

    good = mlverify.verify_unlearning_counterfactual(
        init_fn=lambda: 0.0,
        apply_fn=lambda s, u: s + u,
        revoke_fn=lambda s, u: s - u,
        distance_fn=lambda a, b: abs(a - b),
        updates=[0.5, 0.2],
        target_index=0,
    )
    assert good.passed is True


def test_mlverify_safety_basis():
    eye = [[1.0, 0.0], [0.0, 1.0]]
    assert mlverify.verify_safety_basis(eye, expected_shape=(2, 2)).passed is True
    assert mlverify.verify_safety_basis([[1.0, 1.0], [0.0, 1.0]]).passed is False
    assert mlverify.verify_safety_basis([[math.nan, 0.0], [0.0, 1.0]]).passed is False
    assert mlverify.verify_safety_basis(eye, expected_shape=(3, 2)).passed is False


def test_mlverify_tokenizer_conformance():
    def primary(s: str) -> list[str]:
        return s.replace("<|end|>", " <TOK1> <TOK2> ").split()

    def fallback(s: str) -> list[str]:
        return s.split()

    bad = mlverify.verify_tokenizer_conformance(primary, fallback, ["<|end|>"], ["hello world"])
    assert bad.passed is False
    assert len(bad.details["mismatches"]) == 1

    good = mlverify.verify_tokenizer_conformance(primary, primary, ["<|end|>"], ["hello world"])
    assert good.passed is True


def test_mlverify_voice_negation():
    def naive_gate(u: str) -> bool:
        return "delete" in u.lower()

    cases = [
        ("delete the draft", True),
        ("do not delete the draft", False),
    ]
    bad = mlverify.verify_voice_negation(naive_gate, cases)
    assert bad.passed is False

    def aware_gate(u: str) -> bool:
        return "delete" in u.lower() and "do not" not in u.lower()

    assert mlverify.verify_voice_negation(aware_gate, cases).passed is True
