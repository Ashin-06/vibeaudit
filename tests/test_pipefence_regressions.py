"""Paired vulnerable/fixed regression tests inspired by PipeFence audit findings."""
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


def test_rel030_unverified_aggregate_commit_status(tmp_path):
    vuln = """def run_chain(coord, tx_ids):
    results = []
    for tx_id in tx_ids:
        outcome = coord.try_commit(tx_id)
        results.append(outcome)
    return {"status": "COMMITTED", "results": results}
"""
    fixed = """def run_chain(coord, tx_ids):
    results = []
    for tx_id in tx_ids:
        outcome = coord.try_commit(tx_id)
        results.append(outcome)
    status = "COMMITTED" if all(r.ok for r in results) else "FAILED"
    return {"status": status, "results": results}
"""
    assert _scan(tmp_path / "bad", {"chain.py": vuln}, {"REL030"}) == [("chain.py", "REL030")]
    assert _scan(tmp_path / "ok", {"chain.py": fixed}, {"REL030"}) == []


def test_rel031_differential_guard_bypass(tmp_path):
    vuln = """class Coordinator:
    def commit(self, tx):
        self.check_lease(tx)
        self.check_ancestry(tx)
        self.state[tx.id] = "COMMITTED"

    def commit_join_atomic(self, txs):
        for tx in txs:
            self.state[tx.id] = "COMMITTED"
"""
    fixed = """class Coordinator:
    def commit(self, tx):
        self.check_lease(tx)
        self.check_ancestry(tx)
        self.state[tx.id] = "COMMITTED"

    def commit_join_atomic(self, txs):
        for tx in txs:
            self.check_lease(tx)
            self.check_ancestry(tx)
            self.state[tx.id] = "COMMITTED"
"""
    assert _scan(tmp_path / "bad", {"coord.py": vuln}, {"REL031"}) == [("coord.py", "REL031")]
    assert _scan(tmp_path / "ok", {"coord.py": fixed}, {"REL031"}) == []


def test_trust008_concurrent_spend_race(tmp_path):
    vuln = """class BudgetGuard:
    async def reserve(self, amount):
        if self.spend + amount <= self.limit:
            await self.notify()
            self.spend += amount
"""
    fixed = """import asyncio

class BudgetGuard:
    def __init__(self):
        self._lock = asyncio.Lock()

    async def reserve(self, amount):
        async with self._lock:
            if self.spend + amount <= self.limit:
                await self.notify()
                self.spend += amount
"""
    assert _scan(tmp_path / "bad", {"budget.py": vuln}, {"TRUST008"}) == [("budget.py", "TRUST008")]
    assert _scan(tmp_path / "ok", {"budget.py": fixed}, {"TRUST008"}) == []


def test_trust007_hmac_identity_and_replay(tmp_path):
    vuln = """import hmac, hashlib

def verify_envelope(body, sig, secret):
    expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    return expected == sig
"""
    fixed = """import hmac, hashlib, time

def verify_envelope(session_id, nonce, expires_at, role, body, sig, key_by_sender):
    if time.time() > expires_at or seen_nonce(nonce):
        return False
    key = key_by_sender(session_id)
    msg = f"{session_id}:{nonce}:{expires_at}:{role}:{body}".encode()
    expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
"""
    assert ("sig.py", "TRUST007") in _scan(tmp_path / "bad", {"sig.py": vuln}, {"TRUST007"})
    assert _scan(tmp_path / "ok", {"sig.py": fixed}, {"TRUST007"}) == []


def test_rel032_dag_edge_builder_no_cycle_check(tmp_path):
    vuln = """class PipelineDAG:
    def __init__(self):
        self.edges = {}

    def add_edge(self, stage, parent):
        self.edges.setdefault(stage, []).append(parent)
"""
    fixed = """class PipelineDAG:
    def __init__(self):
        self.edges = {}

    def has_cycle(self, stage, parent):
        return stage == parent

    def add_edge(self, stage, parent):
        if self.has_cycle(stage, parent):
            raise ValueError("cycle")
        self.edges.setdefault(stage, []).append(parent)
"""
    assert _scan(tmp_path / "bad", {"dag.py": vuln}, {"REL032"}) == [("dag.py", "REL032")]
    assert _scan(tmp_path / "ok", {"dag.py": fixed}, {"REL032"}) == []


def test_auth028_cross_run_ancestry(tmp_path):
    vuln = """class StageStore:
    def __init__(self):
        self.stages = {}

    def get_ancestor(self, run_id, ancestor_id):
        return self.stages.get(ancestor_id)
"""
    fixed = """class StageStore:
    def __init__(self):
        self.stages = {}

    def get_ancestor(self, run_id, ancestor_id):
        rec = self.stages.get(ancestor_id)
        if rec is None or rec.run_id != run_id:
            raise ValueError("cross-run ancestry")
        return rec
"""
    assert _scan(tmp_path / "bad", {"anc.py": vuln}, {"AUTH028"}) == [("anc.py", "AUTH028")]
    assert _scan(tmp_path / "ok", {"anc.py": fixed}, {"AUTH028"}) == []


def test_trust005_in_memory_lease_epoch(tmp_path):
    vuln = """class LeaseManager:
    def __init__(self):
        self._lease_epoch = 0
"""
    fixed = """import sqlite3

class LeaseManager:
    def __init__(self, db_path="/var/lib/app/leases.db"):
        self.db = sqlite3.connect(db_path)
"""
    assert _scan(tmp_path / "bad", {"lease.py": vuln}, {"TRUST005"}) == [("lease.py", "TRUST005")]
    assert _scan(tmp_path / "ok", {"lease.py": fixed}, {"TRUST005"}) == []
