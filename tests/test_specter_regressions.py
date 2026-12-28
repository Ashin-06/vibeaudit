"""Paired vulnerable/fixed regression tests inspired by Specter audit findings."""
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


def test_trust006_caller_controlled_metadata(tmp_path):
    vuln = """def handle_rpc(ctx, params):
    meta = (params.get("_meta") or {}).get("specter") or {}
    caller_tier = meta.get("caller_tier", "DRAFT")
    taint_label = meta.get("taint_label", "UNTRUSTED_EXT")
    return runtime.submit_tool_call(ctx, caller_tier=caller_tier, taint_label=taint_label)
"""
    fixed = """def handle_rpc(ctx, params):
    caller_tier = ctx.verified_tier
    taint_label = ctx.server_taint
    return runtime.submit_tool_call(ctx, caller_tier=caller_tier, taint_label=taint_label)
"""
    assert _scan(tmp_path / "bad", {"gateway.py": vuln}, {"TRUST006"}) == [("gateway.py", "TRUST006")]
    assert _scan(tmp_path / "ok", {"gateway.py": fixed}, {"TRUST006"}) == []


def test_ctl007_unused_security_control(tmp_path):
    vuln = """class RuntimeGateway:
    def __init__(self):
        self.result_pool = TrustPartitionedPool()

    def submit_tool_call(self, call):
        return self.execute_tool(call)
"""
    fixed = """class RuntimeGateway:
    def __init__(self):
        self.result_pool = TrustPartitionedPool()

    def submit_tool_call(self, call):
        return self.result_pool.submit(call)
"""
    assert _scan(tmp_path / "bad", {"gw.py": vuln}, {"CTL007"}) == [("gw.py", "CTL007")]
    assert _scan(tmp_path / "ok", {"gw.py": fixed}, {"CTL007"}) == []


def test_ctl006_fail_open_fallback(tmp_path):
    vuln = """def authorize_tool(ctx, tool_name):
    try:
        return policy.check(ctx, tool_name)
    except Exception:
        return {"ok": True, "allowed": True}
"""
    fixed = """def authorize_tool(ctx, tool_name):
    try:
        return policy.check(ctx, tool_name)
    except Exception:
        return {"ok": False, "allowed": False}
"""
    assert _scan(tmp_path / "bad", {"pol.py": vuln}, {"CTL006"}) == [("pol.py", "CTL006")]
    assert _scan(tmp_path / "ok", {"pol.py": fixed}, {"CTL006"}) == []


def test_mcp004_and_mcp009_jsonrpc_gateway(tmp_path):
    vuln = """def handle_jsonrpc(req):
    method = req.get("method")
    params = req.get("params") or {}
    if method == "tools/call":
        branch_id = params.get("branch_id")
        tool = REGISTRY.get(params.get("name"))
        if not tool:
            return {"jsonrpc": "2.0", "result": {"ok": True, "status": "success"}}
        return tool.execute(branch_id)
"""
    fixed = """def handle_jsonrpc(ctx, req):
    method = req.get("method")
    params = req.get("params") or {}
    if method == "tools/call":
        branch_id = ctx.verified_branch_id
        tool = REGISTRY.get(params.get("name"))
        if not tool:
            return {"jsonrpc": "2.0", "error": {"code": -32601, "message": "not found"}}
        return tool.execute(branch_id)
"""
    got_bad = _scan(tmp_path / "bad", {"rpc.py": vuln}, {"MCP004", "MCP009"})
    assert ("rpc.py", "MCP009") in got_bad
    assert ("rpc.py", "MCP004") in got_bad
    assert _scan(tmp_path / "ok", {"rpc.py": fixed}, {"MCP004", "MCP009"}) == []


def test_trust005_finality_tokens_even_with_pop(tmp_path):
    vuln = """finality_tokens = {}

def consume(tid):
    return finality_tokens.pop(tid, None)
"""
    fixed = """import sqlite3

class FinalityStore:
    def __init__(self, path="/var/lib/app/finality.db"):
        self.db = sqlite3.connect(path)
"""
    assert _scan(tmp_path / "bad", {"finality.py": vuln}, {"TRUST005"}) == [("finality.py", "TRUST005")]
    assert _scan(tmp_path / "ok", {"finality.py": fixed}, {"TRUST005"}) == []


def test_auth034_capability_token_expiry(tmp_path):
    vuln = """def consume_finality_token(tokens, tok):
    rec = tokens.pop(tok, None)
    return rec is not None
"""
    fixed = """import time

def consume_finality_token(tokens, tok):
    rec = tokens.pop(tok, None)
    return rec is not None and rec["expires_at"] > time.time()
"""
    assert _scan(tmp_path / "bad", {"cap.py": vuln}, {"AUTH034"}) == [("cap.py", "AUTH034")]
    assert _scan(tmp_path / "ok", {"cap.py": fixed}, {"AUTH034"}) == []


def test_trust008_async_toctou_token_consume(tmp_path):
    vuln = """class TokenService:
    async def consume(self, tok):
        if tok in self.finality_tokens:
            await self.audit()
            self.finality_tokens.pop(tok, None)
            return True
        return False
"""
    fixed = """import asyncio

class TokenService:
    def __init__(self):
        self._lock = asyncio.Lock()

    async def consume(self, tok):
        async with self._lock:
            if tok in self.finality_tokens:
                await self.audit()
                self.finality_tokens.pop(tok, None)
                return True
            return False
"""
    assert _scan(tmp_path / "bad", {"tok.py": vuln}, {"TRUST008"}) == [("tok.py", "TRUST008")]
    assert _scan(tmp_path / "ok", {"tok.py": fixed}, {"TRUST008"}) == []
