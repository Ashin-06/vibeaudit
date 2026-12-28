"""Mutation-resilience tests: renamed symbols, helper wrappers, cross-file calls, Pydantic, and self.svc chains."""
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


def test_mutation_renamed_metadata_override(tmp_path):
    code = """def dispatch_incoming(ctx, event_payload):
    ext = event_payload.get("metadata") or {}
    t = ext.get("trust_level", "low")
    return engine.admit(ctx, trust_level=t)
"""
    assert _scan(tmp_path, {"renamed.py": code}, {"TRUST006"}) == [("renamed.py", "TRUST006")]


def test_mutation_cross_file_attribute_chain_taint_and_effect(tmp_path):
    files = {
        "sink.py": (
            "class SqlExecutor:\n"
            "    def run_sql(self, q):\n"
            "        cursor.execute(q)\n"
        ),
        "service.py": (
            "from sink import SqlExecutor\n"
            "class QueryService:\n"
            "    def __init__(self):\n"
            "        self.exec = SqlExecutor()\n"
            "    def search(self, term):\n"
            "        return self.exec.run_sql(f'SELECT * FROM items WHERE name = {term}')\n"
        ),
        "api.py": (
            "from fastapi import FastAPI\n"
            "from pydantic import BaseModel\n"
            "from service import QueryService\n"
            "class SearchIn(BaseModel):\n"
            "    term: str\n"
            "app = FastAPI()\n"
            "svc = QueryService()\n"
            "@app.post('/items/search')\n"
            "def search(body: SearchIn):\n"
            "    return svc.search(body.term)\n"
        ),
    }
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True, cache=False))
    assert res.meta.get("internal_errors", []) == []
    route = next(r for r in res.routes if r.path == "/items/search")
    assert route.reads_body is True
    assert route.writes_data is True
    assert res.meta["coverage"]["call_graph"]["resolved"] >= 1


def test_mutation_helper_wrapped_commit_status(tmp_path):
    code = """def apply_all(mgr, batch):
    outcomes = []
    for item in batch:
        res = mgr.apply_stage(item)
        outcomes.append(res)
    return {"status": "COMPLETED", "outcomes": outcomes}
"""
    assert _scan(tmp_path, {"batch.py": code}, {"REL030"}) == [("batch.py", "REL030")]


def test_mutation_renamed_pydantic_signing_oracle(tmp_path):
    code = """from pydantic import BaseModel

class MintPayload(BaseModel):
    tier: str
    sub: str

def create_signed(payload: MintPayload):
    return mint_token(tier=payload.tier, sub=payload.sub)
"""
    assert _scan(tmp_path, {"mint.py": code}, {"AUTH019"}) == [("mint.py", "AUTH019")]


def test_mutation_deep_call_chain_beyond_depth_three(tmp_path):
    code = """import os
from flask import Flask, request
app = Flask(__name__)

def h5(x):
    return os.system(x)

def h4(x):
    return h5(x)

def h3(x):
    return h4(x)

def h2(x):
    return h3(x)

def h1(x):
    return h2(x)

@app.get('/run')
def run():
    return str(h1(request.args['cmd']))
"""
    assert _scan(tmp_path, {"deep.py": code}, {"BE002"}) == [("deep.py", "BE002")]
