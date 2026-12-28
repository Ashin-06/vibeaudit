"""Tests for 3-part scoring/uncertainty, route-effect analysis, analyzer ledger, schema, and cache v3."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibeaudit import report, scancache, store
from vibeaudit.scanner import Options, scan

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "src" / "vibeaudit" / "data" / "report.schema.json"


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def test_fastapi_pydantic_reads_body_and_interprocedural_writes_data(tmp_path):
    app = """from fastapi import FastAPI
from pydantic import BaseModel

class CommitRequest(BaseModel):
    run_id: str
    payload: str

class Coordinator:
    def persist(self, run_id: str, payload: str) -> dict:
        db.execute("INSERT INTO commits VALUES (?)", (run_id,))
        return {"ok": True}

coord = Coordinator()
app = FastAPI()

def _do_commit(run_id: str, payload: str) -> dict:
    return coord.persist(run_id, payload)

@app.post("/runtime/commit")
def commit(body: CommitRequest):
    return _do_commit(body.run_id, body.payload)

@app.post("/runtime/inspect")
def inspect(body: CommitRequest):
    return {"length": len(body.payload)}
"""
    _write(tmp_path, {"app.py": app})
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True, cache=False))
    assert res.meta.get("internal_errors", []) == []

    by_path = {r.path: r for r in res.routes}
    commit_r = by_path["/runtime/commit"]
    inspect_r = by_path["/runtime/inspect"]

    assert "body" in commit_r.body_params
    assert commit_r.reads_body is True
    assert commit_r.writes_data is True
    assert commit_r.effects.get("database_write") == "yes"

    assert "body" in inspect_r.body_params
    assert inspect_r.reads_body is True
    assert inspect_r.writes_data is False

    auth001 = [f for f in res.findings if f.rule_id == "AUTH001"]
    assert any("/runtime/commit" in f.message for f in auth001)
    assert not any("/runtime/inspect" in f.message for f in auth001)


def test_analyzer_ledger_and_call_graph_coverage(tmp_path):
    _write(tmp_path, {
        "svc.py": (
            "def run_inner(x):\n"
            "    return x + 1\n"
            "def run_outer(x):\n"
            "    return run_inner(x)\n"
        ),
    })
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True, cache=False))
    assert res.meta.get("internal_errors", []) == []
    cov = res.meta["coverage"]
    analyzers = cov.get("analyzers")
    assert isinstance(analyzers, list) and len(analyzers) >= 15
    names = {a["analyzer"] for a in analyzers}
    assert {"trustscan", "statescan", "cryptoscan", "racescan", "mcpscan", "ctlscan", "logicscan"} <= names
    assert all(a["status"] in ("executed", "partial", "failed") for a in analyzers)
    assert all("duration_ms" not in a for a in analyzers)
    assert "call_graph" in cov
    assert set(cov["call_graph"]) == {"resolved", "unresolved"}
    ver = res.meta["verification"]
    assert ver["analyzers_executed"] >= 15
    assert ver["analyzers_failed"] == 0


def test_three_part_scoring_and_100_score_warning(tmp_path):
    # Clean app with a non-gating preview finding or unresolved flow still reports 3-part assessment clearly
    _write(tmp_path, {
        "app.py": (
            "def check_policy(ctx):\n"
            "    try:\n"
            "        return ctx.check()\n"
            "    except Exception:\n"
            "        return {'ok': True, 'allowed': True}\n"
        ),
    })
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=False, cache=False))
    assert res.meta.get("internal_errors", []) == []
    assert res.finding_score == res.score
    assert res.score == 100
    assert res.assessment_status != "verified"
    vc = res.verification_confidence
    assert vc["level"] in ("low", "limited")

    text_out = report.render_text(res, color=False, verbose=True)
    md_out = report.render_markdown(res)
    html_out = report.render_html(res)
    json_doc = json.loads(report.render_json(res))

    assert "Assessment:" in text_out
    assert "not a clean security certification" in text_out
    assert "Assessment:" in md_out
    assert "not a clean security certification" in md_out
    assert "Assessment" in html_out
    assert json_doc["summary"]["finding_score"] == 100
    assert json_doc["summary"]["assessment_status"] == res.assessment_status
    assert "analysis_coverage" in json_doc["summary"]
    assert "verification_confidence" in json_doc["summary"]


def test_report_json_matches_schema_with_new_fields(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    fixture = Path(__file__).resolve().parent / "fixtures" / "vuln_flask_llm"
    res = scan(str(fixture), Options(offline=True, external="none", include_preview=True, cache=False))
    doc = json.loads(report.render_json(res))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)
    assert "analyzers" in doc["coverage"]
    assert "call_graph" in doc["coverage"]
    assert "finding_score" in doc["summary"]
    assert "assessment_status" in doc["summary"]


def test_cache_v3_cold_warm_uncached_parity(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(store, "ENABLED", True)
    proj = _write(tmp_path / "proj", {
        "app.py": (
            "from fastapi import FastAPI\n"
            "from pydantic import BaseModel\n"
            "class Req(BaseModel):\n"
            "    id: str\n"
            "app = FastAPI()\n"
            "@app.post('/items')\n"
            "def create(req: Req):\n"
            "    db.execute('INSERT INTO items VALUES (?)', (req.id,))\n"
            "    return {'ok': True}\n"
        ),
    })
    assert scancache.CACHE_FORMAT == 3
    uncached = scan(str(proj), Options(offline=True, external="none", include_preview=True, cache=False))
    cold = scan(str(proj), Options(offline=True, external="none", include_preview=True, cache=True))
    warm = scan(str(proj), Options(offline=True, external="none", include_preview=True, cache=True))

    assert cold.meta["scan_cache"]["hit"] is False
    assert warm.meta["scan_cache"]["hit"] is True

    def _sig(r):
        return (
            sorted((f.rule_id, f.file, f.line) for f in r.findings),
            sorted((rt.path, rt.reads_body, rt.writes_data, tuple(rt.body_params)) for rt in r.routes),
            r.meta["coverage"].get("analyzers"),
            r.meta["coverage"].get("call_graph"),
            r.score,
        )

    assert _sig(uncached) == _sig(cold) == _sig(warm)
