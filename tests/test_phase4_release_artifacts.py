"""Tests for the Phase 4 reproducible benchmark and release artifact manifest."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_release_manifest_check_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "release_manifest.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_release_manifest_checksums_and_three_datasets():
    manifest = json.loads((ROOT / "benchmark" / "release_artifacts.json").read_text(encoding="utf-8"))
    results = json.loads((ROOT / "benchmark" / "results.json").read_text(encoding="utf-8"))

    assert manifest["corpus_repos"] == len(results["repos"])
    assert manifest["heldout_repos"] == len(results["heldout"])

    for item in manifest["artifacts"]:
        target = ROOT / item["path"]
        assert target.is_file(), f"Missing artifact {item['path']}"
        raw = target.read_bytes().replace(b"\r\n", b"\n")
        assert len(raw) == item["bytes"]
        assert hashlib.sha256(raw).hexdigest() == item["sha256"]

    datasets = manifest["datasets"]
    assert set(datasets) == {"conventional", "ai_generated", "agentic_llm"}

    for split in ("all", "tuned", "heldout"):
        assert sum(datasets[k][split]["repos"] for k in datasets) == manifest["overall"][split]["repos"]
        assert sum(datasets[k][split]["tp"] for k in datasets) == manifest["overall"][split]["tp"]
        assert sum(datasets[k][split]["fp"] for k in datasets) == manifest["overall"][split]["fp"]
        assert sum(datasets[k][split]["total"] for k in datasets) == manifest["overall"][split]["total"]
        for k in list(datasets) + ["overall"]:
            m = datasets[k][split] if k != "overall" else manifest["overall"][split]
            if m["total"] > 0:
                p, lo, hi = m["precision_pct"], m["wilson_low_pct"], m["wilson_high_pct"]
                assert 0.0 <= lo <= p <= hi <= 100.0
                assert round(m["precision_pct"] + m["fp_rate_pct"], 1) == 100.0

    agent_cases = datasets["agentic_llm"]["agent_benchmark_cases"]
    assert agent_cases["total"] == 55
    assert sum(agent_cases["by_split"].values()) == 55

    gate = manifest["release_gate"]
    assert gate["total"] == 12
    assert gate["implemented"] == 9
    assert gate["blocked_external"] == 3
    assert len(gate["items"]) == 12
    assert all(i["id"] and i["item"] and i["status"] and i["detail"] for i in gate["items"])


def test_benchmark_repro_doc_is_plain_ascii():
    doc = ROOT / "docs" / "BENCHMARK_REPRO.md"
    data = doc.read_bytes()
    assert data and all(b < 127 for b in data)
    text = data.decode("ascii")
    assert "Three-Dataset Precision Breakdown" in text
    assert "VibeAudit 1.0 Release Gate" in text
    assert "Artifact Checksums" in text
