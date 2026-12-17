"""Tests for the legacy stable-rule validation programme and dual-reviewer certification."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]

import labelling_kit  # noqa: E402
import validation_programme as VP  # noqa: E402
from vibeaudit.rules import RULES, confidence  # noqa: E402


def test_validation_queue_covers_all_legacy_evidence_rules():
    queue = VP.build_queue()
    expected = {rid for rid, r in RULES.items() if r.maturity == "stable" and confidence(rid)["evidence"] == "legacy-evidence"}
    got = {item["rule_id"] for item in queue["rules"]}
    assert got == expected
    assert len(got) == 77
    by_rule = {item["rule_id"]: item for item in queue["rules"]}
    assert by_rule["SEC005"]["priority"] == "P0"
    assert by_rule["AUTH002"]["priority"] == "P0"
    assert by_rule["BE005"]["priority"] == "P1"
    assert by_rule["DEP001"]["priority"] == "P1"
    assert by_rule["DATA002"]["priority"] == "P2"
    committed = json.loads((ROOT / "benchmark" / "validation_queue.json").read_text(encoding="utf-8"))
    assert committed["total_legacy_rules"] == len(expected)


def test_certify_enforces_independence_kappa_and_split_metrics(tmp_path):
    sample = tmp_path / "sample.json"
    items = [
        {"id": f"S{i:03d}", "rule": "SEC005" if i <= 5 else "BE005", "split": "heldout" if i <= 6 else "tuned",
         "repo": "https://example.com/r", "commit": "abc123", "file": "app.py", "line": i}
        for i in range(1, 11)
    ]
    sample.write_text(json.dumps({"items": items}), encoding="utf-8")

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    ans_a = {f"S{i:03d}": ("fp" if i == 10 else "tp") for i in range(1, 11)}
    ans_b = {f"S{i:03d}": ("fp" if i in (9, 10) else "tp") for i in range(1, 11)}
    a.write_text(json.dumps(ans_a), encoding="utf-8")
    b.write_text(json.dumps(ans_b), encoding="utf-8")

    code, rep = VP.certify_annotations(a, b, "rev-1", "rev-2", sample, tuner_id="maintainer-x", min_kappa=0.60)
    assert code == 0 and rep["certified"] is True
    assert rep["overall"]["kappa"] > 0.60
    assert len(rep["disagreements"]) == 1 and rep["disagreements"][0]["id"] == "S009"
    assert "heldout" in rep["splits"] and "tuned" in rep["splits"]
    assert rep["per_rule"]["SEC005"]["ci95"] is not None
    assert rep["per_rule"]["SEC005"]["consensus_precision"] == 1.0

    # Rejects same reviewer twice or tuner acting as certifier
    code_dup, _ = VP.certify_annotations(a, b, "rev-1", "rev-1", sample)
    assert code_dup == 1
    code_tuner, _ = VP.certify_annotations(a, b, "maintainer-x", "rev-2", sample, tuner_id="maintainer-x")
    assert code_tuner == 1

    # Rejects low kappa
    bad_b = tmp_path / "bad_b.json"
    bad_b.write_text(json.dumps({f"S{i:03d}": ("fp" if i <= 8 else "tp") for i in range(1, 11)}), encoding="utf-8")
    code_low, rep_low = VP.certify_annotations(a, bad_b, "rev-1", "rev-2", sample, min_kappa=0.70)
    assert code_low == 1 and rep_low["certified"] is False


def test_labelling_kit_sample_legacy_writes_blind_sample(tmp_path):
    rc = labelling_kit.sample_legacy("P0", tmp_path)
    assert rc == 0
    data = json.loads((tmp_path / "sample.json").read_text(encoding="utf-8"))
    assert data["legacy_only"] is True and data["items"]
    assert all(it["rule"].startswith(("SEC", "AUTH")) for it in data["items"])
    assert all("verdict" not in it for it in data["items"])
