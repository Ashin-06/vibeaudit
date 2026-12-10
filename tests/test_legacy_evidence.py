"""Grandfathered stable rules without 5 labelled held-out findings at 90% carry a separate legacy-evidence state, and
measured precisions carry a 95% interval once the sample supports one."""
import json
from pathlib import Path

from vibeaudit import cli
from vibeaudit.rules import EVIDENCE, EVIDENCE_STATES, MIN_LABELLED, RULES, confidence, evidence_state, wilson

ROOT = Path(__file__).resolve().parent.parent


def test_wilson_interval_only_where_the_sample_supports_it():
    assert wilson(4, 4) is None and wilson(0, 0) is None
    assert wilson(5, 5) == [0.566, 1.0] and wilson(30, 30) == [0.886, 1.0]
    lo, hi = wilson(9, 10)
    assert lo < 0.9 < hi


def test_every_stable_rule_has_an_evidence_state_that_matches_the_records():
    promotions = json.loads((ROOT / "benchmark/promotions.json").read_text(encoding="utf-8"))
    promoted, grand = {p["rule"] for p in promotions["promotions"]}, set(promotions["grandfathered"])
    for r in RULES.values():
        state = evidence_state(r.id)
        if r.maturity != "stable":
            assert state is None, r.id
            continue
        assert state in EVIDENCE_STATES, r.id
        tp, fp = EVIDENCE[r.id]["heldout"]
        meets = tp + fp >= MIN_LABELLED and tp >= 0.9 * (tp + fp)
        expected = "promoted" if r.id in promoted else "held-out" if meets else "legacy-evidence"
        assert state == expected, r.id
        assert state == "promoted" or r.id in grand, r.id


def test_confidence_reports_interval_target_and_state():
    legacy = next(r for r in RULES.values() if evidence_state(r.id) == "legacy-evidence" and r.severity == "critical")
    c = confidence(legacy.id)
    assert c["evidence"] == "legacy-evidence" and c["target"] == 30
    measured = next(r for r in RULES.values() if confidence(r.id)["labelled"] >= MIN_LABELLED)
    assert confidence(measured.id)["ci95"] is not None
    doc = (ROOT / "docs/RULES.md").read_text(encoding="utf-8")
    assert "legacy evidence" in doc and "95% CI" in doc


def test_reports_mark_findings_of_legacy_evidence_rules(tmp_path, capsys):
    assert evidence_state("SEC005") == "legacy-evidence"
    (tmp_path / "settings.py").write_text('DATABASE_URL = "postgres://admin:hunter2secret@db.internal:5432/app"\n')
    base = ["scan", str(tmp_path), "--offline", "--external", "none", "--no-cache", "-q", "--fail-on", "none"]
    assert cli.main([*base, "-r", "json:-"]) == 0
    found = [f for f in json.loads(capsys.readouterr().out)["findings"] if f["rule_id"] == "SEC005"]
    assert found and found[0]["rule_evidence"] == "legacy-evidence"
    out = tmp_path / "r.md"
    assert cli.main([*base, "-r", f"md:{out}"]) == 0
    assert "legacy evidence" in out.read_text(encoding="utf-8")
