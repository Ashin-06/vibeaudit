"""Rule maturity levels and the promotion rule (STABILITY.md): a rule becomes stable only on enough fresh,
labelled held-out evidence."""
import json
import sys
from pathlib import Path

from vibeaudit import cli
from vibeaudit.rules import LEVELS, MIN_LABELLED, PROMOTION_PRECISION, RULES

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import benchmark  # noqa: E402

GRANDFATHERED_AT_START = 95


def _load(name):
    return json.loads((ROOT / "benchmark" / name).read_text(encoding="utf-8"))


def test_every_rule_has_one_level_consistent_with_its_gate():
    for r in RULES.values():
        assert r.maturity in LEVELS, r.id
        if r.maturity in ("experimental", "preview"):
            assert r.preview, r.id
        if r.maturity == "stable":
            assert not r.preview and not r.deprecated, r.id


def check_promotions(promotions, results, stable):
    """Problems with the promotion records: empty when every stable rule is grandfathered or promoted on evidence."""
    problems = []
    heldout = set(results["heldout"])
    grand = set(promotions["grandfathered"])
    problems += [f"{rid} is grandfathered but not stable: it can return only through a promotion"
                 for rid in sorted(grand - stable)]
    if len(grand) > GRANDFATHERED_AT_START:
        problems.append("the grandfathered list may only shrink")
    promoted = {p["rule"]: p for p in promotions["promotions"]}
    for rid in sorted(stable - grand):
        p = promoted.get(rid)
        if p is None:
            problems.append(f"{rid} is stable with no promotion record")
            continue
        repos = set(p["heldout"])
        if not repos <= heldout:
            problems.append(f"{rid}: {sorted(repos - heldout)} are not held-out repositories")
        if repos & set(p.get("cause_repos", [])):
            problems.append(f"{rid}: evidence reuses repositories that showed the demotion cause (not fresh)")
        r = results["rules"][rid]
        sub = {"by_repo": {k: v for k, v in r["by_repo"].items() if k in repos},
               "preview_by_repo": {k: v for k, v in r.get("preview_by_repo", {}).items() if k in repos}}
        tp, fp = benchmark._gating_split(results, sub, True)
        if tp + fp < MIN_LABELLED or tp < PROMOTION_PRECISION * (tp + fp):
            problems.append(f"{rid}: held-out evidence {tp}/{tp + fp} is below the bar")
    return problems


def test_stable_rules_meet_the_promotion_rule():
    stable = {r.id for r in RULES.values() if r.maturity == "stable"}
    assert check_promotions(_load("promotions.json"), _load("results.json"), stable) == []


def test_the_promotion_check_rejects_thin_stale_or_missing_evidence():
    results = {"heldout": ["h1", "h2"], "rules": {
        "X1": {"by_repo": {"h1": [3, 0, 0]}}, "X2": {"by_repo": {"h1": [9, 0, 0]}},
        "X3": {"by_repo": {"h1": [9, 0, 0], "t": [9, 0, 0]}}}}
    promos = {"grandfathered": ["X9"], "promotions": [
        {"rule": "X1", "heldout": ["h1"]}, {"rule": "X2", "heldout": ["h1"], "cause_repos": ["h1"]},
        {"rule": "X3", "heldout": ["h1", "t"]}]}
    problems = check_promotions(promos, results, {"X1", "X2", "X3", "X4"})
    assert any("X9 is grandfathered" in p for p in problems)
    assert any("X1: held-out evidence 3/3" in p for p in problems)
    assert any("X2" in p and "not fresh" in p for p in problems)
    assert any("X3" in p and "not held-out" in p for p in problems)
    assert any("X4 is stable with no promotion record" in p for p in problems)
    ok = {"grandfathered": [], "promotions": [{"rule": "X2", "heldout": ["h1"]}]}
    assert check_promotions(ok, results, {"X2"}) == []


def test_rules_json_exposes_maturity_confidence_and_limitations(capsys):
    assert cli.main(["rules", "--format", "json"]) == 0
    rules = {r["id"]: r for r in json.loads(capsys.readouterr().out)}
    assert all({"maturity", "confidence", "known_limitations"} <= set(r) for r in rules.values())
    assert rules["BE001"]["maturity"] == "stable" and rules["BE001"]["confidence"]["level"] == "high"
    assert set(r["confidence"]["level"] for r in rules.values()) <= {"high", "medium", "low", "unmeasured"}
