"""Legacy stable-rule validation programme and independent dual-reviewer certification.

    python tools/validation_programme.py queue [--format json|md] [--write benchmark/validation_queue.json]
    python tools/validation_programme.py certify --reviewer-a A --reviewer-b B --reviewer-a-id ID1 --reviewer-b-id ID2 [--tuner-id T] [--min-kappa 0.70] [--out FILE]
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]

from vibeaudit.rules import CRITICAL_TARGET, MIN_LABELLED, RULES, confidence, wilson  # noqa: E402

EVIDENCE_FILE = ROOT / "src" / "vibeaudit" / "data" / "rule_evidence.json"
DEFAULT_QUEUE = ROOT / "benchmark" / "validation_queue.json"
DEFAULT_MIN_KAPPA = 0.70


def tier_for_rule(rule_id: str) -> str:
    """Assign P0 (secrets/auth), P1 (injection/SSRF/traversal/agent/supply-chain), or P2 (all others)."""
    rid = rule_id.upper()
    if rid.startswith(("SEC", "AUTH")):
        return "P0"
    if rid.startswith(("BE", "FE", "LLM", "MCP", "DEP")):
        return "P1"
    return "P2"


def build_queue() -> Dict[str, object]:
    """Return the prioritized validation queue for every legacy-evidence stable rule."""
    evidence_data = json.loads(EVIDENCE_FILE.read_text(encoding="utf-8"))
    items: List[Dict[str, object]] = []
    for rid, rule in sorted(RULES.items()):
        if rule.maturity != "stable":
            continue
        conf = confidence(rid)
        if conf.get("evidence") != "legacy-evidence":
            continue
        ev = evidence_data.get(rid, {})
        tp, fp = ev.get("heldout", [0, 0])
        labelled = int(tp) + int(fp)
        target = CRITICAL_TARGET if rule.severity == "critical" else MIN_LABELLED
        remaining = max(0, target - labelled)
        items.append({
            "rule_id": rid,
            "priority": tier_for_rule(rid),
            "severity": rule.severity,
            "category": rule.category,
            "title": rule.title,
            "heldout_tp": int(tp),
            "heldout_fp": int(fp),
            "labelled": labelled,
            "target": target,
            "remaining": remaining,
            "ci95": wilson(int(tp), labelled),
            "status": "needs_revalidation" if remaining > 0 else "needs_precision_review",
        })

    priority_rank = {"P0": 0, "P1": 1, "P2": 2}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items.sort(key=lambda it: (priority_rank[str(it["priority"])], sev_rank.get(str(it["severity"]), 9), str(it["rule_id"])))
    counts = {p: sum(1 for it in items if it["priority"] == p) for p in ("P0", "P1", "P2")}
    return {
        "total_legacy_rules": len(items),
        "counts_by_priority": counts,
        "rules": items,
    }


def _read_answers(path: Path) -> Dict[str, str]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        raw = json.loads(text)
    else:
        raw = {row["id"]: row.get("verdict", "") for row in csv.DictReader(text.splitlines()) if row.get("id")}
    return {str(k): str(v).strip().lower() for k, v in raw.items() if str(v).strip().lower() in ("tp", "fp")}


def _cohens_kappa(pairs: List[Tuple[str, str]]) -> Tuple[float, float]:
    n = len(pairs)
    if n == 0:
        return 0.0, 0.0
    agree = sum(a == b for a, b in pairs) / n
    expected = sum((sum(a == v for a, _ in pairs) / n) * (sum(b == v for _, b in pairs) / n) for v in ("tp", "fp"))
    kappa = (agree - expected) / (1.0 - expected) if expected < 1.0 else 1.0
    return agree, kappa


def _consensus_stats(items: List[Tuple[str, str, str]]) -> Dict[str, object]:
    """Compute agreement, kappa, and consensus precision/CI for [(id, verdict_a, verdict_b)]."""
    agree, kappa = _cohens_kappa([(a, b) for _, a, b in items])
    agreed = [(sid, a) for sid, a, b in items if a == b]
    tp = sum(1 for _, v in agreed if v == "tp")
    fp = sum(1 for _, v in agreed if v == "fp")
    n = tp + fp
    return {
        "compared": len(items),
        "agreed": n,
        "disagreed": len(items) - n,
        "raw_agreement": round(agree, 4),
        "kappa": round(kappa, 4),
        "consensus_tp": tp,
        "consensus_fp": fp,
        "consensus_precision": round(tp / n, 4) if n else None,
        "ci95": wilson(tp, n),
    }


def certify_annotations(
    reviewer_a_path: Path,
    reviewer_b_path: Path,
    reviewer_a_id: str,
    reviewer_b_id: str,
    sample_path: Path,
    tuner_id: str = "",
    min_kappa: float = DEFAULT_MIN_KAPPA,
    corpus_splits: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, object]]:
    """Evaluate dual-reviewer annotations with strict independence, per-rule precision, Wilson CI, and split separation."""
    a_id = reviewer_a_id.strip()
    b_id = reviewer_b_id.strip()
    t_id = tuner_id.strip()
    if not a_id or not b_id:
        return 1, {"certified": False, "error": "Both --reviewer-a-id and --reviewer-b-id are required."}
    if a_id == b_id:
        return 1, {"certified": False, "error": f"Independent certification requires two distinct reviewers (both given as {a_id!r})."}
    if t_id and (a_id == t_id or b_id == t_id):
        return 1, {"certified": False, "error": f"Rule tuner ({t_id!r}) cannot certify the same rule."}

    ans_a = _read_answers(reviewer_a_path)
    ans_b = _read_answers(reviewer_b_path)
    sample_items = {it["id"]: it for it in json.loads(sample_path.read_text(encoding="utf-8")).get("items", [])}
    if corpus_splits is None:
        corpus = json.loads((ROOT / "benchmark" / "corpus.json").read_text(encoding="utf-8"))
        corpus_splits = {r["url"]: ("heldout" if r.get("heldout") else "tuned") for r in corpus.get("repos", [])}

    shared_ids = sorted(sid for sid in ans_a if sid in ans_b and sid in sample_items)
    if not shared_ids:
        return 1, {"certified": False, "error": "No overlapping labelled items found between both reviewers and sample."}

    all_pairs = [(sid, ans_a[sid], ans_b[sid]) for sid in shared_ids]
    overall = _consensus_stats(all_pairs)

    by_rule: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    by_split: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    disagreements: List[Dict[str, object]] = []
    for sid, va, vb in all_pairs:
        it = sample_items[sid]
        rule_id = str(it.get("rule", "?"))
        by_rule[rule_id].append((sid, va, vb))
        split = str(it.get("split") or corpus_splits.get(str(it.get("repo", "")), "unknown"))
        by_split[split].append((sid, va, vb))
        if va != vb:
            disagreements.append({
                "id": sid,
                "rule": rule_id,
                "split": split,
                "repo": it.get("repo", ""),
                "commit": it.get("commit", ""),
                "file": it.get("file", ""),
                "line": it.get("line", 0),
                a_id: va,
                b_id: vb,
            })

    per_rule = {rid: _consensus_stats(rows) for rid, rows in sorted(by_rule.items())}
    splits = {sp: _consensus_stats(rows) for sp, rows in sorted(by_split.items())}
    kappa_ok = float(overall["kappa"]) >= min_kappa  # type: ignore[arg-type]
    report: Dict[str, object] = {
        "certified": kappa_ok,
        "reviewers": {"reviewer_a": a_id, "reviewer_b": b_id, "tuner_id": t_id or None},
        "min_kappa": min_kappa,
        "overall": overall,
        "splits": splits,
        "per_rule": per_rule,
        "disagreements": disagreements,
    }
    if not kappa_ok:
        report["error"] = f"Cohen's kappa {overall['kappa']} is below required threshold {min_kappa}."
        return 1, report
    return 0, report


def _render_queue_md(queue: Dict[str, object]) -> str:
    counts = queue["counts_by_priority"]
    rules: List[Dict[str, object]] = queue["rules"]  # type: ignore[assignment]
    lines = [
        "# Legacy stable-rule validation queue",
        "",
        f"Total legacy-evidence rules: {queue['total_legacy_rules']} "
        f"(P0: {counts['P0']}, P1: {counts['P1']}, P2: {counts['P2']}).",
        "",
        "| Priority | Rule | Severity | Category | Held-out TP/Labelled | Target | Remaining | 95% CI | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for it in rules:
        ci = it["ci95"]
        ci_txt = f"{ci[0]:.0%}-{ci[1]:.0%}" if isinstance(ci, list) and len(ci) == 2 else "n/a"
        lines.append(
            f"| {it['priority']} | {it['rule_id']} | {it['severity']} | {it['category']} | "
            f"{it['heldout_tp']}/{it['labelled']} | {it['target']} | {it['remaining']} | {ci_txt} | {it['status']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Legacy rule validation queue and dual-reviewer certification")
    sub = parser.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("queue", help="Build prioritized P0/P1/P2 validation queue")
    q.add_argument("--format", choices=["json", "md"], default="json")
    q.add_argument("--write", metavar="FILE", default="")

    c = sub.add_parser("certify", help="Verify independent dual-reviewer annotations and compute certification stats")
    c.add_argument("--reviewer-a", required=True)
    c.add_argument("--reviewer-b", required=True)
    c.add_argument("--reviewer-a-id", required=True)
    c.add_argument("--reviewer-b-id", required=True)
    c.add_argument("--tuner-id", default="")
    c.add_argument("--sample", default=str(ROOT / "benchmark" / "second-label" / "sample.json"))
    c.add_argument("--min-kappa", type=float, default=DEFAULT_MIN_KAPPA)
    c.add_argument("--out", default="")

    args = parser.parse_args(argv)
    if args.cmd == "queue":
        queue = build_queue()
        text = json.dumps(queue, indent=1) + "\n" if args.format == "json" else _render_queue_md(queue)
        if args.write:
            out_path = Path(args.write)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {out_path} ({queue['total_legacy_rules']} rules)")
        else:
            print(text, end="")
        return 0

    code, report = certify_annotations(
        Path(args.reviewer_a),
        Path(args.reviewer_b),
        args.reviewer_a_id,
        args.reviewer_b_id,
        Path(args.sample),
        tuner_id=args.tuner_id,
        min_kappa=args.min_kappa,
    )
    rendered = json.dumps(report, indent=1) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
    print(rendered, end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
