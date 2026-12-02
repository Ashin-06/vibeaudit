"""Score the agent chain analysis (LLM029, LLM030) on benchmark/agents.

    python tools/agent_bench.py [--split tuned|heldout|heldout2|heldout3|all] [-v]

Each case is a small agent project labelled with the chains it really has (benchmark/agents/cases.json). A case
counts as a true positive for a rule when the rule fires and the label expects it, a false positive when it fires
and the label does not. The heldout split was written before the analysis was tuned and is not used to tune it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vibeaudit import agentmap  # noqa: E402
from vibeaudit.files import Project  # noqa: E402

RULES = ("LLM029", "LLM030")


def score(split: str, verbose: bool = False) -> dict:
    index = json.loads((ROOT / "benchmark/agents/cases.json").read_text(encoding="utf-8"))
    counts = {r: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for r in RULES}
    for case in index["cases"]:
        if split != "all" and case["split"] != split:
            continue
        inv = agentmap.inventory(Project(ROOT / "benchmark/agents" / case["id"]))
        got = {c["rule_id"] for c in inv["chains"]}  # type: ignore[union-attr]
        for r in RULES:
            exp, hit = r in case["expect"], r in got
            counts[r]["tp" if exp and hit else "fp" if hit else "fn" if exp else "tn"] += 1
            if verbose and exp != hit:
                print(f"{'FP' if hit else 'FN'} {r} {case['id']}: {case['why']}")
    out = {}
    for r, c in counts.items():
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 1.0
        rec = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 1.0
        out[r] = {**c, "precision": round(p, 3), "recall": round(rec, 3)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="tuned", choices=("tuned", "heldout", "heldout2", "heldout3", "all"))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    for r, c in score(a.split, a.verbose).items():
        print(f"{a.split} {r}: precision {c['precision']:.0%} recall {c['recall']:.0%} "
              f"(tp {c['tp']} fp {c['fp']} fn {c['fn']} tn {c['tn']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
