"""Measure a sealed hidden advisory set (heldout4): vibeaudit, Semgrep and Bandit, per class, counts only.

    python tools/heldout.py heldout4                       # fetch the pinned repositories, scan, print the counts
    python tools/heldout.py heldout4 --tools vibeaudit     # only some tools
    python tools/heldout.py heldout4 --json out.json       # also write the counts (keep it out of the repository)

A sealed set is never used for tuning: no rule may be written or changed because of it, and this tool never prints a
file, a line or a missed advisory, only how many locations each tool found per class. The reports (bench_report.py,
compare.py) leave sealed sets out entirely. When a change is tuned on a sealed set, it stops being sealed and a new
one replaces it (see benchmark/README.md).

vibeaudit counts twice: a finding of a matching rule within 3 lines (its own recall measure), and any finding within 3
lines (the measure applied to every tool). Semgrep runs `--config p/default` and Bandit runs on Python, as in
compare.py.
"""
from __future__ import annotations

import argparse
import datetime
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]
import benchmark as B  # noqa: E402
import bench_report  # noqa: E402

SLACK = 3


def locations(split: str) -> List[dict]:
    return [g for g in json.loads((B.BENCH / "recall.json").read_text(encoding="utf-8"))["locations"] if g.get("split") == split]


def measure(split: str, tools: List[str], scanners: Dict[str, Callable[[dict], List[dict]]]) -> dict:
    """Per class: {tool: [found, locations]}; for vibeaudit also `vibeaudit_rule` (a matching rule within 3 lines) and `vibeaudit_trace` (trace-hit)."""
    gt = locations(split)
    repos = {r["name"]: r for r in B.all_repos() if r.get("split") == split}
    found: Dict[str, Dict[str, List[dict]]] = {t: {} for t in tools}
    seconds = dict.fromkeys(tools, 0.0)
    for name in sorted({g["repo"] for g in gt}):
        for t in tools:
            t0 = time.perf_counter()
            found[t][name] = scanners[t](repos[name])
            seconds[t] += time.perf_counter() - t0
    by_class: Dict[str, Dict[str, List[int]]] = {}
    for g in gt:
        a, b = g["lines"]
        row = by_class.setdefault(g["class"], {})
        for t in tools:
            near = [f for f in found[t][g["repo"]] if f["file"] == g["file"] and a - SLACK <= f["line"] <= b + SLACK]
            row.setdefault(t, [0, 0])
            row[t][0] += bool(near)
            row[t][1] += 1
            if t == "vibeaudit":
                row.setdefault("vibeaudit_rule", [0, 0])
                row["vibeaudit_rule"][0] += any(f["rule"] in g["rules"] for f in near)
                row["vibeaudit_rule"][1] += 1
                row.setdefault("vibeaudit_trace", [0, 0])
                row["vibeaudit_trace"][0] += bench_report.trace_hit(found[t][g["repo"]], g, SLACK)
                row["vibeaudit_trace"][1] += 1
    total = {k: [sum(r[k][0] for r in by_class.values() if k in r), sum(r[k][1] for r in by_class.values() if k in r)]
             for k in sorted({k for r in by_class.values() for k in r})}
    return {"split": split, "locations": len(gt), "repositories": len(repos), "by_class": dict(sorted(by_class.items())),
            "total": total, "seconds": {t: round(s) for t, s in seconds.items()}}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("split", choices=bench_report.SEALED_SPLITS)
    p.add_argument("--tools", default="vibeaudit,semgrep,bandit")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args(argv)
    tools = [t for t in a.tools.split(",") if t]
    import compare

    missing = [t for t in tools if t != "vibeaudit" and not shutil.which(t)]
    if missing:
        print(f"not on PATH: {', '.join(missing)}", file=sys.stderr)
        return 2
    repos = [r for r in B.all_repos() if r.get("split") == a.split]
    skipped = B.fetch_all(quiet=True, repos=repos)
    if skipped:  # a location whose repository is missing would count as a miss
        print(f"could not fetch: {', '.join(sorted(skipped))}", file=sys.stderr)
        return 1
    scanners: Dict[str, Callable[[dict], List[dict]]] = {
        "vibeaudit": B.scan_repo,
        "semgrep": lambda r: compare.semgrep(B.checkout_path(r)),
        "bandit": lambda r: compare.bandit(B.checkout_path(r)),
    }
    out = measure(a.split, tools, scanners)
    out["run"] = {"date": datetime.date.today().isoformat(),
                  "vibeaudit_commit": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                                     text=True).stdout.strip()}
    print(json.dumps(out, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
