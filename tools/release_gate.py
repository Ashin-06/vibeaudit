"""Release go/no-go: fail when the tag commit is less accurate than the committed baseline.

    python tools/release_gate.py                 # fetch the corpus, scan, compare, exit 1 on a regression
    python tools/release_gate.py --json out.json # also write the measured and baseline numbers

Three numbers, each compared with what is committed (a regression of any of them stops the release):

- held-out precision: labelled true positives / labelled findings on the held-out repositories, all rules and
  stable findings only; baseline benchmark/results.json (written by `tools/benchmark.py baseline`)
- recall on the tuned advisory splits (tuned2, tuned3 in benchmark/recall.json): known vulnerable locations with a
  matching-rule finding within 3 lines; baseline benchmark/recall_now.json (written by `tools/benchmark.py report`)
- clean-corpus false positives: findings labelled false or not labelled at all on the well-maintained repositories
  of the precision corpus; baseline benchmark/results.json

It also runs the per-rule benchmark gate (`tools/benchmark.py check`). Unlike that gate, a repository that cannot be
fetched fails the release: a go decision must be made on the whole corpus.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import benchmark  # noqa: E402
from bench_report import NOW, SLACK  # noqa: E402

TUNED_SPLITS = ("tuned2", "tuned3")
BENCH = ROOT / "benchmark"
REGRESSION_TESTS = (
    "tests/test_scoring_and_effects.py",
    "tests/test_specter_regressions.py",
    "tests/test_pipefence_regressions.py",
    "tests/test_channelseal_regressions.py",
    "tests/test_neurorevoke_regressions.py",
    "tests/test_mutation_resilience.py",
)


def regression_gate() -> List[str]:
    """Run the offline paired regression, scoring/effect, and mutation-resilience test suites."""
    missing = [rel for rel in REGRESSION_TESTS if not (ROOT / rel).is_file()]
    if missing:
        return [f"missing regression test file(s): {', '.join(missing)}"]
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *REGRESSION_TESTS],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()
        tail = " | ".join(detail[-5:]) if detail else f"pytest exited {proc.returncode}"
        return [f"local regression suite failed: {tail}"]
    return []


def _ratio(tp_fp) -> Optional[float]:
    tp, fp = tp_fp
    return tp / (tp + fp) if tp + fp else None


def precision_metrics(results: dict) -> Dict[str, object]:
    rules = list(results["rules"].values())
    held = [sum(x) for x in zip(*(benchmark._split(results, r, True) for r in rules), strict=True)] or [0, 0]
    clean = {r["name"] for r in benchmark.corpus() if r.get("kind") == "well-maintained"} & set(results["repos"])
    clean_fp = sum(v[1] + (v[2] if len(v) > 2 else 0)
                   for r in rules for repo, v in r["by_repo"].items() if repo in clean)
    return {"heldout_precision": _ratio(held), "heldout_stable_precision": _ratio(benchmark._stable_split(results, True)),
            "clean_false_positives": clean_fp}


def tuned_recall() -> Dict[str, int]:
    """Locations of each tuned split with a matching-rule finding within SLACK lines; repositories are fetched first."""
    locs = [g for g in json.loads((BENCH / "recall.json").read_text(encoding="utf-8"))["locations"]
            if g.get("split") in TUNED_SPLITS]
    repos = {r["name"]: r for r in benchmark.all_repos()}
    need = [repos[n] for n in sorted({g["repo"] for g in locs})]
    skipped = benchmark.fetch_all(quiet=True, repos=need)
    if skipped:
        raise SystemExit(f"release gate: could not fetch {', '.join(sorted(skipped))}; rerun when they are reachable")
    found = {r["name"]: benchmark.scan_repo(r) for r in need}
    out = {s: 0 for s in TUNED_SPLITS}
    for g in locs:
        a, b = g["lines"]
        out[g["split"]] += any(f["file"] == g["file"] and a - SLACK <= f["line"] <= b + SLACK and f["rule"] in g["rules"]
                               for f in found[g["repo"]])
    return out


def compare(current: Dict[str, object], base: Dict[str, object]) -> List[str]:
    """Why the release must not go out (empty: go). A metric missing from the baseline is not compared."""
    problems = []
    for key in ("heldout_precision", "heldout_stable_precision"):
        c, b = current.get(key), base.get(key)
        if isinstance(b, float) and (c is None or c + 1e-9 < b):  # type: ignore[operator]
            problems.append(f"{key} {c if c is None else f'{c:.2%}'} is below the baseline {b:.2%}")
    for split in TUNED_SPLITS:
        c, b = current.get(f"recall_{split}"), base.get(f"recall_{split}")
        if isinstance(b, int) and (c or 0) < b:  # type: ignore[operator]
            problems.append(f"{split} recall {c} locations is below the baseline {b}")
    c, b = current.get("clean_false_positives"), base.get("clean_false_positives")
    if isinstance(b, int) and (c or 0) > b:  # type: ignore[operator]
        problems.append(f"clean-corpus false positives {c} are above the baseline {b}")
    return problems


def baseline() -> Dict[str, object]:
    base = precision_metrics(json.loads((BENCH / "results.json").read_text(encoding="utf-8")))
    now = json.loads(NOW.read_text(encoding="utf-8")) if NOW.is_file() else {}
    for split in TUNED_SPLITS:
        if split in now:
            base[f"recall_{split}"] = now[split]["matching_rule"]
    return base


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--local", action="store_true", help="run only the offline regression/scoring/mutation gate")
    a = p.parse_args(argv)
    if a.local:
        problems = regression_gate()
        if a.json:
            Path(a.json).write_text(json.dumps({"mode": "local", "problems": problems}, indent=1) + "\n", encoding="utf-8")
        for line in problems:
            print("NO-GO", line)
        print("release gate (local): " + ("NO-GO" if problems else "GO"))
        return 1 if problems else 0
    results = benchmark.run(verbose=False)
    if results["skipped"]:
        print(f"release gate: could not fetch {', '.join(sorted(results['skipped']))}", file=sys.stderr)
        return 1
    current = precision_metrics(results)
    current.update({f"recall_{s}": n for s, n in tuned_recall().items()})
    base = baseline()
    problems = benchmark.check(results) + compare(current, base) + regression_gate()
    if a.json:
        Path(a.json).write_text(json.dumps({"current": current, "baseline": base, "problems": problems}, indent=1) + "\n",
                                encoding="utf-8")
    for k in sorted(current):
        print(f"{k:28} now {current[k]!s:22} baseline {base.get(k, 'not recorded')!s}")
    for line in problems:
        print("NO-GO", line)
    print("release gate: " + ("NO-GO" if problems else "GO"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
