"""Head-to-head on the pinned corpus: vibeaudit, Semgrep (`--config p/default`, no login) and Bandit.

    python tools/compare.py            # needs semgrep and bandit on PATH and the corpus fetched

No finding messages are stored: they can quote secrets from the corpus.
Writes benchmark/compare.json (advisory recall, finding counts, overlap, precision on a labelled sample) and
benchmark/compare_sample.json (a seeded random sample of each tool's findings, to label). Labels go in
benchmark/compare_labels.json as {"tool|repo|file|line|rule": "tp" | "fp"}; rerun to fold them in. Runs in CI on
Linux (.github/workflows/compare.yml), where both tools install cleanly.
"""
from __future__ import annotations

import datetime
import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "tools")]
import bench_report  # noqa: E402
import benchmark as B  # noqa: E402

BENCH = ROOT / "benchmark"
SLACK = 3
SAMPLE = 50
SEED = 2026


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix().lstrip("./")


def semgrep(root: Path) -> List[dict]:
    out = subprocess.run(["semgrep", "scan", "--config", "p/default", "--json", "--quiet", "--metrics=off",
                          "--timeout", "20", "--max-target-bytes", "1000000", str(root)],
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        data = json.loads(out.stdout or "{}")
    except ValueError:
        data = {}
    if out.returncode not in (0, 1) or "results" not in data:
        # a scanner that cannot run must fail the comparison, not count as "found nothing"
        raise RuntimeError(f"semgrep exited {out.returncode} on {root.name}: {(out.stderr or '')[-1500:]}")
    errs = data.get("errors") or []
    if errs:
        print(f"  semgrep: {len(errs)} errors on {root.name}, first: {str(errs[0])[:300]}", flush=True)
    return [{"file": _rel(r["path"], root), "line": r["start"]["line"], "rule": r["check_id"].rsplit(".", 1)[-1]} for r in data.get("results", [])]


def bandit(root: Path) -> List[dict]:
    if not any(root.rglob("*.py")):
        return []
    out = subprocess.run(["bandit", "-r", "-q", "-f", "json", "-x", "node_modules,.venv,venv,tests,test", str(root)],
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        data = json.loads(out.stdout or "{}")
    except ValueError:
        return []
    return [{"file": _rel(r["filename"], root), "line": r["line_number"], "rule": r["test_id"]} for r in data.get("results", [])]


def _version(cmd: List[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip().splitlines()[0]
    except (OSError, IndexError, subprocess.SubprocessError):
        return ""


def training_app_recall(tools: Dict[str, List[dict]]) -> Dict[str, Dict]:
    """Per deliberately vulnerable app: how many of its known vulnerability classes (benchmark/training_apps.json)
    each tool reports a finding within SLACK lines of, and which classes each tool missed."""
    gt = json.loads((BENCH / "training_apps.json").read_text(encoding="utf-8"))["locations"]
    out: Dict[str, Dict] = {}
    for app in dict.fromkeys(g["repo"] for g in gt):
        locs = [g for g in gt if g["repo"] == app]
        row: Dict[str, Dict] = {}
        for name, findings in tools.items():
            mine = [f for f in findings if f["repo"] == app]
            missed = [g["class"] for g in locs if not any(
                f["file"] == w["file"] and w["lines"][0] - SLACK <= f["line"] <= w["lines"][1] + SLACK
                for w in [g] + g.get("also", []) for f in mine)]
            row[name] = {"found": len(locs) - len(missed), "total": len(locs), "missed": missed}
        out[app] = row
    return out


def main() -> int:
    gt = [g for g in json.loads((BENCH / "recall.json").read_text(encoding="utf-8"))["locations"]
          if g.get("split") not in bench_report.SEALED_SPLITS  # sealed sets: tools/heldout.py, counts only
          and g.get("split") != "tuned3"]  # tuned3 is not in the published comparison yet
    sealed = {r["name"] for r in B.all_repos() if r.get("split") in bench_report.SEALED_SPLITS}
    labels: Dict[str, str] = {}
    if (BENCH / "compare_labels.json").is_file():
        labels = json.loads((BENCH / "compare_labels.json").read_text(encoding="utf-8"))
    tools: Dict[str, List[dict]] = {"vibeaudit": [], "semgrep": [], "bandit": []}
    seconds = {name: 0.0 for name in tools}
    recall_only = {r["name"] for r in B.all_repos() if r.get("recall_only")}
    for repo in B.all_repos():
        root = B.checkout_path(repo)
        if not root.is_dir() or repo["name"] in sealed:
            continue
        print("scanning", repo["name"], flush=True)
        t0 = time.perf_counter()
        for f in B.scan_repo(repo):
            tools["vibeaudit"].append({"repo": repo["name"], "file": f["file"], "line": f["line"], "rule": f["rule"]})
        seconds["vibeaudit"] += time.perf_counter() - t0
        for name, fn in (("semgrep", semgrep), ("bandit", bandit)):
            t0 = time.perf_counter()
            for f in fn(root):
                tools[name].append(dict(f, repo=repo["name"]))
            seconds[name] += time.perf_counter() - t0
    found_by: Dict[int, List[str]] = {i: [] for i in range(len(gt))}
    result: Dict[str, dict] = {}
    sample_out: Dict[str, List[dict]] = {}
    for name, everything in tools.items():
        splits = ("original", *bench_report.NEW_SPLITS)
        hits = dict.fromkeys(splits, 0)
        n_split = dict.fromkeys(splits, 0)
        by_class: Dict[str, Dict[str, List[int]]] = {s: {} for s in bench_report.NEW_SPLITS}
        by_lang: Dict[str, List[int]] = {}
        all_class: Dict[str, List[int]] = {}
        for i, g in enumerate(gt):
            a, b = g["lines"]
            split = g.get("split") if g.get("split") in bench_report.NEW_SPLITS else "original"
            n_split[split] += 1
            hit = any(f["repo"] == g["repo"] and f["file"] == g["file"] and a - SLACK <= f["line"] <= b + SLACK for f in everything)
            if hit:
                hits[split] += 1
                found_by[i].append(name)
            if split != "original":
                by_class[split].setdefault(g["class"], [0, 0])[0] += hit
                by_class[split][g["class"]][1] += 1
            for key, acc in ((bench_report.language_of(g["file"]), by_lang), (g["class"], all_class)):
                acc.setdefault(key, [0, 0])[0] += hit
                acc[key][1] += 1
        # counts and the precision sample come from the precision corpus only, sorted and seeded per tool so the
        # sample of one tool does not move when another tool's findings change
        findings = sorted((f for f in everything if f["repo"] not in recall_only),
                          key=lambda f: (f["repo"], f["file"], f["line"], f["rule"]))
        rnd = random.Random(f"{SEED}-{name}")
        sample = rnd.sample(findings, min(SAMPLE, len(findings))) if name != "vibeaudit" else []
        sample_out[name] = sample
        keyed = [labels.get(f"{name}|{s['repo']}|{s['file']}|{s['line']}|{s['rule']}") for s in sample]
        labelled = [k for k in keyed if k in ("tp", "fp")]
        result[name] = {"findings": len(findings), "recall": [hits["original"], n_split["original"]],
                        "recall_new": {s: [hits[s], n_split[s]] for s in bench_report.NEW_SPLITS},
                        "new_by_class": {s: dict(sorted(v.items())) for s, v in by_class.items()},
                        "recall_by_language": dict(sorted(by_lang.items())),
                        "recall_by_class": dict(sorted(all_class.items())),
                        "finding_languages": sorted({bench_report.language_of(f["file"]) for f in findings} - {"other"}),
                        "seconds": round(seconds[name]),
                        "precision_sample": [labelled.count("tp"), len(labelled)] if len(labelled) == len(sample) and sample else None}
    overlap = sum(1 for v in found_by.values() if len(v) > 1)
    training = training_app_recall(tools)
    out = {
        "method": ("Each tool scans the same pinned repositories. Advisory recall counts the known vulnerable locations "
                   "(benchmark/recall.json) where the tool reports any finding within 3 lines, the same rule for every "
                   "tool (looser than vibeaudit's own recall, which needs a matching rule), separately for the original "
                   "advisory locations and for each newer set (tuned2, heldout2, and the hidden heldout3). Run time is the wall "
                   "time each tool spent on the whole corpus, one repository after another, on the same machine. Semgrep runs `--config "
                   "p/default` with no login (the community rules); Bandit runs on Python only, tests excluded. "
                   f"Precision is estimated from {SAMPLE} findings per tool drawn with a fixed seed ({SEED}) and labelled "
                   "by the rubric in benchmark/README.md; vibeaudit's precision is the full labelled count in RESULTS.md."),
        "limits": ("Semgrep's paid rules (Pro, cross-file) and Bandit plugins are not used. The original advisory "
                   "locations are few and are Python and JavaScript web and agent code, where vibeaudit is strongest; the "
                   "newer set is larger and also covers PHP and Go, but is weighted toward the classes vibeaudit targets; Semgrep covers far more languages, and Bandit covers Python only. A sample of "
                   f"{SAMPLE} gives a precision estimate within about +-14 points at 95% confidence."
                   " All three tools' findings were labelled by vibeaudit's maintainers with vibeaudit's rubric (a real risk or defect at that location, worth telling the maintainers), which counts Bandit's and Semgrep's hygiene and hardening findings (asserts, mutable first-party action tags, cooldown settings) as false positives; with a looser rubric their precision would be higher. The labels are in benchmark/compare_labels.json for anyone to re-check."),
        "run": {"date": datetime.date.today().isoformat(), "semgrep": _version(["semgrep", "--version"]),
                "bandit": _version(["bandit", "--version"]),
                "vibeaudit_commit": _version(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
                "host": "GitHub Actions ubuntu-latest" if "GITHUB_ACTIONS" in __import__("os").environ else "local"},
        "tools": result, "overlap": overlap,
        "advisory_hits": {f"{g['repo']}:{g['file']}:{g['lines'][0]}": found_by[i] for i, g in enumerate(gt)},
        "training_apps": training,
    }
    (BENCH / "compare.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    (BENCH / "compare_sample.json").write_text(json.dumps(sample_out, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))
    print(json.dumps({app: {t: f"{v['found']}/{v['total']}" for t, v in row.items()} for app, row in training.items()}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
