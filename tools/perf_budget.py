"""CI performance budget: scan a generated 4,000-file repository and fail when it takes longer than the budget.

    python tools/perf_budget.py                # build the repository in a temporary folder, scan, check
    python tools/perf_budget.py --files 2000   # another size (the budget scales with the file count)

The repository is the generated one of tests/test_performance.py (Python routes, React components, Markdown, JSON,
and one real finding). The budget is the time measured when it was set, plus a margin for runner noise:

    measured on GitHub's ubuntu-latest runner (Python 3.12), 4,000 files: see MEASURED_SECONDS
    BUDGET_SECONDS = MEASURED_SECONDS * MARGIN

Raise it only with a reason in the pull request (a new analyzer pass that is worth the time).
"""
import argparse
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from test_performance import _build  # noqa: E402

from vibeaudit.scanner import Options, scan  # noqa: E402

FILES = 4000
MEASURED_SECONDS = 13.9  # cold scan of FILES files on ubuntu-latest, Python 3.12, cache off (2026-12-14: 10.5 and 13.9 s; 17.5 before #203)
MARGIN = 2.0  # runner noise; a scan twice as slow fails
BUDGET_SECONDS = MEASURED_SECONDS * MARGIN


def measure(files: int) -> float:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        _build(repo, files)
        start = time.perf_counter()
        res = scan(str(repo), Options(offline=True, external="none", cache=False, feedback=False))
        elapsed = time.perf_counter() - start
        if res.meta["files_scanned"] < files or \
                ("pkg0/vuln.py", 6, "BE002") not in {(f.file, f.line, f.rule_id) for f in res.findings}:
            raise SystemExit("the generated repository was not fully scanned; the timing would mean nothing")
        return elapsed


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--files", type=int, default=FILES)
    a = p.parse_args(argv)
    budget = BUDGET_SECONDS * a.files / FILES
    elapsed = measure(a.files)
    print(f"{a.files} files scanned in {elapsed:.1f}s; budget {budget:.1f}s "
          f"(measured {MEASURED_SECONDS * a.files / FILES:.1f}s x {MARGIN} margin)")
    if elapsed > budget:
        print(f"FAIL: the scan is over its time budget by {elapsed - budget:.1f}s", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
