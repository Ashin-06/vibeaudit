"""Fail when a rule-proposal pull request changes anything but rules, data and fixtures (run by ci.yml for
proposal/* branches and pull requests labelled proposal).

    python tools/check_proposal_paths.py [--base origin/main] [PATH ...]

With no PATH, checks every file changed since the merge base with --base (added, changed, renamed or deleted).
Scoring, the scanner core, the update and signing code, the learning code, workflows and the signing key are
never in reach of a proposal. See docs/SELF_UPDATE.md."""
from __future__ import annotations

import argparse
import subprocess
import sys
from typing import List, Optional

ALLOWED_DIRS = ("proposals/", "tests/fixtures/", "benchmark/seeded/", "benchmark/labels/", "benchmark/feedback/")
DATA_DIR = "src/vibeaudit/data/"
NEVER_DATA = {"feed_key.json", "report.schema.json", "fix-report.schema.json"}


def problems(paths: List[str]) -> List[str]:
    bad = []
    for raw in paths:
        p = raw.strip().replace("\\", "/")
        if not p:
            continue
        if "\x00" in p or p.startswith("/") or ":" in p.split("/")[0] or ".." in p.split("/"):
            bad.append(f"{p}: path leaves the repository")
        elif p.startswith(DATA_DIR) and "/" not in p[len(DATA_DIR):]:
            if p[len(DATA_DIR):].lower() in NEVER_DATA:
                bad.append(f"{p}: never changed by a proposal")
        elif not p.startswith(ALLOWED_DIRS):
            bad.append(f"{p}: outside rules, data and fixtures")
    return bad


def changed(base: str) -> List[str]:
    if not base or base.startswith("-") or "\x00" in base:
        raise ValueError(f"invalid git base ref: {base!r}")
    out = subprocess.run(  # noqa: S603,S607 - fixed git call
        [
            "git", "-c", "core.fsmonitor=false", "-c", "diff.external=",
            "diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", f"{base}...HEAD",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.splitlines()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args(argv)
    paths = a.paths or changed(a.base)
    bad = problems(paths)
    for line in bad:
        print(f"::error::{line}")
    print(f"{len(paths)} changed file(s), {len(bad)} outside what a proposal may change")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
