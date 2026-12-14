"""docs/LEADERBOARD.md is generated from the committed benchmark data and shows nothing new about held-out splits."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import bench_report  # noqa: E402
import leaderboard  # noqa: E402


def test_page_matches_the_benchmark_data():
    """Drift: a change to benchmark/*.json or the generator needs `python tools/leaderboard.py`."""
    assert leaderboard.main(["--check"]) == 0, "docs/LEADERBOARD.md is stale: run `python tools/leaderboard.py`"


def test_heldout_numbers_are_only_what_benchmark_md_publishes():
    page = leaderboard.OUT.read_text(encoding="utf-8")
    bench = (ROOT / "docs" / "BENCHMARK.md").read_text(encoding="utf-8").split("## Compared with Semgrep and Bandit")[1]
    assert not re.search(r"GHSA-|CVE-\d", page)  # no locations, so no held-out misses
    held = [s for s in bench_report.NEW_SPLITS if s.startswith("heldout")]
    assert not any(f"Per class, {s}" in page for s in held)
    rows = {}  # tool -> the "tuned2 / heldout2 / heldout3" cell of the comparison table (its first row per tool)
    for m in re.finditer(r"^\| (vibeaudit|semgrep|bandit) \| [^|]+\| ([^|]+)\|", bench, re.M):
        rows.setdefault(m.group(1), m.group(2))
    cols = ["original", *bench_report.NEW_SPLITS]
    split_table = page.split("## Per split", 1)[1].split("\n## ", 1)[0]
    checked = 0
    for line in split_table.splitlines():
        m = re.match(r"\| (vibeaudit|Semgrep|Bandit)\b[^|]*\| (.+) \|$", line)
        if not m or "/" not in m.group(2):
            continue
        cells = [c.strip() for c in m.group(2).split("|")]
        for col, cell in zip(cols, cells, strict=False):
            if col.startswith("heldout"):
                frac = cell.split()[0]
                assert frac in rows[m.group(1).lower()], (m.group(1), col, frac)
                checked += 1
    assert checked == 3 * len(held)


def test_listed_in_the_docs_site():
    assert "LEADERBOARD.md" in (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
