"""README and docs/BENCHMARK.md quote numbers generated from benchmark/*.json; a hand edit or a stale copy fails here."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import benchmark  # noqa: E402
import bench_report  # noqa: E402

RESULTS = json.loads((ROOT / "benchmark/results.json").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
DOC = (ROOT / "docs/BENCHMARK.md").read_text(encoding="utf-8")


def _region(text, marks):
    return text[text.index(marks[0]) + len(marks[0]):text.index(marks[1])].strip()


def test_readme_regions_match_the_generator():
    assert _region(README, (benchmark.README_START, benchmark.README_END)) == benchmark.readme_accuracy(RESULTS)
    assert _region(README, benchmark.HEADLINE) == benchmark.readme_headline(RESULTS)
    assert _region(README, benchmark.COMPARISON) == benchmark.readme_comparison(RESULTS)


def test_benchmark_doc_quotes_the_same_numbers():
    n = benchmark._counts(RESULTS)
    assert f"({n['tp']}/{n['labelled']})" in DOC  # overall precision, same total as the README
    for row in bench_report.training_table(bench_report.compare_data()):
        assert row in DOC
