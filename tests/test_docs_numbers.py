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


def test_vibeaudit_recall_is_one_stored_copy_in_every_table():
    # the comparison tables used to fall back to the first run while the newer-set section showed the current
    # numbers; now both read benchmark/recall_now.json, written by the same report
    now = bench_report.recall_now()
    assert set(now) == {"original", *bench_report.NEW_SPLITS, "tuned3"}
    t3 = now["tuned3"]
    assert f"({t3['matching_rule']}/{t3['locations']}) |" in DOC  # the tuned3 row, also the release-gate baseline
    for split in bench_report.NEW_SPLITS:
        n = now[split]
        assert f"| {split} | {n['locations']} |" in DOC
        assert f"| {n['matching_rule']}/{n['locations']} (" in DOC and f"| {n['any_finding']}/{n['locations']} |" in DOC
    c = bench_report.compare_data()
    for tool, t in c["tools"].items():
        cell = bench_report.new_recall_cell(tool, t)
        orig = bench_report.own_original(t) if tool == "vibeaudit" else t["recall"]
        assert f"| {tool} | {orig[0]}/{orig[1]} | {cell} |" in DOC
        assert f" | {orig[0]}/{orig[1]} | {cell} | " in README
    assert "pending" not in bench_report.new_recall_cell("vibeaudit", c["tools"]["vibeaudit"])


def test_f1_only_where_the_ground_truth_is_exhaustive():
    assert "F1, precision with" not in DOC and "F1 (advisory)" not in DOC
    assert "| Rule | TP | FP | FN | Precision | Recall | F1 |" in DOC  # the agent-chain projects


def test_per_rule_rows_match_the_results():
    for rid, r in RESULTS["rules"].items():
        tp = sum(v[0] for v in r["by_repo"].values())
        fp = sum(v[1] for v in r["by_repo"].values())
        if tp + fp:
            assert f"| {rid} | {'preview' if r['preview'] else 'stable'} | {tp} | {fp} | " in DOC, rid


def test_hidden_set_first_run_is_recorded_and_quoted():
    first = bench_report.first_run()["heldout3"]
    locs = [g for g in json.loads((ROOT / "benchmark/recall.json").read_text(encoding="utf-8"))["locations"]
            if g.get("split") == "heldout3"]
    assert first["locations"] == len(locs) >= 20 and first["scanner_commit"]
    assert f"| heldout3 | {len(locs)} | {first['repositories']} | {first['matching_rule']}/{len(locs)} | " in DOC
    # hidden: no other set or precision repository shares a repository with it
    corpus = json.loads((ROOT / "benchmark/corpus.json").read_text(encoding="utf-8"))["repos"]
    urls = [r["url"].lower() for r in corpus]
    mine = {r["url"].lower() for r in corpus if r.get("split") == "heldout3"}
    assert len(mine) == len(locs) and all(urls.count(u) == 1 for u in mine)
    for g in locs:  # misses are not listed anywhere in the report
        assert f"`{g['file']}:{g['lines'][0]}`" not in DOC


def test_cohens_kappa():
    sys.path.insert(0, str(ROOT / "tools"))
    import labelling_kit
    pairs = [(i, *x.split()) for i, x in enumerate(["tp tp"] * 4 + ["fp fp"] * 4 + ["tp fp", "fp tp"])]
    agree, kappa = labelling_kit.agreement(pairs)
    assert abs(agree - 0.8) < 1e-9 and abs(kappa - 0.6) < 1e-9  # chance agreement 0.5
