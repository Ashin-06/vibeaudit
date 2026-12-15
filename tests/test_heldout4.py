"""heldout4, the sealed advisory set: its shape, its isolation from every other set, and that no report shows it."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import bench_report  # noqa: E402
import heldout  # noqa: E402

BENCH = ROOT / "benchmark"
LOCS = json.loads((BENCH / "recall.json").read_text(encoding="utf-8"))["locations"]
REPOS = json.loads((BENCH / "corpus.json").read_text(encoding="utf-8"))["repos"]
SEALED = [g for g in LOCS if g.get("split") == "heldout4"]


def test_sealed_set_shape_and_coverage():
    assert "heldout4" in bench_report.SEALED_SPLITS and not set(bench_report.SEALED_SPLITS) & set(bench_report.NEW_SPLITS)
    assert len(SEALED) >= 30
    assert {"auth", "idor", "tenant", "path", "ssrf", "injection", "command", "mcp-auth", "rag"} <= {g["class"] for g in SEALED}
    for g in SEALED:
        assert g["fix"] and len(g["fix"]) == 40 and g["rules"] and g["note"], g["repo"]
        assert g["published"] >= "2026-09-15" and 1 <= g["lines"][0] <= g["lines"][1], g["repo"]


def test_sealed_set_is_isolated():
    mine = [r for r in REPOS if r.get("split") == "heldout4"]
    assert sorted(r["name"] for r in mine) == sorted(g["repo"] for g in SEALED)  # one location per repository
    assert all(r["recall_only"] and r["kind"] == "pre-fix" and len(r["commit"]) == 40 for r in mine)
    urls = [r["url"].lower() for r in REPOS]
    assert all(urls.count(r["url"].lower()) == 1 for r in mine)
    others = {g["advisory"] for g in LOCS if g.get("split") != "heldout4"}
    assert not others & {g["advisory"] for g in SEALED}
    known = (BENCH / "advisories.json").read_text(encoding="utf-8")
    assert not any(g["advisory"] in known for g in SEALED)


def test_no_report_shows_the_sealed_set():
    docs = "\n".join((ROOT / p).read_text(encoding="utf-8") for p in ("docs/BENCHMARK.md", "README.md", "benchmark/compare.json"))
    for g in SEALED:
        assert g["advisory"] not in docs and f"{g['file']}:{g['lines'][0]}" not in docs


def test_heldout_counts_per_class_and_never_names_a_location():
    fake = {"vibeaudit": lambda r: [{"file": g["file"], "line": g["lines"][0], "rule": g["rules"][0]}
                                    for g in SEALED if g["repo"] == r["name"] and g["class"] == "path"],
            "semgrep": lambda r: []}
    out = heldout.measure("heldout4", ["vibeaudit", "semgrep"], fake)
    n_path = sum(1 for g in SEALED if g["class"] == "path")
    assert out["by_class"]["path"] == {"vibeaudit": [n_path, n_path], "vibeaudit_rule": [n_path, n_path],
                                       "vibeaudit_trace": [n_path, n_path], "semgrep": [0, n_path]}
    assert out["total"]["vibeaudit"] == [n_path, len(SEALED)] and out["locations"] == len(SEALED)
    text = json.dumps(out)
    assert not any(g["file"] in text or g["advisory"] in text for g in SEALED)
