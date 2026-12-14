"""Project files, the coverage statement, unknown surface, the docs site, the perf budget and the release gate."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from vibeaudit import report
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
yaml = pytest.importorskip("yaml")  # the no-install CI job has pytest only


def test_project_files_exist_and_point_where_they_should():
    for name in ("PRIVACY.md", "SUPPORT.md", "GOVERNANCE.md", "THREAT_MODEL.md", "CITATION.cff", ".github/CODEOWNERS"):
        assert (ROOT / name).is_file(), name
    assert "docs/THREAT_MODEL.md" in (ROOT / "THREAT_MODEL.md").read_text(encoding="utf-8")
    assert "@Ashin-06" in (ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8")
    cff = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert cff["cff-version"] == "1.2.0" and cff["title"] == "vibeaudit" and cff["authors"]
    privacy = (ROOT / "PRIVACY.md").read_text(encoding="utf-8")
    assert "No telemetry" in privacy and ".vibeaudit/feedback.json" in privacy


def test_issue_templates():
    t = ROOT / ".github" / "ISSUE_TEMPLATE"
    missed = (t / "missed_finding.md").read_text(encoding="utf-8")
    assert all(k in missed for k in ("Code snippet", "Expected rule or class", "Framework"))
    assert "SECURITY.md" in (t / "security_report.md").read_text(encoding="utf-8")
    assert (t / "feature_request.md").is_file()
    assert "security/advisories/new" in (t / "config.yml").read_text(encoding="utf-8")


def test_coverage_doc_is_current():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_coverage.py"), "--check"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_readme_links_coverage_limitations_and_docs_site():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/COVERAGE.md" in readme and "docs/LIMITATIONS.md" in readme
    assert "https://ashin-06.github.io/vibeaudit/" in readme


def test_mkdocs_nav_lists_existing_pages():
    cfg = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    pages = re.findall(r"([\w.-]+\.md)", json.dumps(cfg["nav"]))
    assert "COVERAGE.md" in pages and "LIMITATIONS.md" in pages
    assert all((ROOT / "docs" / p).is_file() for p in pages)
    import mkdocs_hooks

    assert mkdocs_hooks.on_page_markdown("[a](../STABILITY.md) [b](RULES.md)") == \
        f"[a]({mkdocs_hooks.BLOB}STABILITY.md) [b](RULES.md)"


def test_unknown_surface_lists_unparsable_and_unsupported_files(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "broken.py").write_text("def f(:\n")
    (tmp_path / "native.c").write_text("int main(void) { return 0; }\n")
    (tmp_path / "notes.md").write_text("# notes\n")
    opts = Options(offline=True, external="none", cache=False, feedback=False)
    res = scan(str(tmp_path), opts)
    u = res.meta["coverage"]["unknown_surface"]
    assert u["count"] == 2
    assert {(x["file"], x["reason"]) for x in u["files"]} == {("broken.py", "parse_error"), ("native.c", "no_analyzer")}
    assert "Unknown surface: 2 files" in report.render_text(res, color=False)
    assert "Unknown surface" in report.render_markdown(res) and report.COVERAGE_URL in report.render_markdown(res)
    assert report.COVERAGE_URL in report.render_html(res) and report.LIMITATIONS_URL in report.render_html(res)


def test_unknown_surface_is_empty_on_a_clean_tree(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')\n")
    res = scan(str(tmp_path), Options(offline=True, external="none", cache=False, feedback=False))
    assert res.meta["coverage"]["unknown_surface"] == {"count": 0, "files": []}
    assert "Unknown surface" not in report.render_text(res, color=False)


def test_perf_budget_is_measured_plus_margin_and_wired_into_ci():
    import perf_budget

    assert perf_budget.FILES == 4000 and perf_budget.MARGIN > 1
    assert perf_budget.BUDGET_SECONDS == perf_budget.MEASURED_SECONDS * perf_budget.MARGIN
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert any("perf_budget.py" in str(s.get("run")) for s in ci["jobs"]["perf-budget"]["steps"])
    assert any("mkdocs build --strict" in str(s.get("run")) for s in ci["jobs"]["docs"]["steps"])


def test_release_gate_compares_against_the_baseline():
    import release_gate

    base = {"heldout_precision": 0.7, "heldout_stable_precision": 0.95, "recall_tuned2": 13, "recall_tuned3": 5,
            "clean_false_positives": 100}
    assert release_gate.compare(dict(base), base) == []
    better = dict(base, heldout_precision=0.8, recall_tuned2=14, clean_false_positives=90)
    assert release_gate.compare(better, base) == []
    for key, value, words in (("heldout_precision", 0.69, "heldout_precision"),
                              ("heldout_stable_precision", None, "heldout_stable_precision"),
                              ("recall_tuned2", 12, "tuned2 recall"), ("recall_tuned3", 4, "tuned3 recall"),
                              ("clean_false_positives", 101, "clean-corpus false positives")):
        problems = release_gate.compare(dict(base, **{key: value}), base)
        assert len(problems) == 1 and words in problems[0], (key, problems)
    # a metric the baseline does not record yet (tuned3 before the next report) is not compared
    assert release_gate.compare(dict(base, recall_tuned3=0), {k: v for k, v in base.items() if k != "recall_tuned3"}) == []


def test_release_gate_reads_precision_and_clean_false_positives_from_results(monkeypatch):
    import benchmark
    import release_gate

    monkeypatch.setattr(benchmark, "corpus", lambda: [{"name": "clean", "kind": "well-maintained"},
                                                      {"name": "held", "kind": "ai-built", "split": "heldout"}])
    results = {"heldout": ["held"], "scanned": 2, "repos": {"clean": {}, "held": {}},
               "rules": {"BE001": {"preview": False, "by_repo": {"clean": [1, 2, 1], "held": [3, 1, 0]},
                                   "preview_by_repo": {}}}}
    m = release_gate.precision_metrics(results)
    assert m["heldout_precision"] == 0.75 and m["heldout_stable_precision"] == 0.75
    assert m["clean_false_positives"] == 3  # labelled false plus unlabelled


def test_release_workflow_gates_the_release_job():
    wf = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    gate = wf["jobs"]["go-no-go"]
    runs = " ".join(str(s.get("run")) for s in gate["steps"])
    assert "pytest" in runs and "tools/release_gate.py" in runs
    assert wf["jobs"]["release"]["needs"] == "go-no-go"
