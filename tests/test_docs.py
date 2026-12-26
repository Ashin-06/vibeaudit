"""The documentation must match the code: every flag, rule, config key, example and input it shows."""
import re
import subprocess
import sys
from pathlib import Path

from helpers import materialize

import vibeaudit
from vibeaudit import config, plugins
from vibeaudit.cli import build_parser
from vibeaudit.rules import RULES

ROOT = Path(__file__).parent.parent
# the README is the landing page; the reference moved to docs/USAGE.md, so checks read both
README = "\n\n".join((ROOT / doc).read_text(encoding="utf-8") for doc in ("README.md", "docs/USAGE.md"))


def _blocks(lang):
    return re.findall(r"```" + lang + r"\n(.*?)```", README, re.S)


def _all_flags():
    flags = set()
    parser = build_parser()
    for action in parser._actions:
        flags.update(action.option_strings)
        for sub in getattr(action, "choices", None) or {}:
            if hasattr(action.choices[sub], "_actions"):
                for a in action.choices[sub]._actions:
                    flags.update(a.option_strings)
    return flags


def test_every_flag_in_the_docs_exists():
    known = _all_flags()
    for doc in ("README.md", "docs/USAGE.md", "CONTRIBUTING.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        # flags written as `--flag` in prose and tables, or inside vibeaudit command lines
        mentioned = set(re.findall(r"`(--[a-z][a-z-]+)", text))
        for line in re.findall(r"^vibeaudit .*$", text, re.M):
            mentioned.update(re.findall(r"(?<![\w-])(--[a-z][a-z-]+)", line))
        pip_and_git = {"--depth", "--index-url", "--extra-index-url", "--upgrade"}
        unknown = sorted(f for f in mentioned - known - pip_and_git)
        assert unknown == [], f"{doc} mentions flags that do not exist: {unknown}"


def test_every_scan_flag_is_documented():
    scan = build_parser()._subparsers._group_actions[0].choices["scan"]  # type: ignore[union-attr]
    flags = {f for a in scan._actions for f in a.option_strings if f.startswith("--") and f != "--help"}
    missing = sorted(f for f in flags if f not in README)
    assert missing == [], f"README does not document: {missing}"


def test_rule_counts_and_catalogue_are_current():
    import json

    cli_proc = subprocess.run([sys.executable, "-m", "vibeaudit", "rules", "--format", "json"],
                              capture_output=True, text=True, check=True)
    cli_rules = json.loads(cli_proc.stdout)
    assert len(cli_rules) == len(RULES)
    static = [r for r in RULES.values() if r.category != "llm-review"]
    stable_static = [r for r in static if not r.preview]
    categories = {r.category for r in static}
    assert f"{len(static)} static rules in {len(categories)} categories" in README
    assert f"{len(stable_static)} stable static rules" in README
    assert f"{sum(not r['preview'] and r['category'] != 'llm-review' for r in cli_rules)} stable static rules" in README
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_rules_doc.py"), "--check"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    catalogue = (ROOT / "docs" / "RULES.md").read_text(encoding="utf-8")
    assert all(f"### {rid}" in catalogue for rid in RULES)
    for rid in set(re.findall(r"\b(?:SEC|DEP|BE|FE|AUTH|CFG|LLM|QA|DATA|REL|UI|API|AI)\d{3}\b", README)):
        assert rid in RULES, f"README mentions unknown rule {rid}"


def test_config_example_parses_and_lists_every_key():
    (example,) = [b for b in _blocks("toml") if "auth-helpers" in b]
    parsed = config.parse(config.tomllib.loads(example), "README")
    assert parsed["auth_helpers"] == ["require_org_member", "withWorkspaceAuth"]
    documented = set(re.findall(r"\b([a-z]+(?:-[a-z]+)+|[a-z]+)\s*=", example)) | set(
        re.findall(r"`([a-z]+(?:-[a-z]+)*)`", README.split("Other keys:")[1].split("\n\n")[0]))
    assert {k.replace("_", "-") for k in config.KEYS} <= documented


def test_python_examples_run(tmp_path):
    plugin_src, api_src = [b for b in _blocks("python") if "route_rule" in b or "project_options" in b]
    namespace: dict = {}
    try:
        exec(compile(plugin_src, "README plugin example", "exec"), namespace)  # noqa: S102 - our own README
        assert {"ORG001", "ORG002"} <= set(plugins.REGISTRY)
    finally:
        for rid in ("ORG001", "ORG002"):
            plugins.unregister(rid)
    root = materialize("vuln_flask_llm", tmp_path)
    exec(compile(api_src.replace("path/to/project", str(root).replace("\\", "/")), "README API example", "exec"), {})  # noqa: S102


def test_action_inputs_hook_and_versions_match():
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    inputs = re.findall(r"^  ([a-z-]+):\n    description", action.split("inputs:")[1].split("outputs:")[0], re.M)
    documented = re.search(r"Inputs: (.*?)\n\n", README, re.S).group(1)  # type: ignore[union-attr]
    assert inputs and all(f"`{i}`" in documented for i in inputs), (inputs, documented)
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert re.search(r"- id: (\S+)", hooks).group(1) == "vibeaudit" and "- id: vibeaudit" in README  # type: ignore[union-attr]
    versions = set(re.findall(r"(?:@|rev: |/)v(\d+\.\d+\.\d+)", README))  # / for the GitLab include URL
    assert versions == {vibeaudit.__version__}, versions
    assert "Python 3.11+" in action and "Python 3.9" not in action
    assert "JavaScript and TypeScript" in action
    overview = (ROOT / "docs" / "PROJECT_OVERVIEW.md").read_text(encoding="utf-8")
    assert f"v{vibeaudit.__version__}" in overview
    assert "tomli" not in overview
    for stale in ("Go, Rust and Java", "Go, Rust, and Java"):
        assert stale not in README and stale not in action and stale not in overview


def test_docs_are_plain_ascii():
    for doc in ("README.md", "STABILITY.md", "docs/USAGE.md", "docs/MCP.md", "docs/PROJECT_OVERVIEW.md",
                "docs/PRECISION_DASHBOARD.md", "docs/BENCHMARK_REPRO.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md",
                "docs/RULES.md"):
        data = (ROOT / doc).read_bytes()
        assert all(b < 127 for b in data), doc


def test_precision_dashboard_is_current():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "precision_dashboard.py"), "--check"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_release_manifest_is_current():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "release_manifest.py"), "--check"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_project_overview_and_stability_counts_are_current():
    from vibeaudit.rules import confidence

    out = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_project_overview.py"), "--check"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    stability = (ROOT / "STABILITY.md").read_text(encoding="utf-8")
    stable_all = sum(1 for r in RULES.values() if r.maturity == "stable")
    stable_static = sum(1 for r in RULES.values() if r.maturity == "stable" and r.category != "llm-review")
    legacy = sum(1 for r in RULES.values() if confidence(r.id)["evidence"] == "legacy-evidence")
    assert f"Of the {stable_all} stable rules ({stable_static} static" in stability
    assert f"{legacy} are grandfathered" in stability


def test_readme_accuracy_numbers_match_the_benchmark_results():
    import json
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import benchmark as B
    results = json.loads((ROOT / "benchmark" / "results.json").read_text(encoding="utf-8"))
    a, b = README.index(B.README_START), README.index(B.README_END)
    assert README[a + len(B.README_START):b].strip() == B.readme_accuracy(results).strip(), \
        "README accuracy numbers are stale: run `python tools/benchmark.py baseline`"


def test_benchmark_doc_counts_every_corpus_repository():
    # docs/BENCHMARK.md is written by `tools/benchmark.py report` from results.json; a corpus change without a
    # re-run leaves it describing an older corpus
    import json
    repos = len([r for r in json.loads((ROOT / "benchmark" / "corpus.json").read_text(encoding="utf-8"))["repos"]
                 if not r.get("recall_only")])
    doc = (ROOT / "docs" / "BENCHMARK.md").read_text(encoding="utf-8")
    assert f" on {repos} pinned repositories" in doc


def test_readme_counts_the_preview_rules():
    preview = sum(1 for r in RULES.values() if r.preview)
    assert f"and {preview} preview rules:" in " ".join(README.split())


def test_npm_wrapper_matches_the_python_version():
    import json

    pkg = json.loads((Path(__file__).resolve().parent.parent / "npm" / "package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == vibeaudit.__version__ and pkg["bin"]["vibeaudit"] == "bin/vibeaudit.js"


def test_newer_advisory_first_run_is_kept():
    # benchmark/recall_firstrun.json records the first run on tuned2 and heldout2, made before any miss was studied;
    # it is a record, so changing these numbers needs a reason in review, not a re-run
    import json
    first = json.loads((ROOT / "benchmark" / "recall_firstrun.json").read_text(encoding="utf-8"))
    got = {s: (first[s]["matching_rule"], first[s]["any_finding"], first[s]["locations"]) for s in ("tuned2", "heldout2")}
    assert got == {"tuned2": (3, 3, 47), "heldout2": (1, 1, 42)}
    locs = json.loads((ROOT / "benchmark" / "recall.json").read_text(encoding="utf-8"))["locations"]
    assert {s: sum(1 for g in locs if g.get("split") == s) for s in ("tuned2", "heldout2")} == {"tuned2": 47, "heldout2": 42}


def test_rule_and_category_counts_in_the_docs_match_the_catalogue():
    import re
    from pathlib import Path

    root = Path(__file__).parent.parent
    cats = len({r.category for r in RULES.values()})
    for doc in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        text = doc.read_text(encoding="utf-8")
        for n in re.findall(r"(\d{2,4}) Rules Across", text):
            assert int(n) == len(RULES), f"{doc.name} says {n} rules, the catalogue has {len(RULES)}"
        for n in re.findall(r"Across (\d+) (?:Domains|Categories)", text):
            assert int(n) == cats, f"{doc.name} says {n} categories, the catalogue has {cats}"
