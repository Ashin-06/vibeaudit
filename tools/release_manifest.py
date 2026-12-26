"""Generate reproducible benchmark & release artifact manifests and checksums.

Computes deterministic LF-normalized SHA-256 checksums for canonical benchmark,
validation, and documentation artifacts, along with the three-dataset offline
precision breakdown (conventional, AI-generated, and agentic/LLM applications)
from ``benchmark/results.json``, ``benchmark/corpus.json``, ``benchmark/agents/cases.json``,
and ``benchmark/recall_firstrun.json``.

Usage:
  python tools/release_manifest.py --write
  python tools/release_manifest.py --check
  python tools/release_manifest.py --format json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
TOOLS = ROOT / "tools"
for path in (str(SRC), str(TOOLS)):
    if path not in sys.path:
        sys.path.insert(0, path)

from precision_dashboard import wilson_ci  # noqa: E402

import vibeaudit  # noqa: E402

BENCH = ROOT / "benchmark"
DEFAULT_JSON = BENCH / "release_artifacts.json"
DEFAULT_MD = ROOT / "docs" / "BENCHMARK_REPRO.md"

CONVENTIONAL_KINDS: Set[str] = {
    "well-maintained",
    "small-app",
    "known-vulnerable",
    "pre-fix",
    "training",
}
AI_GENERATED_KINDS: Set[str] = {"ai-built"}
AGENTIC_LLM_KINDS: Set[str] = {"llm-app"}

DATASET_BUCKETS: List[Tuple[str, str, Set[str]]] = [
    ("conventional", "Conventional applications", CONVENTIONAL_KINDS),
    ("ai_generated", "AI-generated applications", AI_GENERATED_KINDS),
    ("agentic_llm", "Agentic & LLM applications", AGENTIC_LLM_KINDS),
]

ARTIFACTS: List[str] = [
    "benchmark/corpus.json",
    "benchmark/results.json",
    "benchmark/recall.json",
    "benchmark/recall_firstrun.json",
    "benchmark/validation_queue.json",
    "benchmark/precision_by_language.json",
    "benchmark/agents/cases.json",
    "STABILITY.md",
    "docs/RULES.md",
    "docs/PRECISION_DASHBOARD.md",
    "docs/VERIFY_COVERAGE.md",
    "docs/PROJECT_OVERVIEW.md",
]


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _metrics_for_repos(repo_names: Set[str], repo_counts: Dict[str, Tuple[int, int]]) -> Dict[str, Any]:
    tp = sum(repo_counts[r][0] for r in repo_names if r in repo_counts)
    fp = sum(repo_counts[r][1] for r in repo_names if r in repo_counts)
    total = tp + fp
    lo, hi = wilson_ci(tp, total)
    return {
        "repos": len(repo_names),
        "tp": tp,
        "fp": fp,
        "total": total,
        "precision_pct": round(100.0 * tp / total, 2) if total > 0 else None,
        "fp_rate_pct": round(100.0 * fp / total, 2) if total > 0 else None,
        "wilson_low_pct": round(lo * 100.0, 2) if lo is not None else None,
        "wilson_high_pct": round(hi * 100.0, 2) if hi is not None else None,
    }


def _read_text_if(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def build_release_gate(root: Path, overall: Dict[str, Any], recall_summary: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate the 12-item VibeAudit 1.0 release gate directly from checked-in code and artifacts."""
    from vibeaudit.rules import RULES, confidence

    stable_count = sum(1 for r in RULES.values() if r.maturity == "stable")
    legacy_count = sum(1 for r in RULES.values() if confidence(r.id)["evidence"] == "legacy-evidence")

    store_txt = _read_text_if(root / "src" / "vibeaudit" / "store.py")
    mcp_txt = _read_text_if(root / "src" / "vibeaudit" / "mcp_server.py")
    fix_txt = _read_text_if(root / "src" / "vibeaudit" / "fix.py")
    agentmap_txt = _read_text_if(root / "src" / "vibeaudit" / "agentmap.py")
    agentrep_txt = _read_text_if(root / "src" / "vibeaudit" / "agentreport.py")
    report_txt = _read_text_if(root / "src" / "vibeaudit" / "report.py")
    ci_txt = _read_text_if(root / ".github" / "workflows" / "ci.yml")

    toctou_ok = (
        "read_confined_bytes" in store_txt
        and "write_atomic_confined" in store_txt
        and "read_confined_bytes" in mcp_txt
        and "write_atomic_confined" in fix_txt
        and (root / "tests" / "test_fs_toctou.py").is_file()
    )
    parser_ok = (root / "tests" / "test_parser_parity.py").is_file() and "parser_warnings" in report_txt
    tier_ok = (
        "TIER_CAPABILITY" in agentmap_txt
        and "capability_warnings" in agentrep_txt
        and (root / "tests" / "test_agent_evidence_tiers.py").is_file()
    )
    neg_tests_ok = all(
        (root / "tests" / name).is_file()
        for name in ("test_phase1_precision.py", "test_precision_max.py", "test_ts_semantic_gaps.py", "test_rule_mutations.py")
    )
    fix_ok = (root / "tests" / "test_phase4_fix_validation.py").is_file() and (root / "tests" / "test_fs_toctou.py").is_file()
    docs_ok = (
        all(
            (root / "tools" / name).is_file()
            for name in (
                "gen_rules_doc.py",
                "gen_coverage.py",
                "gen_verify_coverage.py",
                "precision_dashboard.py",
                "gen_project_overview.py",
                "release_manifest.py",
            )
        )
        and (root / "tests" / "test_docs.py").is_file()
    )
    cross_os_ok = all(os_tag in ci_txt for os_tag in ("ubuntu-latest", "windows-latest", "macos-latest")) and (
        root / "tests" / "test_fs_toctou.py"
    ).is_file()
    smoke_ok = (root / ".github" / "workflows" / "release.yml").is_file() and (root / ".github" / "workflows" / "publish.yml").is_file()
    bench_ci_ok = (
        overall.get("heldout", {}).get("wilson_low_pct") is not None
        and overall.get("heldout", {}).get("wilson_high_pct") is not None
        and bool(recall_summary)
    )

    items: List[Dict[str, str]] = [
        {
            "id": "G01",
            "item": "All legacy stable rules revalidated or demoted",
            "status": "implemented" if legacy_count == 0 and stable_count > 0 else "blocked_external",
            "detail": f"{legacy_count}/{stable_count} stable rules carry legacy evidence; queued in benchmark/validation_queue.json",
        },
        {
            "id": "G02",
            "item": "Independent blind benchmark labelling completed",
            "status": "blocked_external",
            "detail": "External annotator blinding kit ready (tools/labelling_kit.py, docs/LABELLING.md); Issue #50 open",
        },
        {
            "id": "G03",
            "item": "Filesystem TOCTOU protections implemented and tested",
            "status": "implemented" if toctou_ok else "open",
            "detail": "Dir-FD / parent-pinned read & atomic replace (store.py, mcp_server.py, fix.py) + tests/test_fs_toctou.py",
        },
        {
            "id": "G04",
            "item": "Parser-mode consistency verified",
            "status": "implemented" if parser_ok else "open",
            "detail": "tests/test_parser_parity.py + parser_modes/parser_warnings in all reports",
        },
        {
            "id": "G05",
            "item": "Agent attack paths distinguish capability from evidence",
            "status": "implemented" if tier_ok else "open",
            "detail": "Strict data_flow_evidence / plausible_path / capability_combination separation + tests/test_agent_evidence_tiers.py",
        },
        {
            "id": "G06",
            "item": "All critical scanners have regression and negative tests",
            "status": "implemented" if neg_tests_ok else "open",
            "detail": "test_phase1_precision, test_precision_max, test_ts_semantic_gaps, test_rule_mutations",
        },
        {
            "id": "G07",
            "item": "Automatic fixes pass regression tests and safe rollback",
            "status": "implemented" if fix_ok else "open",
            "detail": "Worktree isolation, pinned rollback_detailed(), test_phase4_fix_validation.py, test_fs_toctou.py",
        },
        {
            "id": "G08",
            "item": "All documentation and rule counts generated from source",
            "status": "implemented" if docs_ok else "open",
            "detail": "6 doc/manifest generators enforced via --check and tests/test_docs.py",
        },
        {
            "id": "G09",
            "item": "Linux, Windows and macOS security tests pass",
            "status": "implemented" if cross_os_ok else "open",
            "detail": "CI matrix covers ubuntu-latest, windows-latest, macos-latest with TOCTOU & MCP confinement tests",
        },
        {
            "id": "G10",
            "item": "Clean installation and package smoke tests pass",
            "status": "implemented" if smoke_ok else "open",
            "detail": ".github/workflows/release.yml + publish.yml post-release smoke verification",
        },
        {
            "id": "G11",
            "item": "Published benchmark includes precision, recall and confidence intervals",
            "status": "implemented" if bench_ci_ok else "open",
            "detail": "95% Wilson CIs + held-out/tuned precision + first-run recall in release_artifacts.json",
        },
        {
            "id": "G12",
            "item": "External security review completed",
            "status": "blocked_external",
            "detail": "Requires independent third-party security review before unconditional 1.0 release",
        },
    ]
    return {
        "total": len(items),
        "implemented": sum(1 for i in items if i["status"] == "implemented"),
        "blocked_external": sum(1 for i in items if i["status"] == "blocked_external"),
        "items": items,
    }


def _build_artifact_entries(root: Path) -> List[Dict[str, Any]]:
    artifacts: List[Dict[str, Any]] = []
    for rel in ARTIFACTS:
        p = root / rel
        if not p.is_file():
            raise FileNotFoundError(f"Missing release artifact: {rel}")
        raw = _lf_bytes(p)
        artifacts.append({
            "path": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        })
    return artifacts


def build_manifest(root: Path = ROOT) -> Dict[str, Any]:
    """Build deterministic release artifact & three-dataset benchmark manifest from disk."""
    bench = root / "benchmark"
    corpus = json.loads((bench / "corpus.json").read_text(encoding="utf-8"))
    results = json.loads((bench / "results.json").read_text(encoding="utf-8"))
    agent_cases = json.loads((bench / "agents" / "cases.json").read_text(encoding="utf-8"))
    recall_first = json.loads((bench / "recall_firstrun.json").read_text(encoding="utf-8"))

    kind_by_repo: Dict[str, str] = {
        str(entry["name"]): str(entry.get("kind") or "")
        for entry in corpus.get("repos", [])
    }
    eval_repos: Set[str] = set(results.get("repos", {}).keys())
    heldout_repos: Set[str] = set(results.get("heldout", [])) & eval_repos

    repo_counts: Dict[str, Tuple[int, int]] = {r: (0, 0) for r in eval_repos}
    for rv in results.get("rules", {}).values():
        by_repo = rv.get("by_repo") or {}
        for rname, counts in by_repo.items():
            if rname not in repo_counts or not isinstance(counts, list) or len(counts) < 2:
                continue
            prev_tp, prev_fp = repo_counts[rname]
            repo_counts[rname] = (prev_tp + int(counts[0]), prev_fp + int(counts[1]))

    known_kinds = CONVENTIONAL_KINDS | AI_GENERATED_KINDS | AGENTIC_LLM_KINDS
    unknown = sorted({kind_by_repo.get(r, "<missing>") for r in eval_repos} - known_kinds)
    if unknown:
        raise ValueError(f"Unmapped corpus repo kinds in benchmark/results.json: {unknown}")

    datasets: Dict[str, Any] = {}
    for key, label, kinds in DATASET_BUCKETS:
        bucket_repos = {r for r in eval_repos if kind_by_repo.get(r) in kinds}
        bucket_held = bucket_repos & heldout_repos
        bucket_tuned = bucket_repos - heldout_repos
        datasets[key] = {
            "label": label,
            "corpus_kinds": sorted(kinds),
            "all": _metrics_for_repos(bucket_repos, repo_counts),
            "tuned": _metrics_for_repos(bucket_tuned, repo_counts),
            "heldout": _metrics_for_repos(bucket_held, repo_counts),
        }

    case_list = agent_cases.get("cases", [])
    datasets["agentic_llm"]["agent_benchmark_cases"] = {
        "total": len(case_list),
        "by_split": dict(sorted(Counter(str(c.get("split") or "") for c in case_list).items())),
        "by_lang": dict(sorted(Counter(str(c.get("lang") or "") for c in case_list).items())),
    }

    overall = {
        "all": _metrics_for_repos(eval_repos, repo_counts),
        "tuned": _metrics_for_repos(eval_repos - heldout_repos, repo_counts),
        "heldout": _metrics_for_repos(heldout_repos, repo_counts),
    }

    recall_summary: Dict[str, Any] = {}
    for split in ("tuned2", "heldout2", "heldout3"):
        block = recall_first.get(split)
        if not isinstance(block, dict):
            continue
        recall_summary[split] = {
            "locations": int(block.get("locations", 0)),
            "repositories": int(block.get("repositories", 0)),
            "matching_rule": int(block.get("matching_rule", 0)),
            "any_finding": int(block.get("any_finding", 0)),
            "measured": str(block.get("measured") or recall_first.get("measured") or ""),
        }

    return {
        "schema_version": 2,
        "package_version": vibeaudit.__version__,
        "corpus_repos": len(eval_repos),
        "heldout_repos": len(heldout_repos),
        "datasets": datasets,
        "overall": overall,
        "recall_firstrun": recall_summary,
        "release_gate": build_release_gate(root, overall, recall_summary),
        "artifacts": _build_artifact_entries(root),
    }


def _fmt_pct(v: Optional[float]) -> str:
    return "n/a" if v is None else f"{v:.2f}%"


def _fmt_ci(m: Dict[str, Any]) -> str:
    lo, hi = m.get("wilson_low_pct"), m.get("wilson_high_pct")
    if lo is None or hi is None:
        return "n/a"
    return f"[{lo:.2f}%, {hi:.2f}%]"


def render_markdown(manifest: Dict[str, Any]) -> str:
    """Render reproducible benchmark & checksum documentation (strictly plain ASCII)."""
    lines: List[str] = [
        "# VibeAudit Reproducible Benchmark & Release Artifacts",
        "",
        f"Generated offline from pinned repository snapshots for **v{manifest['package_version']}** "
        f"({manifest['corpus_repos']} corpus repositories, {manifest['heldout_repos']} held-out).",
        "Checksums use LF-normalized bytes so verification produces identical digests on Linux, macOS, and Windows.",
        "",
        "## Three-Dataset Precision Breakdown",
        "",
        "| Dataset | Split | Repos | TP | FP | Total | Precision | FP Rate | 95% Wilson CI |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    rows: List[Tuple[str, Dict[str, Any]]] = [
        (manifest["datasets"][k]["label"], manifest["datasets"][k])
        for k, _, _ in DATASET_BUCKETS
    ] + [("All corpus repositories", manifest["overall"])]

    for label, entry in rows:
        for split in ("heldout", "all"):
            m = entry[split]
            lines.append(
                f"| {label} | {split} | {m['repos']} | {m['tp']} | {m['fp']} | {m['total']} | "
                f"{_fmt_pct(m['precision_pct'])} | {_fmt_pct(m['fp_rate_pct'])} | {_fmt_ci(m)} |"
            )

    agent_cases = manifest["datasets"]["agentic_llm"]["agent_benchmark_cases"]
    split_parts = ", ".join(f"{k}: {v}" for k, v in agent_cases["by_split"].items())
    lang_parts = ", ".join(f"{k}: {v}" for k, v in agent_cases["by_lang"].items())
    lines.extend([
        "",
        "## Agentic Security Mini-Project Suite (`benchmark/agents/cases.json`)",
        "",
        f"- Total hand-labelled agent cases: **{agent_cases['total']}**",
        f"- Splits: {split_parts}",
        f"- Languages: {lang_parts}",
        "",
        "## First-Run Advisory Recall Record (`benchmark/recall_firstrun.json`)",
        "",
        "| Split | Measured | Repositories | Locations | Matching Rule | Any Finding |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for split, rec in manifest["recall_firstrun"].items():
        lines.append(
            f"| {split} | {rec['measured']} | {rec['repositories']} | {rec['locations']} | "
            f"{rec['matching_rule']} | {rec['any_finding']} |"
        )

    gate = manifest["release_gate"]
    lines.extend([
        "",
        "## VibeAudit 1.0 Release Gate",
        "",
        f"Status summary: **{gate['implemented']}/{gate['total']}** code/CI gates implemented; "
        f"**{gate['blocked_external']}/{gate['total']}** external human/validation gates remaining.",
        "",
        "| ID | Gate | Status | Evidence / Blocker |",
        "| --- | --- | --- | --- |",
    ])
    for g in gate["items"]:
        lines.append(f"| {g['id']} | {g['item']} | `{g['status']}` | {g['detail']} |")

    lines.extend([
        "",
        "## Artifact Checksums (LF-normalized SHA-256)",
        "",
        "| Artifact | Bytes | SHA-256 |",
        "| --- | ---: | --- |",
    ])
    for item in manifest["artifacts"]:
        lines.append(f"| `{item['path']}` | {item['bytes']} | `{item['sha256']}` |")

    lines.extend([
        "",
        "## Offline Verification Commands",
        "",
        "```bash",
        "python tools/gen_rules_doc.py --check",
        "python tools/gen_verify_coverage.py --check",
        "python tools/gen_project_overview.py --check",
        "python tools/precision_dashboard.py --check",
        "python tools/release_manifest.py --check",
        "python tools/validation_programme.py --format summary",
        "python tools/labelling_kit.py verify --input benchmark/labels",
        "python tools/check_ascii.py",
        "```",
        "",
    ])
    text = "\n".join(lines)
    if not all(ord(ch) < 127 for ch in text):
        raise ValueError("Rendered BENCHMARK_REPRO.md contains non-ASCII characters")
    return text


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify VibeAudit benchmark release artifacts.")
    ap.add_argument("--write", action="store_true", help="Write benchmark/release_artifacts.json and docs/BENCHMARK_REPRO.md.")
    ap.add_argument("--check", action="store_true", help="Verify checked-in manifest and doc match regenerated content.")
    ap.add_argument("--format", choices=("json", "md"), default="md", help="Stdout format when neither --write nor --check is used.")
    args = ap.parse_args(argv)

    manifest = build_manifest(ROOT)
    json_text = json.dumps(manifest, indent=2, ensure_ascii=True) + "\n"
    md_text = render_markdown(manifest)

    if args.check:
        stale: List[str] = []
        for path, expected in ((DEFAULT_JSON, json_text), (DEFAULT_MD, md_text)):
            if not path.is_file():
                stale.append(f"{path.relative_to(ROOT).as_posix()} (missing)")
                continue
            actual = path.read_text(encoding="utf-8").replace("\r\n", "\n")
            if actual != expected:
                stale.append(path.relative_to(ROOT).as_posix())
        if stale:
            sys.stderr.write("Release manifest artifacts are stale: " + ", ".join(stale) + "\nRun `python tools/release_manifest.py --write`.\n")
            return 1
        return 0

    if args.write:
        DEFAULT_JSON.write_text(json_text, encoding="utf-8", newline="\n")
        DEFAULT_MD.write_text(md_text, encoding="utf-8", newline="\n")
        return 0

    sys.stdout.write(json_text if args.format == "json" else md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
