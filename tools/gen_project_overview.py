"""Generate docs/PROJECT_OVERVIEW.md and sync STABILITY.md counts from live repository data.

    python tools/gen_project_overview.py          # rewrite docs/PROJECT_OVERVIEW.md and STABILITY.md counts
    python tools/gen_project_overview.py --check  # exit 1 if either file is out of date
"""
from __future__ import annotations

import ast
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import vibeaudit  # noqa: E402
from vibeaudit import cli, compliance, fix, mcp_server, report  # noqa: E402
from vibeaudit.rules import CATEGORIES, RULES, confidence  # noqa: E402

OVERVIEW = ROOT / "docs" / "PROJECT_OVERVIEW.md"
STABILITY = ROOT / "STABILITY.md"
STABILITY_START = "<!-- stability-counts:start -->"
STABILITY_END = "<!-- stability-counts:end -->"


def _ascii(text: str) -> str:
    return text.encode("ascii", "replace").decode("ascii")


def _first_sentence(path: Path) -> str:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        doc = ast.get_docstring(tree) or ""
    except SyntaxError:
        doc = ""
    if not doc:
        return "Internal helper module."
    flat = " ".join(line.strip() for line in doc.splitlines() if line.strip())
    first = flat.split(". ", 1)[0].rstrip(".")
    if len(first) > 140:
        first = first[:137].rstrip() + "..."
    return _ascii(first.replace("|", "/")) + "."


def _count_stats() -> Dict[str, object]:
    src_files = sorted((ROOT / "src" / "vibeaudit").glob("*.py"))
    src_lines = sum(len(f.read_text(encoding="utf-8", errors="replace").splitlines()) for f in src_files)
    test_files = sorted((ROOT / "tests").glob("test_*.py"))
    tool_files = sorted((ROOT / "tools").glob("*.py"))
    workflows = sorted(
        list((ROOT / ".github" / "workflows").glob("*.yml"))
        + list((ROOT / ".github" / "workflows").glob("*.yaml"))
    )

    static = [r for r in RULES.values() if r.category != "llm-review"]
    stable_all = [r for r in RULES.values() if r.maturity == "stable"]
    stable_static = [r for r in static if not r.preview]
    preview = [r for r in RULES.values() if r.preview]
    severe_preview = [r for r in preview if r.gates_in_preview]
    experimental = [r for r in RULES.values() if r.maturity == "experimental"]
    legacy = [r for r in stable_all if confidence(r.id)["evidence"] == "legacy-evidence"]

    parser = cli.build_parser()
    sub_choices = next((a.choices for a in parser._actions if hasattr(a, "choices") and a.choices), {})
    subcommands = sorted(sub_choices.keys())

    corpus = json.loads((ROOT / "benchmark" / "corpus.json").read_text(encoding="utf-8"))
    corpus_repos = [r for r in corpus.get("repos", []) if not r.get("recall_only")]
    advisories = json.loads((ROOT / "benchmark" / "advisories.json").read_text(encoding="utf-8"))
    recall = json.loads((ROOT / "benchmark" / "recall.json").read_text(encoding="utf-8"))

    return {
        "version": vibeaudit.__version__,
        "src_files": src_files,
        "src_count": len(src_files),
        "src_lines": src_lines,
        "test_count": len(test_files),
        "tool_count": len(tool_files),
        "workflow_count": len(workflows),
        "workflows": [w.name for w in workflows],
        "rules_total": len(RULES),
        "rules_static": len(static),
        "rules_stable_all": len(stable_all),
        "rules_stable_static": len(stable_static),
        "rules_preview": len(preview),
        "rules_severe_preview": len(severe_preview),
        "rules_experimental": len(experimental),
        "rules_legacy": len(legacy),
        "categories_static": len({r.category for r in static}),
        "categories_total": len({r.category for r in RULES.values()}),
        "frameworks": list(compliance.FRAMEWORKS),
        "subcommands": subcommands,
        "fixers": sorted(fix.FIXERS),
        "renderer_count": len(report.RENDERERS),
        "mcp_tools": [t["name"] for t in mcp_server.TOOLS],
        "corpus_count": len(corpus_repos),
        "advisory_count": len(advisories.get("advisories", advisories)) if isinstance(advisories, dict) else len(advisories),
        "recall_count": len(recall.get("locations", [])),
    }


def render_stability_block(stats: Dict[str, object]) -> str:
    stable_all = stats["rules_stable_all"]
    stable_static = stats["rules_stable_static"]
    llm_stable = int(stable_all) - int(stable_static)  # type: ignore[arg-type]
    legacy = stats["rules_legacy"]
    return (
        f"Of the {stable_all} stable rules ({stable_static} static + {llm_stable} optional LLM review rule `AI001`), "
        f"{legacy} are grandfathered without 5 labelled held-out findings at 90% or more."
    )


def update_stability_text(current: str, stats: Dict[str, object]) -> str:
    block = f"{STABILITY_START}\n{render_stability_block(stats)}\n{STABILITY_END}"
    if STABILITY_START in current and STABILITY_END in current:
        a = current.index(STABILITY_START)
        b = current.index(STABILITY_END) + len(STABILITY_END)
        return current[:a] + block + current[b:]
    return re.sub(
        r"Of the \d+ stable rules[^\n]*90% or more\.",
        block,
        current,
        count=1,
    )


def render_overview(stats: Dict[str, object]) -> str:
    src_files: List[Path] = stats["src_files"]  # type: ignore[assignment]
    subcommands: List[str] = stats["subcommands"]  # type: ignore[assignment]
    fixers: List[str] = stats["fixers"]  # type: ignore[assignment]
    frameworks: List[str] = stats["frameworks"]  # type: ignore[assignment]
    mcp_tools: List[str] = stats["mcp_tools"]  # type: ignore[assignment]
    workflows: List[str] = stats["workflows"]  # type: ignore[assignment]

    cat_counts: Counter = Counter(r.category for r in RULES.values())
    mod_rows: List[Tuple[str, int, str]] = [
        (p.name, len(p.read_text(encoding="utf-8", errors="replace").splitlines()), _first_sentence(p))
        for p in src_files
    ]

    lines: List[str] = [
        f"# vibeaudit -- Complete Project & Architecture Reference (`v{stats['version']}`)",
        "",
        "<!-- Generated by `python tools/gen_project_overview.py`; do not edit by hand. -->",
        "",
        "**vibeaudit** is a zero-runtime-dependency (Python 3.11+) security, AI-agent safety, and production-readiness platform written in pure Python. It audits full repositories -- backend APIs, frontend bundles, database migrations and SQL/NoSQL queries, infrastructure manifests, CI workflows, dependency trees, LLM prompts, and MCP tool definitions -- without executing scanned code.",
        "",
        f"This document is automatically generated from the repository source as of **`v{stats['version']}`**.",
        "",
        "---",
        "",
        "## 1. Project Snapshot & Metrics",
        "",
        f"| Dimension | Verified Count / Details (`v{stats['version']}`) |",
        "| --- | --- |",
        f"| Package version | `{stats['version']}` (`src/vibeaudit/__init__.py`) |",
        f"| Core Python codebase | `{stats['src_count']}` modules in `src/vibeaudit/`, `{stats['src_lines']:,}` lines total |",
        "| Runtime dependencies | None (Python 3.11+); optional `vibeaudit[parse]` for tree-sitter (Go, Rust, Java, JavaScript and TypeScript) |",
        (
            f"| Security & quality rules | `{stats['rules_total']}` rules "
            f"(`{stats['rules_stable_static']}` stable static, `{stats['rules_stable_all']}` stable total incl. `AI001`, "
            f"`{stats['rules_preview']}` preview, `{stats['rules_severe_preview']}` severe-gating preview, "
            f"`{stats['rules_experimental']}` experimental, `{stats['rules_legacy']}` legacy-evidence) "
            f"across `{stats['categories_static']}` static categories + `1` LLM review (`AI001`) |"
        ),
        f"| Compliance frameworks | `{len(frameworks)}`: {', '.join(f'`{fw}`' for fw in frameworks)} (`data/compliance_map.json`) |",
        "| Language & stack coverage | Python, JavaScript/TypeScript (React, Next.js, Vue, Svelte, Astro), Go, Java/Kotlin, C#/.NET, Rust, PHP, Ruby/Rails, Dart/Flutter, Swift/iOS/Vapor, Elixir/Phoenix |",
        "| RPC & IaC coverage | tRPC, GraphQL, gRPC; Dockerfile, Docker Compose, Kubernetes, GitHub Actions, Terraform (AWS, GCP, Azure), AWS CloudFormation, Firebase/Supabase rules |",
        "| Package ecosystems | `9`: `PyPI`, `npm`, `Go`, `Maven`, `crates.io`, `NuGet`, `Packagist`, `Pub`, `RubyGems` |",
        f"| CLI subcommands | `{len(subcommands)}`: {', '.join(f'`{c}`' for c in subcommands)} |",
        f"| Deterministic codemods | `{len(fixers)}` auto-fix rules ({', '.join(f'`{f}`' for f in fixers)}) + checked `--apply` with rollback |",
        f"| Report & IDE outputs | `{stats['renderer_count']}` renderer keys (JSON, SARIF 2.1.0, Markdown, HTML, prompt, badge, JUnit, CodeClimate, AI-BOM, text/docx/pdf, compliance), LSP + VS Code/Cursor extension, Studio local web UI, `{len(mcp_tools)}` MCP tools |",
        (
            f"| Test, tools & CI suite | `{stats['test_count']}` test files (`tests/test_*.py`), "
            f"`{stats['tool_count']}` utility scripts (`tools/*.py`), "
            f"`{stats['workflow_count']}` GitHub Actions workflows, "
            f"`{stats['corpus_count']}`-repo precision benchmark + `{stats['advisory_count']}` GHSA advisories + `{stats['recall_count']}` advisory recall locations |"
        ),
        "",
        "---",
        "",
        "## 2. End-to-End Architecture & Scan Pipeline",
        "",
        "```mermaid",
        "flowchart TD",
        '    Root["Target Repository (untrusted input)"] --> Ing["Project Discovery & Guards (files.py, gitdiff.py, config.py, guard.py)"]',
        '    Ing --> Lang["Language Scanners: pyscan, jsscan, goscan, jvm, csharp, rustscan, phpscan, rubyscan, swiftscan, elixirscan, dartscan, polyscan"]',
        '    Ing --> Cross["Cross-Cutting Static: rpcscan, xxescan, secretscan, iacscan, datascan, storagescan, migrations"]',
        '    Ing --> Domain["Domain & AI Scanners: projectscan, aiscan, agentscan, promptscan, qualityscan, relscan, uiscan, contracts, apiscan, accessscan, opsscan, slopscan"]',
        '    Ing --> Supply["Supply Chain & Threat Feed: deps (9 ecosystems + OSV), feed (RSA signed), bundle, updater"]',
        '    Ing --> Ext["Optional External Tools (external.py) & Plugins (plugins.py)"]',
        "",
        '    Lang & Cross & Domain & Supply & Ext --> Fin["Finalize & Prioritize (scanner.py)"]',
        '    Fin --> Pipe["Dedup -> Preview/Severe Gate -> Suppressions -> Baseline -> Feedback Suppression/Demotion"]',
        '    Pipe --> Corr["Attack-Path Correlation & Graph (correlate.py, attackgraph.py, agentmap.py)"]',
        '    Corr --> OptLLM["Optional Redacted LLM Triage/Review or --privacy-report (llm.py)"]',
        '    OptLLM --> Out["Outputs: CLI/HTML/SARIF/JSON/JUnit/Compliance (report.py), Fix (fix.py), Review (review.py), LSP/VS Code (lsp.py), MCP (mcp_server.py), Studio (studio.py)"]',
        '    Root --> Dyn["Dynamic Verification: verify.py, probe.py, exploit.py, runtime.py"]',
        "```",
        "",
        "---",
        "",
        f"## 3. Complete Module Inventory (`src/vibeaudit/` -- {stats['src_count']} Modules)",
        "",
        "| Module | Lines | Purpose |",
        "| --- | --- | --- |",
    ]
    for name, line_count, purpose in mod_rows:
        lines.append(f"| `{name}` | {line_count:,} | {purpose} |")

    lines += [
        "",
        "---",
        "",
        f"## 4. Rule Catalogue Summary (`{stats['rules_total']}` Rules Across `{stats['categories_total']}` Categories)",
        "",
        "| Category | Label | Total | Stable | Preview |",
        "| --- | --- | --- | --- | --- |",
    ]
    for cat, label in CATEGORIES.items():
        if cat not in cat_counts:
            continue
        cat_rules = [r for r in RULES.values() if r.category == cat]
        n_stable = sum(1 for r in cat_rules if not r.preview)
        n_prev = sum(1 for r in cat_rules if r.preview)
        lines.append(f"| `{cat}` | {_ascii(label)} | {len(cat_rules)} | {n_stable} | {n_prev} |")

    lines += [
        "",
        "---",
        "",
        "## 5. Developer, CI/CD & Agent Interfaces",
        "",
        f"- **CLI (`cli.py`)**: {len(subcommands)} subcommands ({', '.join(f'`{c}`' for c in subcommands)}).",
        f"- **MCP Server (`mcp_server.py`)**: {len(mcp_tools)} tools ({', '.join(f'`{t}`' for t in mcp_tools)}).",
        f"- **GitHub Workflows (`.github/workflows/`)**: {len(workflows)} workflows ({', '.join(f'`{w}`' for w in workflows)}).",
        "",
    ]
    return _ascii("\n".join(lines).rstrip() + "\n")


def main() -> int:
    stats = _count_stats()
    overview_text = render_overview(stats)
    stability_current = STABILITY.read_text(encoding="utf-8")
    stability_text = update_stability_text(stability_current, stats)

    if "--check" in sys.argv:
        cur_overview = OVERVIEW.read_text(encoding="utf-8") if OVERVIEW.is_file() else ""
        if cur_overview != overview_text or stability_current != stability_text:
            print(
                "docs/PROJECT_OVERVIEW.md or STABILITY.md is out of date: run python tools/gen_project_overview.py",
                file=sys.stderr,
            )
            return 1
        return 0

    OVERVIEW.write_text(overview_text, encoding="utf-8", newline="\n")
    STABILITY.write_text(stability_text, encoding="utf-8", newline="\n")
    print(f"wrote {OVERVIEW.relative_to(ROOT)} ({stats['src_count']} modules, {stats['rules_total']} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
