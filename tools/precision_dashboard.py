"""Generate offline per-language and per-framework precision dashboards from benchmark data.

Joins current labelled counts in `benchmark/results.json` (`rules[rid].by_repo`) with
exact file paths in `benchmark/labels/*.json` and repository metadata in `benchmark/corpus.json`
to report tuned vs. held-out precision, 95% Wilson confidence intervals, stable vs. all-rule
breakdowns, and noisy rules (<80% precision with >=5 labelled findings) by language and framework.

Usage:
  python tools/precision_dashboard.py --write
  python tools/precision_dashboard.py --check
  python tools/precision_dashboard.py --format json
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vibeaudit.rules import RULES  # noqa: E402

BENCH = ROOT / "benchmark"
DEFAULT_MD = ROOT / "docs" / "PRECISION_DASHBOARD.md"
DEFAULT_JSON = BENCH / "precision_by_language.json"


def wilson_ci(tp: int, n: int, z: float = 1.96) -> Tuple[Optional[float], Optional[float]]:
    """95% Wilson score interval [low, high] on proportion tp/n."""
    if n <= 0:
        return None, None
    p = tp / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def language_of_path(path: str) -> str:
    """Classify a benchmark finding path into its primary language/surface bucket."""
    p = PurePosixPath(path.replace("\\", "/"))
    name = p.name.lower()
    ext = p.suffix.lower()
    if ext == ".py":
        return "Python"
    if ext in (".ts", ".tsx", ".mts", ".cts"):
        return "TypeScript"
    if ext in (".js", ".jsx", ".mjs", ".cjs"):
        return "JavaScript"
    if ext in (".vue", ".svelte"):
        return "Vue/Svelte"
    if ext in (".php", ".phtml") or name.endswith(".blade.php"):
        return "PHP"
    if ext == ".go":
        return "Go"
    if ext == ".rs":
        return "Rust"
    if ext in (".java", ".kt", ".kts"):
        return "Java/Kotlin"
    if ext in (".cs", ".cshtml", ".vb"):
        return "C#"
    if ext in (".rb", ".erb", ".rake"):
        return "Ruby"
    if ext == ".sql":
        return "SQL"
    if ext in (".html", ".htm"):
        return "HTML"
    if (
        "dockerfile" in name
        or ext in (".yml", ".yaml", ".tf", ".hcl", ".json", ".toml", ".ini", ".cfg", ".env", ".example", ".sh")
        or ".github/workflows" in path
    ):
        return "Config/IaC"
    return "Other"


def infer_framework(repo: str, findings: List[dict], corpus_entry: Optional[dict] = None) -> str:
    """Infer a repository's dominant application/platform framework from labelled paths and corpus metadata."""
    paths = " ".join(f.get("file", "") for f in findings).lower()
    reasons = " ".join(f.get("reason", "") for f in findings).lower()
    rules = {f.get("rule", "") for f in findings}
    low_repo = repo.lower()
    blob = f"{low_repo} {paths} {reasons}"

    if "next.config" in paths or "app/api/" in paths or "pages/api/" in paths or "next.js" in reasons or "nextjs" in low_repo:
        return "Next.js"
    if any(k in blob for k in ("laravel", ".blade.php", "artisan")):
        return "Laravel/PHP"
    if ".php" in paths:
        return "PHP"
    if "supabase" in blob or bool(rules & {"AUTH005", "AUTH006"}):
        return "Supabase"
    if ".vue" in paths or ".svelte" in paths or "nuxt" in blob:
        return "Vue/Svelte"
    if "fastapi" in blob:
        return "FastAPI"
    if "django" in blob or "manage.py" in paths or "settings.py" in paths:
        return "Django"
    if "flask" in blob:
        return "Flask"
    if "express" in blob or "hono" in blob or "fastify" in blob or "nestjs" in blob:
        return "Express/Node"
    if ".java" in paths or ".kt" in paths:
        return "Spring/Java"
    if ".cs" in paths or ".cshtml" in paths:
        return "ASP.NET/C#"
    if ".rs" in paths:
        return "Rust Web/CLI"
    if ".go" in paths:
        return "Go Web/CLI"
    if ".rb" in paths:
        return "Ruby/Rails"
    if ".ts" in paths or ".tsx" in paths or ".js" in paths:
        return "JS/TS App"
    if ".py" in paths:
        if (corpus_entry or {}).get("kind") == "llm-app":
            return "Python AI/LLM"
        return "Python App"
    if ".tf" in paths or "dockerfile" in paths or ".github/workflows" in paths or ".yml" in paths or ".yaml" in paths:
        return "Infra/CI"
    return "Other"


def _load_labels(labels_dir: Path) -> Dict[str, List[dict]]:
    out: Dict[str, List[dict]] = {}
    for p in sorted(labels_dir.glob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        out[data.get("repo", p.stem)] = data.get("findings", [])
    return out


def _pick_language(rule_id: str, repo_findings: List[dict], repo_default: str, verdict: str) -> str:
    matching = [f for f in repo_findings if f.get("rule") == rule_id and f.get("verdict") == verdict]
    if not matching:
        matching = [f for f in repo_findings if f.get("rule") == rule_id]
    if not matching:
        return repo_default
    counts = Counter(language_of_path(f.get("file", "")) for f in matching)
    return counts.most_common(1)[0][0]


def _bucket_stats(records: Iterable[Tuple[str, str, int, int]]) -> Dict[str, Any]:
    """Aggregate (rule_id, status_tier, tp, fp) records into precision + noisy-rule metrics."""
    tp_all = fp_all = tp_st = fp_st = 0
    by_rule: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for rid, tier, tp, fp in records:
        tp_all += tp
        fp_all += fp
        by_rule[rid][0] += tp
        by_rule[rid][1] += fp
        if tier == "stable":
            tp_st += tp
            fp_st += fp
    n_all = tp_all + fp_all
    n_st = tp_st + fp_st
    ci_all = wilson_ci(tp_all, n_all)
    ci_st = wilson_ci(tp_st, n_st)
    noisy = []
    for rid, (rtp, rfp) in sorted(by_rule.items()):
        rn = rtp + rfp
        if rn >= 5 and (rtp / rn) < 0.80:
            meta = RULES.get(rid)
            noisy.append({
                "rule": rid,
                "status": "preview" if (meta is None or meta.preview) else "stable",
                "tp": rtp,
                "fp": rfp,
                "n": rn,
                "precision": round(rtp / rn, 4),
            })
    noisy.sort(key=lambda x: (x["precision"], -x["n"], x["rule"]))
    return {
        "all": {
            "tp": tp_all,
            "fp": fp_all,
            "n": n_all,
            "precision": round(tp_all / n_all, 4) if n_all else None,
            "ci_95": list(ci_all) if ci_all[0] is not None else None,
        },
        "stable": {
            "tp": tp_st,
            "fp": fp_st,
            "n": n_st,
            "precision": round(tp_st / n_st, 4) if n_st else None,
            "ci_95": list(ci_st) if ci_st[0] is not None else None,
        },
        "noisy_rules": noisy,
    }


def build_dashboard(bench_dir: Path = BENCH) -> Dict[str, Any]:
    """Build structured precision metrics per language and per framework from benchmark JSONs."""
    results = json.loads((bench_dir / "results.json").read_text(encoding="utf-8"))
    corpus_raw = json.loads((bench_dir / "corpus.json").read_text(encoding="utf-8"))
    corpus = {r["name"]: r for r in corpus_raw.get("repos", []) if isinstance(r, dict) and "name" in r}
    heldout = set(results.get("heldout", []))
    labels = _load_labels(bench_dir / "labels")

    repo_default_lang: Dict[str, str] = {}
    repo_fw: Dict[str, str] = {}
    for repo in set(results.get("repos", {})) | set(labels) | set(corpus):
        rfinds = labels.get(repo, [])
        if rfinds:
            repo_default_lang[repo] = Counter(language_of_path(f.get("file", "")) for f in rfinds).most_common(1)[0][0]
        else:
            repo_default_lang[repo] = "Other"
        repo_fw[repo] = infer_framework(repo, rfinds, corpus.get(repo))

    overall_records: Dict[str, List[Tuple[str, str, int, int]]] = {"tuned": [], "heldout": []}
    lang_records: Dict[str, Dict[str, List[Tuple[str, str, int, int]]]] = defaultdict(lambda: {"tuned": [], "heldout": []})
    fw_records: Dict[str, Dict[str, List[Tuple[str, str, int, int]]]] = defaultdict(lambda: {"tuned": [], "heldout": []})

    for rid, rdata in sorted(results.get("rules", {}).items()):
        meta = RULES.get(rid)
        tier = "preview" if (meta is None or meta.preview) else "stable"
        for repo, counts in sorted((rdata.get("by_repo") or {}).items()):
            tp = int(counts[0]) if len(counts) > 0 else 0
            fp = int(counts[1]) if len(counts) > 1 else 0
            if tp + fp == 0:
                continue
            split = "heldout" if repo in heldout else "tuned"
            rfinds = labels.get(repo, [])
            def_lang = repo_default_lang.get(repo, "Other")
            fw = repo_fw.get(repo, "Other")
            if tp > 0:
                t_lang = _pick_language(rid, rfinds, def_lang, "tp")
                overall_records[split].append((rid, tier, tp, 0))
                lang_records[t_lang][split].append((rid, tier, tp, 0))
                fw_records[fw][split].append((rid, tier, tp, 0))
            if fp > 0:
                f_lang = _pick_language(rid, rfinds, def_lang, "fp")
                overall_records[split].append((rid, tier, 0, fp))
                lang_records[f_lang][split].append((rid, tier, 0, fp))
                fw_records[fw][split].append((rid, tier, 0, fp))

    def _summarize_group(rec_map: Dict[str, Dict[str, List[Tuple[str, str, int, int]]]]) -> Dict[str, Any]:
        rows: Dict[str, Any] = {}
        ordered = sorted(
            rec_map.items(),
            key=lambda kv: (-(sum(x[2] + x[3] for x in kv[1]["heldout"])), -(sum(x[2] + x[3] for x in kv[1]["tuned"])), kv[0]),
        )
        for name, splits in ordered:
            rows[name] = {
                "tuned": _bucket_stats(splits["tuned"]),
                "heldout": _bucket_stats(splits["heldout"]),
            }
        return rows

    return {
        "schema_version": 1,
        "source": "benchmark/results.json + benchmark/labels/*.json + benchmark/corpus.json",
        "repos_total": len(results.get("repos", {})),
        "heldout_repos": len(heldout),
        "overall": {
            "tuned": _bucket_stats(overall_records["tuned"]),
            "heldout": _bucket_stats(overall_records["heldout"]),
        },
        "by_language": _summarize_group(lang_records),
        "by_framework": _summarize_group(fw_records),
    }


def _fmt_cell(stats: dict) -> str:
    n = stats.get("n", 0)
    if not n:
        return "no data"
    pct = f"{100.0 * stats['precision']:.1f}% ({stats['tp']}/{n})"
    ci = stats.get("ci_95")
    if ci:
        return f"{pct} [{100.0 * ci[0]:.1f}-{100.0 * ci[1]:.1f}%]"
    return pct


def _fmt_noisy(noisy: List[dict]) -> str:
    if not noisy:
        return "none"
    return ", ".join(f"{r['rule']} {100.0 * r['precision']:.0f}% ({r['tp']}/{r['n']})" for r in noisy[:3])


def render_markdown(data: Dict[str, Any]) -> str:
    """Render deterministic plain-ASCII Markdown precision dashboard."""
    from vibeaudit.rules import confidence

    stable_all = sum(1 for r in RULES.values() if r.maturity == "stable")
    legacy = sum(1 for r in RULES.values() if confidence(r.id)["evidence"] == "legacy-evidence")
    ov_t = data["overall"]["tuned"]
    ov_h = data["overall"]["heldout"]
    lines = [
        "# Precision Dashboard by Language and Framework",
        "",
        "Generated automatically by `python tools/precision_dashboard.py --write`. Do not edit by hand.",
        "",
        "Joins live labelled finding counts in `benchmark/results.json` with exact file paths in "
        "`benchmark/labels/*.json` and repository metadata in `benchmark/corpus.json`. "
        "Confidence intervals are 95% Wilson intervals; noisy rules list rules with precision < 80% and n >= 5.",
        "",
        f"- Corpus repositories: {data['repos_total']} ({data['heldout_repos']} held out)",
        f"- Tuned overall (all rules): {_fmt_cell(ov_t['all'])} | stable rules: {_fmt_cell(ov_t['stable'])}",
        f"- Held-out overall (all rules): {_fmt_cell(ov_h['all'])} | stable rules: {_fmt_cell(ov_h['stable'])}",
        f"- Release policy note: stable held-out precision applies only to stable rules (do not extrapolate to "
        f"all rules); {legacy} of {stable_all} stable rules currently rely on legacy evidence pending independent "
        "blind revalidation (see STABILITY.md#legacy-evidence).",
        "",
        "## Per-language precision",
        "",
        "| Language | Tuned (all) | Tuned (stable) | Held-out (all) | Held-out (stable) | Held-out noisy (<80%, n>=5) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for lang, entry in data["by_language"].items():
        t, h = entry["tuned"], entry["heldout"]
        lines.append(
            f"| {lang} | {_fmt_cell(t['all'])} | {_fmt_cell(t['stable'])} | "
            f"{_fmt_cell(h['all'])} | {_fmt_cell(h['stable'])} | {_fmt_noisy(h['noisy_rules'])} |"
        )
    lines += [
        "",
        "## Per-framework precision",
        "",
        "| Framework | Tuned (all) | Tuned (stable) | Held-out (all) | Held-out (stable) | Held-out noisy (<80%, n>=5) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for fw, entry in data["by_framework"].items():
        t, h = entry["tuned"], entry["heldout"]
        lines.append(
            f"| {fw} | {_fmt_cell(t['all'])} | {_fmt_cell(t['stable'])} | "
            f"{_fmt_cell(h['all'])} | {_fmt_cell(h['stable'])} | {_fmt_noisy(h['noisy_rules'])} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Generate per-language and per-framework precision dashboards.")
    ap.add_argument("--write", action="store_true", help="Write docs/PRECISION_DASHBOARD.md and benchmark/precision_by_language.json.")
    ap.add_argument("--check", action="store_true", help="Verify generated dashboard files match disk; exit 1 if stale.")
    ap.add_argument("--format", choices=("md", "json"), default="md", help="Output format when printing to stdout.")
    args = ap.parse_args(argv)

    data = build_dashboard()
    md_text = render_markdown(data)
    json_text = json.dumps(data, indent=2) + "\n"

    if args.write:
        DEFAULT_MD.write_text(md_text, encoding="utf-8", newline="\n")
        DEFAULT_JSON.write_text(json_text, encoding="utf-8", newline="\n")
        return 0

    if args.check:
        stale = []
        if not DEFAULT_MD.is_file() or DEFAULT_MD.read_text(encoding="utf-8") != md_text:
            stale.append(str(DEFAULT_MD.relative_to(ROOT)))
        if not DEFAULT_JSON.is_file() or DEFAULT_JSON.read_text(encoding="utf-8") != json_text:
            stale.append(str(DEFAULT_JSON.relative_to(ROOT)))
        if stale:
            sys.stderr.write(
                "Precision dashboard out of date (" + ", ".join(stale) + "): run python tools/precision_dashboard.py --write\n"
            )
            return 1
        return 0

    sys.stdout.write(json_text if args.format == "json" else md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
