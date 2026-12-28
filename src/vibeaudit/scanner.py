"""Run every check over a project and return a cleaned-up, prioritised result."""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import threading
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from . import claims, correlate, coverage, external, feed, files, parallel, parse, plugins, rpcscan, scancache, store, tracing
from .deps import DepScanner
from . import heuristics as H
from .files import Project
from .guard import GUARD
from .jsscan import JsScanner
from .csharp import CsScanner
from .jvm import JvmScanner
from .model import SEVERITY_RANK, TEST_FILE_RULES, Finding, at_least, parse_suppression_meta
from .projectscan import ProjectScanner
from .goscan import GoScanner
from .dartscan import DartScanner
from .elixirscan import ElixirScanner
from .phpscan import PhpScanner
from .rubyscan import RubyScanner
from .rustscan import RustScanner
from .swiftscan import SwiftScanner
from .guardscan import GuardScanner
from .xxescan import XxeScanner
from .polyscan import POLY_SEVERE, POLY_STABLE, PolyScanner, _lang_of as poly_lang
from .pyscan import PyScanner
from .qualityscan import QualityScanner
from .datascan import DataScanner
from .relscan import ReliabilityScanner
from . import agentmap, attackgraph
from .aiscan import AiScanner
from .uiscan import UiScanner
from .contracts import ContractScanner
from .report import Result
from .rules import RULES
from .secretscan import SecretScanner, scan_git_history

FOLLOWED = "(passed in through the call at "

STACK_MARKERS = {
    "flask": "Flask", "fastapi": "FastAPI", "django": "Django", "streamlit": "Streamlit", "gradio": "Gradio",
    "openai": "OpenAI SDK", "anthropic": "Anthropic SDK", "google-genai": "Google GenAI SDK",
    "google-generativeai": "Google GenAI SDK", "langchain": "LangChain", "llama-index": "LlamaIndex",
    "litellm": "LiteLLM", "crewai": "CrewAI", "next": "Next.js", "react": "React", "vue": "Vue",
    "svelte": "Svelte", "@sveltejs/kit": "SvelteKit", "express": "Express", "fastify": "Fastify", "hono": "Hono",
    "@supabase/supabase-js": "Supabase", "supabase": "Supabase", "firebase": "Firebase", "@prisma/client": "Prisma",
    "mongoose": "MongoDB", "drizzle-orm": "Drizzle", "stripe": "Stripe", "ai": "Vercel AI SDK",
    "@anthropic-ai/sdk": "Anthropic SDK", "@google/generative-ai": "Google GenAI SDK", "@google/genai": "Google GenAI SDK",
    "@langchain/core": "LangChain", "@modelcontextprotocol/sdk": "MCP",
    "@clerk/nextjs": "Clerk", "@clerk/clerk-react": "Clerk", "@clerk/express": "Clerk", "next-auth": "Auth.js",
    "@auth/core": "Auth.js", "resend": "Resend", "lovable-tagger": "Lovable",
}


@dataclass
class Options:
    offline: bool = False
    excludes: List[str] = field(default_factory=list)
    disabled: Set[str] = field(default_factory=set)
    min_severity: str = "info"
    external: str = "auto"  # auto | none | comma list
    baseline: Optional[str] = None
    max_file_bytes: int = 1_000_000
    llm: Optional[str] = None
    llm_model: Optional[str] = None
    llm_review: bool = False
    llm_max_requests: int = 10
    file_timeout: float = 30.0
    scan_timeout: Optional[float] = None
    auth_helpers: List[str] = field(default_factory=list)
    sanitizers: List[str] = field(default_factory=list)
    public_paths: List[str] = field(default_factory=list)
    changes: Optional[dict] = None  # from gitdiff.changed(): report only findings on changed lines
    feedback: bool = True  # hide findings marked false positive in .vibeaudit/feedback.json
    cache: bool = True  # read and write the user cache (registry, OSV, LLM verdicts) during this scan
    include_preview: bool = False  # count findings of preview rules toward --fail-on and the score
    gate_severe_preview: bool = True  # count severe preview rules (injection, XSS) even without include_preview
    history: bool = False  # scan recent git history commits for high-confidence leaked credentials
    history_commits: int = 200
    verify_secrets: bool = False  # --verify-secrets only (never from a config file): live provider identity calls
    risk_signals: bool = False  # --risk-signals only: publisher, provenance and action-tag lookups (DEP015, DEP016)
    no_config: bool = False
    ignore_lines: Optional[List[str]] = None
    score_model: str = "diminishing-v2"
    jobs: int = 1
    profile: Optional[str] = None
    config_path: Optional[str] = None
    config_disabled: List[str] = field(default_factory=list)
    require_ignore_reason: bool = False
    log: Callable[[str], None] = lambda s: None


def _stack(project: Project) -> List[str]:
    found = []
    names = set(project.all_js_deps())
    for f in project.files:
        if re.search(r"(?:^|/)(?:requirements[\w.-]*\.txt|pyproject\.toml)$", f.rel) and f.text:
            names |= {m.lower() for m in re.findall(r"(?m)^\s*\"?([A-Za-z0-9][A-Za-z0-9._-]*)", f.text)}
        elif f.rel.rsplit("/", 1)[-1] == "go.mod" and f.text:
            if "Go" not in found:
                found.append("Go")
            for mod, lbl in (("github.com/gin-gonic/gin", "Gin"), ("github.com/gofiber/fiber", "Fiber"),
                             ("github.com/go-chi/chi", "Chi"), ("gorm.io/gorm", "GORM")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif (f.rel.rsplit("/", 1)[-1] in ("pom.xml", "build.gradle", "build.gradle.kts") or f.rel.endswith(".versions.toml")) and f.text:
            for mod, lbl in (("spring-boot", "Spring Boot"), ("quarkus", "Quarkus")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif f.rel.lower().endswith(".csproj") and f.text:
            for mod, lbl in (("Microsoft.AspNetCore", "ASP.NET Core"), ("EntityFrameworkCore", "EF Core")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif f.rel.rsplit("/", 1)[-1] == "Cargo.toml" and f.text:
            for mod, lbl in (("actix-web", "Actix"), ("axum", "Axum")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif f.rel.rsplit("/", 1)[-1] == "composer.json" and f.text:
            for mod, lbl in (("laravel/framework", "Laravel"), ("symfony/", "Symfony")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif f.rel.rsplit("/", 1)[-1] == "pubspec.yaml" and f.text:
            if "Dart" not in found:
                found.append("Dart")
            for mod, lbl in (("flutter:", "Flutter"), ("firebase_core", "Firebase"), ("cloud_firestore", "Firebase")):
                if mod in f.text and lbl not in found:
                    found.append(lbl)
        elif f.rel.rsplit("/", 1)[-1] == "Package.swift" and f.text:
            if "Swift" not in found:
                found.append("Swift")
            if "vapor" in f.text.lower() and "Vapor" not in found:
                found.append("Vapor")
        elif f.rel.rsplit("/", 1)[-1] == "mix.exs" and f.text:
            if "Elixir" not in found:
                found.append("Elixir")
            if ":phoenix" in f.text.lower() and "Phoenix" not in found:
                found.append("Phoenix")
    for key, label in STACK_MARKERS.items():
        if key in names and label not in found:
            found.append(label)
    # the AI app builder that produced the project, from the files it leaves behind
    rels = {f.rel for f in project.files}
    for label, hit in (("Bolt", any(r.startswith(".bolt/") for r in rels)),
                       ("Replit", ".replit" in rels or "replit.nix" in rels),
                       ("v0", any(r.lower() == "readme.md" and "v0.dev" in (f.text or "")
                                  for f in project.files for r in (f.rel,)))):
        if hit and label not in found:
            found.append(label)
    return found


def _languages(project: Project) -> Dict[str, str]:
    """Languages seen in the project with their analyzer maturity tier."""
    tiers = (
        ("Python", lambda r, k: k == "py", "stable"),
        ("JavaScript/TypeScript", lambda r, k: k == "js", "stable"),
        ("PHP", lambda r, k: r.endswith((".php", ".blade.php")), "preview (SQLi stable)"),
        ("Go", lambda r, k: r.endswith(".go"), "preview"),
        ("Java/Kotlin", lambda r, k: r.endswith((".java", ".kt")), "preview"),
        ("C#", lambda r, k: r.endswith((".cs", ".cshtml")), "preview"),
        ("Rust", lambda r, k: r.endswith(".rs"), "preview"),
        ("Ruby", lambda r, k: r.endswith((".rb", ".erb")), "preview"),
        ("Dart", lambda r, k: r.endswith(".dart"), "preview"),
        ("Swift", lambda r, k: r.endswith(".swift"), "preview"),
        ("Elixir", lambda r, k: r.endswith((".ex", ".exs", ".heex")), "preview"),
    )
    out: Dict[str, str] = {}
    for label, pred, status in tiers:
        if any(pred(sf.rel.lower(), sf.kind) for sf in project.files):
            out[label] = status
    return out


def suppressed(project: Project, f: Finding, require_reason: bool = False,
               log_list: Optional[List[Dict[str, object]]] = None,
               missing_reason: Optional[List[Dict[str, object]]] = None,
               expired_log: Optional[List[Dict[str, object]]] = None) -> bool:
    sf = project.get(f.file)
    if not sf or not f.line:
        return False
    # parsed once per line: one long line with thousands of findings must not be searched thousands of times
    memo: dict = sf.cache.setdefault("suppress", {})
    for ln in (f.line, f.line - 1):
        if ln not in memo:
            memo[ln] = parse_suppression_meta(sf.line(ln), (sf.line(ln + 1), sf.line(ln - 1)))
        parsed = memo[ln]
        if parsed is None:
            continue
        rules, reason, expires = parsed
        if rules == "*" or (rules and f.rule_id.upper() in rules):
            if expires is not None:
                try:
                    exp_date = dt.date.fromisoformat(expires)
                    is_expired = exp_date < dt.date.today()
                except ValueError:
                    is_expired = True
                if is_expired:
                    if expired_log is not None:
                        expired_log.append({
                            "file": f.file, "line": f.line, "rule_id": f.rule_id,
                            "reason": reason, "expires": expires,
                        })
                    return False
            if require_reason and len(reason) < 4:
                if missing_reason is not None:
                    missing_reason.append({"file": f.file, "line": f.line, "rule_id": f.rule_id})
                return False
            if log_list is not None:
                entry: Dict[str, object] = {"file": f.file, "line": f.line, "rule_id": f.rule_id, "reason": reason}
                if expires is not None:
                    entry["expires"] = expires
                log_list.append(entry)
            return True
    return False


_SCAN_LOCK = threading.RLock()


def scan(root: str, opts: Optional[Options] = None, project: Optional[Project] = None) -> Result:
    """Scan `root` (a project directory or a single file). Without `opts`, the project's own .vibeaudit.toml /
    [tool.vibeaudit] settings apply.

    Safe to call from several threads: scans run one at a time, because the time budget, the custom auth
    helpers and the cache switch are process-wide (scans are CPU-bound, so threads would not speed them up).

    `project` lets a long-lived caller (`vibeaudit watch`, the language server) reuse files it already read and
    parsed: pass the same Project again after `Project.refresh()`."""
    single_target: Optional[Path] = None
    if project is None:
        cand = Path(root)
        if cand.is_file():
            single_target = cand.resolve()
    if opts is None:
        from .config import project_options

        opts = project_options(str(single_target.parent) if single_target is not None else root)
    with _SCAN_LOCK, warnings.catch_warnings():
        # ast.parse() warns about the scanned code (invalid escape sequences); that is not vibeaudit's output
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.filterwarnings("ignore", "invalid escape sequence", DeprecationWarning)  # the same before 3.12
        if opts.cache:
            return _scan(root, opts, project, single_target=single_target)
        from . import store

        previous, store.ENABLED = store.ENABLED, False
        try:  # only this scan skips the cache; a long-lived caller keeps its own setting
            return _scan(root, opts, project, single_target=single_target)
        finally:
            store.ENABLED = previous


def _scan(root: str, opts: Options, project: Optional[Project] = None,
          single_target: Optional[Path] = None) -> Result:
    start = time.time()
    GUARD.reset(opts.file_timeout)
    H.CUSTOM.reset(opts.auth_helpers, opts.sanitizers, opts.public_paths)
    if project is None:
        if single_target is not None:
            project = Project(single_target.parent, opts.excludes, opts.max_file_bytes, single_file=single_target,
                              ignore_file=not opts.no_config, ignore_lines=opts.ignore_lines)
        else:
            project = Project(Path(root), opts.excludes, opts.max_file_bytes, ignore_file=not opts.no_config,
                              ignore_lines=opts.ignore_lines)
    raw: List[Finding] = []
    memo = project.step_memo
    if memo is None:
        emit = raw.append
    else:
        def emit(f: Finding) -> None:
            raw.append(f)
            memo.record(f)

        memo.emit, memo.project, memo.replayed, memo.ran = raw.append, project, 0, 0
        memo.start_scan()
    GUARD.memo = memo
    if memo is None:
        project.disk.clear()  # with a memo, replayed steps do not look at the disk again: keep what they learnt
    files.DISK = project.disk
    try:
        return _scan_project(root, opts, project, raw, emit, start)
    finally:
        GUARD.memo = files.DISK = None


class _Deadline:
    def __init__(self, timeout_s: float):
        self.limit = (time.perf_counter() + timeout_s) if timeout_s > 0 else None
        self.timed_out = False

    def expired(self) -> bool:
        if self.limit is not None and time.perf_counter() >= self.limit:
            self.timed_out = True
            return True
        return False


def _run_external_scanners(
    opts: Options, project: Project, clock: _Deadline, notes: List[str], ran: List[str], raw: List[Finding],
) -> Tuple[Dict[str, List[str]], Dict[str, Dict[str, str]]]:
    ext_configs: Dict[str, List[str]] = {}
    ext_coverage: Dict[str, Dict[str, str]] = {}
    if opts.external == "none" or clock.expired():
        return ext_configs, ext_coverage
    wanted = external.TOOLS if opts.external == "auto" else [t.strip() for t in opts.external.split(",") if t.strip()]
    detected = external.detect_repo_configs(project.root)
    ext_configs = {t: detected[t] for t in wanted if t in detected}
    if ext_configs and not opts.no_config:
        desc = ", ".join(f"{t}: {', '.join(paths)}" for t, paths in sorted(ext_configs.items()))
        msg = f"Repo-local external scanner config(s) detected ({desc}); they may suppress external findings (use --no-config to isolate untrusted repos)."
        notes.append(msg)
        opts.log(f"warning: {msg}")
    for tool in wanted:
        if clock.expired():
            break
        if tool not in external.TOOLS:
            notes.append(f"Unknown external tool {tool!r} ignored.")
            continue
        if opts.offline and tool in external.NEEDS_NETWORK:
            continue
        if not external.available(tool):
            if opts.external != "auto":
                notes.append(f"{tool} is not installed; skipped.")
            continue
        opts.log(f"running {tool} ...")
        external.LAST_ISOLATION.pop(tool, None)
        res = (GUARD.run("<project>", tool, external.run_tool, tool, project.root, True)
               if opts.no_config else GUARD.run("<project>", tool, external.run_tool, tool, project.root))
        if res is None:
            notes.append(f"{tool} failed to run or produced no readable output.")
            ext_coverage[tool] = {"status": "failed", "isolation": "none", "detail": "failed to run or produced no readable output"}
            continue
        iso = external.LAST_ISOLATION.get(tool) or {"isolation": "full" if opts.no_config else "none", "detail": ""}
        ext_coverage[tool] = {
            "status": "partial" if iso["isolation"] == "partial" else "complete",
            "isolation": iso["isolation"],
            "detail": iso.get("detail", ""),
        }
        if iso["isolation"] == "partial":
            msg = f"{tool} isolation under --no-config is partial ({iso.get('detail') or 'repo ignore files may apply'})."
            notes.append(msg)
            opts.log(f"warning: {msg}")
        ran.append(tool)
        raw.extend(res)
    return ext_configs, ext_coverage


def _unpack_call_stats(raw: object) -> Dict[str, int]:
    if not isinstance(raw, dict):
        return {"resolved": 0, "unresolved": 0}
    return {"resolved": int(raw.get("resolved", 0) or 0), "unresolved": int(raw.get("unresolved", 0) or 0)}


def _unpack_cached_meta(cache_info: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    raw_an = cache_info.get("analyzers")
    analyzers = list(raw_an) if isinstance(raw_an, list) else []
    return analyzers, _unpack_call_stats(cache_info.get("call_stats"))


def _run_sequential_scanners(
    project: Project, clock: _Deadline, raw: List[Finding], emit: Callable[[Finding], None],
) -> Tuple[list, List[Dict[str, Any]], Dict[str, int]]:
    project.preload()
    js_routes, py_routes, go_routes, poly_routes = [], [], [], []
    all_routes: list = []
    ps_holder: List[ProjectScanner] = []

    def _run_ps() -> None:
        ps = ProjectScanner(project, emit, all_routes)
        ps_holder.append(ps)
        ps.run()

    stages = [
        lambda: js_routes.extend(JsScanner(project, emit).run()),
        lambda: py_routes.extend(PyScanner(project, emit).run() + JvmScanner(project, emit).run()),
        lambda: go_routes.extend(GoScanner(project, emit).run()),
        lambda: go_routes.extend(RustScanner(project, emit).run()),
        lambda: go_routes.extend(CsScanner(project, emit).run()),
        lambda: go_routes.extend(PhpScanner(project, emit).run()),
        lambda: go_routes.extend(RubyScanner(project, emit).run()),
        lambda: go_routes.extend(SwiftScanner(project, emit).run()),
        lambda: go_routes.extend(ElixirScanner(project, emit).run()),
        lambda: DartScanner(project, emit).run(),
        lambda: XxeScanner(project, emit).run(),
        lambda: GuardScanner(project, emit).run(),
        lambda: poly_routes.extend(PolyScanner(project, emit).run()),
        lambda: all_routes.extend(js_routes + py_routes + go_routes + poly_routes + rpcscan.routes(project)),
        lambda: SecretScanner(project, emit).run(),
    ]
    for stage in stages:
        if clock.expired():
            break
        stage()
    if not all_routes and (js_routes or py_routes or go_routes or poly_routes):
        all_routes = js_routes + py_routes + go_routes + poly_routes
    post_route_builtin = [
        _run_ps,
        lambda: QualityScanner(project, emit).run(),
        lambda: DataScanner(project, emit, all_routes).run(),
        lambda: ReliabilityScanner(project, emit, all_routes).run(),
        lambda: AiScanner(project, emit, all_routes).run(),
        lambda: GUARD.run("<project>", "agent chains", agentmap.run, project, emit),
        lambda: UiScanner(project, emit).run(),
        lambda: ContractScanner(project, emit, all_routes).run(),
    ]
    for stage in post_route_builtin:
        if clock.expired():
            break
        stage()
    analyzers = sorted(getattr(ps_holder[0], "analyzer_ledger", ()), key=lambda a: str(a.get("analyzer", ""))) if ps_holder else []
    call_stats = _unpack_call_stats(getattr(project, "call_stats", None))
    return all_routes, analyzers, call_stats


def _build_verification_meta(
    cov: Dict[str, Any], res: Result, suppression_log: list, expired_log: list,
    analyzers: List[Dict[str, Any]], call_stats: Dict[str, int],
) -> Dict[str, Any]:
    return {
        "coverage_status": cov["overall_status"], "gating_findings": len(res.gating),
        "non_gating_findings": len(res.findings) - len(res.gating),
        "suppressed_findings": len(suppression_log), "expired_suppressions": len(expired_log),
        "analyzers_active": sorted(k for k, v in cov["scanners"].items() if v.get("status") != "not_applicable"),
        "analyzers_executed": sum(1 for a in analyzers if a.get("status") == "executed"),
        "analyzers_failed": sum(1 for a in analyzers if a.get("status") == "failed"),
        "calls_resolved": int(call_stats.get("resolved", 0) or 0),
        "calls_unresolved": int(call_stats.get("unresolved", 0) or 0),
    }


def _run_code_scanners(
    opts: Options, project: Project, clock: _Deadline, parser_modes: Dict[str, str],
    effective_jobs: int, raw: List[Finding], emit: Callable[[Finding], None], notes: List[str],
) -> Tuple[list, bool, bool, Optional[Dict[str, Any]], Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], Dict[str, int]]:
    has_overlays = bool(getattr(project, "overlays", None))
    single_rel = getattr(project, "single_file", None)
    can_cache = opts.cache and store.ENABLED and project.step_memo is None and clock.limit is None and not has_overlays and single_rel is None
    snap_fp = scancache.project_fingerprint(project, opts, parser_modes) if can_cache else ""
    all_routes: list = []
    cached_hit = False
    parallel_used = False
    parallel_fallback: Optional[Dict[str, Any]] = None
    save_info: Dict[str, Any] = {"written": False, "write_ms": 0.0, "snapshot_bytes": 0, "cached_findings": 0}
    analyzers: List[Dict[str, Any]] = []
    call_stats: Dict[str, int] = {"resolved": 0, "unresolved": 0}
    loaded, cache_info = (
        scancache.load_snapshot_info(project, snap_fp) if can_cache
        else (None, {"hit": False, "reason": "disabled", "read_ms": 0.0, "snapshot_bytes": 0, "cached_findings": 0})
    )
    if loaded is not None:
        cached_hit = True
        c_raw, c_routes = loaded
        raw.extend(c_raw)
        all_routes.extend(c_routes)
        analyzers, call_stats = _unpack_cached_meta(cache_info)
        return all_routes, True, False, None, cache_info, save_info, analyzers, call_stats

    if effective_jobs > 1 and len(project.files) >= parallel.PARALLEL_MIN_FILES and project.step_memo is None and clock.limit is None and not has_overlays:
        par_out = parallel.run_parallel(project, opts, effective_jobs)
        if par_out.ok:
            raw.extend(par_out.findings)
            all_routes.extend(par_out.routes)
            project.disk.update(par_out.disk)
            GUARD.skipped.extend(par_out.skipped)
            GUARD.internal_errors.extend(par_out.internal_errors)
            for rel in par_out.generated:
                if (gen := project.get(rel)) is not None:
                    gen.skip_reason = "generated_bundle"
            analyzers = list(par_out.analyzers)
            call_stats = _unpack_call_stats(par_out.call_stats)
            parallel_used = True
        elif par_out.error:
            opts.log(f"warning: {par_out.error}")
            notes.append(par_out.error)
            parallel_fallback = {"reason": par_out.fallback_reason, "task": par_out.failed_task, "error": par_out.error}

    if not parallel_used:
        all_routes, analyzers, call_stats = _run_sequential_scanners(project, clock, raw, emit)
    if can_cache and not clock.timed_out and not GUARD.skipped and not GUARD.internal_errors:
        save_info = scancache.save_snapshot_info(
            project, snap_fp, list(raw), list(all_routes), analyzers=analyzers, call_stats=call_stats
        )
    return all_routes, cached_hit, parallel_used, parallel_fallback, cache_info, save_info, analyzers, call_stats


def _apply_feedback_and_notes(
    opts: Options, project: Project, findings: List[Finding], notes: List[str],
    suppression_log: List[Dict[str, object]], missing_reason_log: List[Dict[str, object]],
    expired_log: List[Dict[str, object]], all_routes: list, history_info: Any, scan_timed_out: bool,
) -> Tuple[int, Dict[str, Dict[str, object]]]:
    if missing_reason_log:
        notes.append(
            f"{len(missing_reason_log)} inline ignore comment(s) without a reason were not applied "
            "(--require-ignore-reason: add `-- reason`)."
        )
    if expired_log:
        notes.append(
            f"{len(expired_log)} inline suppression(s) have expired and were not applied (see meta.expired_suppressions)."
        )
    hidden = 0
    demoted: Dict[str, Dict[str, object]] = {}
    if opts.feedback:
        from .feedback import apply_memory, false_positives, noisy_rules

        reviewed = false_positives(project.root)
        if reviewed:
            kept_critical = sum(1 for f in findings if f.fingerprint in reviewed and f.severity == "critical")
            before = len(findings)
            findings[:] = [f for f in findings if f.fingerprint not in reviewed or f.severity == "critical"]
            hidden = before - len(findings)
            if hidden:
                notes.append(f"{hidden} findings marked as false positives or accepted in .vibeaudit/feedback.json are hidden.")
            if kept_critical:
                notes.append(f"{kept_critical} critical findings are marked in .vibeaudit/feedback.json but still reported: "
                             "feedback cannot hide critical findings.")
        if (remembered := apply_memory(findings, project.root.resolve().name)):
            notes.append(f"{remembered} findings look like ones you marked false positive in other repositories; "
                         "they are kept, at low confidence, with the reason.")
        for rule, (fp, total, rate) in sorted((noisy_rules(project.root) or {}).items()):
            applied = False
            for f in findings:
                if f.rule_id == rule and not f.preview and f.severity != "critical":
                    f.preview, f.gates_in_preview = True, False
                    applied = True
            if applied:
                demoted[rule] = {"false_positive": fp, "total": total, "rate": round(rate, 3)}
                notes.append(
                    f"{rule} was demoted to preview for this repository ({fp} of {total} reviewed findings, "
                    f"{rate:.0%}, were marked false positive in .vibeaudit/feedback.json)."
                )
    if (generated := sum(1 for sf in project.files if sf.skip_reason == "generated_bundle")):
        notes.append(f"{generated} generated, minified or vendored files were checked for secrets only.")
    if GUARD.skipped:
        notes.append(f"{len(GUARD.skipped)} file checks were skipped (time budget or nesting); see meta.skipped.")
    if GUARD.internal_errors:
        notes.append(f"{len(GUARD.internal_errors)} internal errors; results may be incomplete. Please report them.")
    if scan_timed_out:
        notes.append(f"Scan timed out after {opts.scan_timeout}s (--scan-timeout); remaining analyzers were skipped.")
    if len(project.files) == 0:
        notes.append("No files were scanned (directory is empty or all files were excluded).")
    excluded = getattr(project, "excluded_count", 0)
    if excluded or opts.config_disabled or suppression_log:
        notes.append(f"Config: excluded {excluded} files, disabled {len(opts.config_disabled)} rules, "
                     f"{len(suppression_log)} inline suppressions (--no-config shows what the project config hides).")
    if opts.config_disabled:
        dis_list = sorted(opts.config_disabled)
        notes.append(
            f"Project config disables {len(dis_list)} rule(s)/category(ies): {', '.join(dis_list)} "
            "(use --no-config to audit untrusted code)."
        )
    if history_info and history_info.get("timeline"):
        current_pairs = {(f.file, f.rule_id) for f in findings if "git history" not in f.message}
        for entry in history_info["timeline"]:
            if (entry["file"], entry["rule_id"]) in current_pairs:
                entry["current_exposure"] = True
    return hidden, demoted


def _append_history_notes(history_info: Dict[str, Any], meta: Dict[str, Any], notes: List[str]) -> None:
    meta["history"] = history_info
    meta["history_commits_scanned"] = history_info.get("commits_scanned", 0)
    h_status = history_info.get("status", "complete")
    msgs = {
        "truncated_commits": f"Git history scan stopped after {history_info['commits_scanned']} commits (--history-commits limit); older history was not checked.",
        "truncated_size": "Git history scan stopped at the 20 MB patch stream limit; remaining commits were not checked.",
        "timeout": "Git history scan timed out before reaching older commits.",
        "git_error": "Git history scan failed; commit history was not checked.",
        "not_git": "Git history scan skipped: target directory has no .git repository.",
    }
    if h_status in msgs:
        notes.append(msgs[h_status])


def _scan_project(root: str, opts: Options, project: Project, raw: List[Finding], emit: Callable[[Finding], None],
                  start: float) -> Result:
    notes: List[str] = []
    GUARD.scale_to(len(project.files))
    clock = _Deadline(opts.scan_timeout or 0.0)
    parser_modes = parse.mode()
    effective_jobs = parallel.resolve_jobs(opts.jobs)
    single_rel = getattr(project, "single_file", None)

    all_routes, cached_hit, parallel_used, parallel_fallback, cache_info, save_info, analyzers, call_stats = _run_code_scanners(
        opts, project, clock, parser_modes, effective_jobs, raw, emit, notes,
    )
    code_checked = not clock.timed_out
    history_info = (GUARD.run("<project>", "git history secrets", scan_git_history, project.root, emit, opts.history_commits)
                    if opts.history and not clock.expired() else None)
    if not clock.expired():
        plugins.run(project, all_routes, emit)
    if not clock.expired():
        deps = DepScanner(project, emit, opts.offline, opts.risk_signals)
        GUARD.run("<project>", "dependency checks", deps.run)
        notes += deps.notes

    ran: List[str] = []
    ext_configs, ext_coverage = _run_external_scanners(opts, project, clock, notes, ran, raw)

    suppression_log: List[Dict[str, object]] = []
    missing_reason_log: List[Dict[str, object]] = []
    expired_log: List[Dict[str, object]] = []
    findings = finalize(project, raw, opts, suppression_log=suppression_log,
                        missing_reason_log=missing_reason_log, expired_log=expired_log)
    if opts.verify_secrets and not opts.offline and not clock.expired():
        from . import secretverify

        GUARD.run("<project>", "secret verification", secretverify.run, project, findings, notes, opts.log)
    findings += finalize(project, claims.findings(project, findings), opts, suppression_log=suppression_log,
                         missing_reason_log=missing_reason_log, expired_log=expired_log)
    prioritise(findings, all_routes)
    if opts.changes is not None:
        from .gitdiff import keep

        findings = [f for f in findings if keep(opts.changes, f.file, f.line)]
    if single_rel is not None:
        findings = [f for f in findings if f.file == single_rel]
    hidden, demoted = _apply_feedback_and_notes(
        opts, project, findings, notes, suppression_log, missing_reason_log, expired_log, all_routes, history_info, clock.timed_out,
    )
    if opts.llm and not clock.expired():
        from . import llm

        try:
            provider = llm.Provider(opts.llm, opts.llm_model)
            llm.triage(project, findings, provider, opts.llm_max_requests, notes.append)
            if opts.llm_review and not clock.expired():
                extra = llm.review(project, findings, _risky_files(project, findings, all_routes), provider, opts.llm_max_requests, notes.append)
                findings = finalize(project, findings + extra, opts, already=True)
            notes.append(f"LLM ({provider.name}/{provider.model}) used {provider.requests} requests.")
        except llm.LLMError as e:
            notes.append(f"LLM checks skipped: {e}")

    stack = _stack(project)
    if "Clerk" in stack:
        mw = next((f for f in project.files if re.search(r"(?:^|/)(?:src/)?middleware\.[jt]s$", f.rel)), None)
        if mw is not None and "clerkMiddleware" in (mw.text or "") and not re.search(r"\bprotect\s*\(", mw.text or ""):
            notes.append(f"{mw.rel} uses clerkMiddleware() without protect(): Clerk protects no route by default, so "
                         "every page and API route is public unless it checks auth() itself.")
    cov = coverage.build(project, opts, GUARD.skipped, GUARD.internal_errors, parser_modes, history_info,
                         scan_timed_out=clock.timed_out, external_status=ext_coverage, routes=all_routes,
                         code_checked=code_checked, analyzers=analyzers, call_stats=call_stats)
    scan_cache_meta: Dict[str, Any] = {
        "hit": cached_hit, "reason": cache_info["reason"], "jobs": effective_jobs, "parallel_used": parallel_used,
        "read_ms": cache_info["read_ms"], "write_ms": save_info["write_ms"],
        "snapshot_bytes": cache_info["snapshot_bytes"] if cached_hit else save_info["snapshot_bytes"],
        "cached_findings": cache_info["cached_findings"] if cached_hit else save_info["cached_findings"],
    }
    if parallel_fallback is not None:
        scan_cache_meta["parallel_fallback"] = parallel_fallback
    meta = {
        "files_scanned": len(project.files), "duration_seconds": round(time.time() - start, 2),
        **({"single_file": single_rel} if single_rel is not None else {}),
        **({"profile": opts.profile} if opts.profile else {}),
        "score_model": opts.score_model, "scan_cache": scan_cache_meta, "stack": stack,
        "languages": (langs := _languages(project)), "parser_modes": parser_modes,
        "parser_warnings": (parser_warnings := parse.fallback_warnings(parser_modes, langs.keys())),
        "external_tools": ran, "offline": opts.offline, "notes": notes,
        "routes_found": len(all_routes), "git": project.is_git,
        "skipped": list(GUARD.skipped), "internal_errors": list(GUARD.internal_errors),
        "feedback_hidden": hidden, "feedback_demoted": demoted,
        "excluded_count": getattr(project, "excluded_count", 0),
        **({"suppressions": suppression_log} if suppression_log else {}),
        **({"expired_suppressions": expired_log} if expired_log else {}),
        "include_preview": opts.include_preview, "no_config": bool(opts.no_config),
        "gate_severe_preview": opts.gate_severe_preview, "disabled": sorted(opts.disabled),
        "config_disabled": sorted(opts.config_disabled),
        **({"external_configs_detected": ext_configs} if ext_configs else {}),
        "attack_paths": correlate.attack_paths(findings, all_routes),
        "attack_graph": attackgraph.build(findings, all_routes),
        "ai_risk_profile": correlate.ai_risk_profile(findings),
        "coverage": cov,
        "threat_feed": {**feed.status(), "disabled_rules": sorted(feed.disabled_rules())},
    }
    if parser_warnings:
        fb_langs = ", ".join(w["language"] for w in parser_warnings)
        notes.append(f"Regex parser fallback active for: {fb_langs}. Install tree-sitter grammars via `pip install \"vibeaudit[parse]\"` for full AST indexing precision.")
    if meta["threat_feed"]["disabled_rules"]:
        notes.append("The threat feed's kill switch turned off: " + ", ".join(meta["threat_feed"]["disabled_rules"]) + ".")
    if history_info is not None:
        _append_history_notes(history_info, meta, notes)
    if opts.changes is not None:
        meta["changed_files"] = len(opts.changes)
    res = Result(str(project.root), findings, meta, all_routes)
    meta["verification"] = _build_verification_meta(cov, res, suppression_log, expired_log, analyzers, call_stats)
    if opts.baseline:
        base_info = read_baseline(opts.baseline)
        if base_info is not None and base_info[1] is not None:
            meta["baseline_score"] = base_info[1]
            if res.score is not None:
                meta["score_delta"] = res.score - base_info[1]
    return res


def _risky_files(project: Project, findings: List[Finding], routes) -> List[str]:
    score: Dict[str, int] = {}
    for r in routes:
        score[r.file] = score.get(r.file, 0) + 2 + (3 if r.calls_llm else 0)
    for f in findings:
        score[f.file] = score.get(f.file, 0) + 1
    return [f for f, _ in sorted(score.items(), key=lambda kv: -kv[1]) if project.get(f)][:5]


def read_baseline(path: str) -> "Optional[tuple[Set[str], Optional[int]]]":
    """The fingerprints in a JSON report used as a baseline, and its score (None in reports without one)."""
    data = store.read_json(Path(path), max_bytes=store.MAX_JSON_FILE_BYTES)
    if not isinstance(data, dict):
        return None
    try:
        fingerprints = {f["fingerprint"] for f in data.get("findings", []) if isinstance(f, dict) and "fingerprint" in f}
    except (ValueError, AttributeError, TypeError):
        return None
    raw_summary = data.get("summary")
    summary: Dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}
    score = summary.get("score")
    return fingerprints, (score if isinstance(score, int) and not isinstance(score, bool) else None)


_CWE_FAMILIES: Tuple[frozenset, ...] = (
    frozenset({"CWE-89", "CWE-564"}),
    frozenset({"CWE-79", "CWE-80", "CWE-83"}),
    frozenset({"CWE-77", "CWE-78"}),
    frozenset({"CWE-22", "CWE-23", "CWE-36", "CWE-73"}),
    frozenset({"CWE-918"}),
    frozenset({"CWE-502"}),
    frozenset({"CWE-327", "CWE-328", "CWE-330", "CWE-338"}),
    frozenset({"CWE-798", "CWE-259", "CWE-321"}),
    frozenset({"CWE-639", "CWE-862", "CWE-863"}),
)
_HEURISTIC_LOW_CONF = frozenset({"QA006", "SEC003", "SEC006", "DATA007", "UI016"})


def _cwe_key(raw: str) -> str:
    m = re.search(r"CWE-\d+", (raw or "").upper())
    return m.group(0) if m else ""


def _same_vuln_class(ext: Finding, builtin: Finding) -> bool:
    if ext.rule_id and ext.rule_id == builtin.rule_id:
        return True
    ec, bc = _cwe_key(ext.cwe), _cwe_key(builtin.cwe)
    if ec and bc:
        if ec == bc:
            return True
        return any(ec in fam and bc in fam for fam in _CWE_FAMILIES)
    if ec:
        return False
    # External tool gave no CWE: treat as duplicate only when its text names the same primitive/keyword as the built-in.
    ext_words = set(re.findall(r"[a-z]{3,}", f"{ext.title} {ext.message}".lower()))
    bi_words = set(re.findall(r"[a-z]{3,}", f"{builtin.title} {builtin.message} {builtin.snippet}".lower()))
    if ext_words and (ext_words & bi_words):
        return True
    return bool(ext.category and ext.category == builtin.category and ext.title and ext.title.lower() == builtin.title.lower())


def _calibrate_confidence(f: Finding) -> None:
    if f.rule_id == "BE003" and ("executed from a dynamic string" in f.message or "evaluated from a dynamic string" in f.message):
        f.confidence = "low"
    elif f.rule_id in _HEURISTIC_LOW_CONF and not f.evidence and f.confidence == "high":
        f.confidence = "low"
    elif f.preview and not f.evidence and f.confidence == "high":
        f.confidence = "medium"
    elif f.preview and not f.gates_in_preview and f.confidence == "high":
        f.confidence = "medium"


def finalize(project: Project, raw: List[Finding], opts: Options, already: bool = False,
             suppression_log: Optional[List[Dict[str, object]]] = None,
             missing_reason_log: Optional[List[Dict[str, object]]] = None,
             expired_log: Optional[List[Dict[str, object]]] = None) -> List[Finding]:
    out: List[Finding] = []
    occurrences: dict = {}
    seen = set()
    builtin_at_loc: Dict[Tuple[str, int], List[Finding]] = {}
    baseline: Set[str] = set()
    if opts.baseline:
        got = read_baseline(opts.baseline)
        if got is None:
            opts.log(f"could not read baseline {opts.baseline}")
        else:
            baseline = got[0]
    # a secret in an MCP config is reported once, by the more specific LLM014
    mcp_secrets = {(f.file, f.line) for f in raw if f.rule_id == "LLM014"}
    killed = set(feed.disabled_rules())
    # built-in findings first so that duplicates from external tools are the ones dropped
    for f in sorted(raw, key=lambda x: x.source != "vibeaudit"):
        if f.rule_id.startswith("SEC") and (f.file, f.line) in mcp_secrets:
            continue
        meta = RULES.get(f.rule_id)
        if meta and not already:
            f.title = f.title or meta.title
            f.category = f.category or meta.category
            f.severity = f.severity or meta.severity
            f.why = f.why or meta.why
            f.fix = f.fix or meta.fix
            f.cwe = f.cwe or meta.cwe
            f.asi = f.asi or getattr(meta, "asi", "")
            f.owasp = f.owasp or meta.owasp
        if meta is not None:
            f.preview = meta.preview
            f.gates_in_preview = meta.preview and meta.gates_in_preview
        if f.source == "vibeaudit" and poly_lang(f.file) and not f.rule_id.startswith(("SEC", "DEP")) \
                and (poly_lang(f.file), f.rule_id) not in POLY_STABLE:
            # Go, Java/Kotlin, C#, Rust and PHP stay preview until their held-out precision clears the bar
            # (STABILITY.md); injection and XSS still gate, as for other severe preview rules
            f.preview = True
            f.gates_in_preview = f.rule_id in POLY_SEVERE
        f.severity = f.severity or "medium"
        f.category = f.category or "backend"
        if f.rule_id in opts.disabled or (meta and meta.category in opts.disabled) or f.category in opts.disabled:
            continue
        if f.rule_id in killed:  # the threat feed's kill switch
            continue
        sf = project.get(f.file)
        if sf is not None:
            f.context = sf.context
            if (sf.is_test or sf.is_example) and f.rule_id not in TEST_FILE_RULES and f.source == "vibeaudit":
                continue
        if f.reachable == "unknown":
            if "agent tool" in f.message or "Model output" in f.message or f.rule_id in ("LLM002", "LLM005", "LLM019", "LLM027", "LLM028"):
                f.reachable = "model"
            elif "Request data" in f.message or f.rule_id in ("AUTH001", "AUTH002", "AUTH003", "AUTH009", "AUTH010", "FE001"):
                f.reachable = "external"
        _calibrate_confidence(f)
        if not at_least(f.severity, opts.min_severity) or suppressed(
                project, f, require_reason=opts.require_ignore_reason,
                log_list=suppression_log, missing_reason=missing_reason_log,
                expired_log=expired_log):
            continue
        key = (f.rule_id, f.file, f.line, f.message)
        if key in seen:
            continue
        loc = (f.file, f.line)
        if f.source not in ("vibeaudit", "llm-review", "plugin") and any(
                _same_vuln_class(f, bi) for bi in builtin_at_loc.get(loc, ())):
            continue
        seen.add(key)
        if f.source == "vibeaudit":
            builtin_at_loc.setdefault(loc, []).append(f)
        if not f.fingerprint:
            f.compute_fingerprint()
            # the same rule on two identical lines of one file (two `return True` stubs) must not share a
            # fingerprint, or baselining one would hide the other
            n = occurrences.get(f.fingerprint, 0)
            occurrences[f.fingerprint] = n + 1
            if n:
                f.fingerprint = hashlib.sha256(f"{f.fingerprint}#{n}".encode()).hexdigest()[:32]
        if f.fingerprint in baseline:
            continue
        out.append(f)
    # taint followed through a call (pyscan) replaces the plain finding of the same rule on the same line
    followed = {(f.rule_id, f.file, f.line) for f in out if FOLLOWED in f.message}
    out = [f for f in out if FOLLOWED in f.message or (f.rule_id, f.file, f.line) not in followed]
    # an AUTH008 stub already names the check that always passes; the CTL rules add nothing on that line
    stubs = {(f.file, f.line) for f in out if f.rule_id == "AUTH008"}
    out = [f for f in out if not (f.rule_id.startswith("CTL") and (f.file, f.line) in stubs)]
    out = merge_same_sink(out)
    tracing.add_traces(project, out)
    out.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.file, f.line, f.rule_id, f.message))
    return out


def merge_same_sink(findings: List[Finding]) -> List[Finding]:
    """One finding per rule and sink location: data-flow findings (with evidence) that reach the same sink through
    several callers are merged into the first, which keeps the other flows under evidence["merged"] and the widest
    reachability (external over model over the rest)."""
    first: Dict[tuple, Finding] = {}
    out: List[Finding] = []
    for f in findings:
        snk = f.evidence.get("sink") if isinstance(f.evidence, dict) else None
        if not isinstance(snk, dict):
            out.append(f)
            continue
        key = (f.rule_id, snk.get("file"), snk.get("line"), snk.get("kind"))
        kept = first.get(key)
        if kept is None or kept.evidence is None:
            first[key] = f
            out.append(f)
            continue
        # copied, not changed in place: the scan cache and vibeaudit watch hold the same evidence dicts
        new = f.evidence or {}
        ev = {**kept.evidence, "merged": [*kept.evidence.get("merged", []),
                                          {"source": new.get("source"), "flow": new.get("flow", []),
                                           **({"steps": new["steps"]} if new.get("steps") else {})}]}
        if f.reachable == "external" or (f.reachable == "model" and kept.reachable != "external"):
            kept.reachable = ev["reachability"] = f.reachable
        kept.evidence = ev
    return out


# rules whose finding is itself an open door: a missing auth check, an open database policy, an unsigned webhook
ACCESS_GAPS = {"AUTH001", "AUTH002", "AUTH003", "AUTH004", "AUTH005", "AUTH006", "AUTH007", "FE002"}  # FE002: a key every visitor gets


def prioritise(findings: List[Finding], routes: list) -> None:
    """P0: critical or high, and reachable by anyone (inside a route with no auth check and fed by request data,
    an access-control gap, or a committed critical secret). P1: other critical or high. P2: medium. P3: the rest.
    The list is re-ordered so P0 comes first; the order within a priority does not change."""
    by_file: Dict[str, list] = {}
    for r in routes:
        by_file.setdefault(getattr(r, "file", ""), []).append(r)
    for f in findings:
        severe = f.severity in ("critical", "high")
        before = [r for r in by_file.get(f.file, ()) if getattr(r, "line", 0) <= f.line]
        route = max(before, key=lambda r: r.line) if before else None
        public_route = route is not None and not getattr(route, "has_auth", True)
        if f.confirmed and f.severity in ("critical", "high", "medium"):
            f.priority = "P0"
        elif severe and ((public_route and f.reachable == "external") or f.rule_id in ACCESS_GAPS
                         or (f.severity == "critical" and f.rule_id.startswith("SEC"))):
            f.priority = "P0"
        elif severe:
            f.priority = "P1"
        elif f.severity == "medium":
            f.priority = "P2"
        else:
            f.priority = "P3"
        if f.dependency_reachability == "unreachable" and f.priority != "P3":
            f.priority = f"P{int(f.priority[1]) + 1}"  # lower priority, still reported and still gating
    findings.sort(key=lambda f: f.priority)  # stable: the existing order holds within each priority
