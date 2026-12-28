"""Parallel two-wave multi-core execution for independent static analysis stages."""
from __future__ import annotations

import concurrent.futures
import os
import sys
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import heuristics as H
from . import files, rpcscan, store
from .aiscan import AiScanner
from .contracts import ContractScanner
from .csharp import CsScanner
from .dartscan import DartScanner
from .datascan import DataScanner
from .elixirscan import ElixirScanner
from .files import Project
from .goscan import GoScanner
from .guard import GUARD
from .jsscan import JsScanner
from .jvm import JvmScanner
from .model import Finding, Route
from .phpscan import PhpScanner
from .polyscan import PolyScanner
from .projectscan import ProjectScanner
from .pyscan import PyScanner
from .qualityscan import QualityScanner
from .relscan import ReliabilityScanner
from .rubyscan import RubyScanner
from .rustscan import RustScanner
from .secretscan import SecretScanner
from .swiftscan import SwiftScanner
from .uiscan import UiScanner
from .guardscan import GuardScanner
from .xxescan import XxeScanner
from .goscan import go_views
from .lexer import js_views, py_views

PARALLEL_MIN_FILES = 64
MAX_WORKERS = 4
DEFAULT_WAVE_TIMEOUT = 600.0
# task, findings, routes, skipped steps, internal errors, generated bundles, changed files, disk dependencies, analyzers, call_stats
TaskResult = Tuple[str, List[Finding], List[Route], List[str], List[str], List[str], List[str], Dict[tuple, Any], List[Dict[str, Any]], Dict[str, int]]
WAVE1_TASKS = ("js", "py_jvm", "other_langs", "secrets")
WAVE2_TASKS = ("project", "project_api", "quality_ui", "data_rel_ai_contracts")


def _prime_file_state(project: Project) -> None:
    """Rebuild the per-file state wave-1 scanners leave on each SourceFile (comment/string-blanked views and the
    JS client flag). Wave-2 checks read it; a sequential scan shares one Project so it is always there, but a
    worker builds a fresh Project and would otherwise fall back to raw text or skip the file."""
    js = JsScanner(project, lambda _f: None)
    for sf in project.files:
        text = sf.text
        if text is None:
            continue
        if sf.kind in ("js", "html"):
            sf.cache["views"] = sf.cache["js_views"] = v = js_views(text)
            sf.is_client = js.is_client(sf, v)
        elif sf.kind == "py":
            sf.cache["views"] = sf.cache["py_views"] = py_views(text)
        elif sf.kind == "go":
            sf.cache["views"] = sf.cache["go_views"] = go_views(text)


@dataclass
class ParallelOutcome:
    """Result and diagnostic metadata from attempting multi-process analysis."""

    ok: bool
    findings: List[Finding] = field(default_factory=list)
    routes: List[Route] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    internal_errors: List[str] = field(default_factory=list)
    fallback_reason: Optional[str] = None
    generated: List[str] = field(default_factory=list)  # files read as generated bundles (secrets only)
    disk: Dict[tuple, Any] = field(default_factory=dict)  # value dependencies the workers recorded (files.DISK)
    analyzers: List[Dict[str, Any]] = field(default_factory=list)
    call_stats: Dict[str, int] = field(default_factory=dict)
    failed_task: Optional[str] = None
    error: Optional[str] = None


def resolve_jobs(jobs: int) -> int:
    """Resolve user-supplied `--jobs` (0 -> auto up to 4 workers, else >= 1)."""
    if jobs == 0:
        return min(os.cpu_count() or 1, MAX_WORKERS)
    return max(1, jobs)


def _export_discovered(project: Project) -> Dict[str, Any]:
    """Serialize discovered file metadata so worker processes skip redundant `git ls-files` / `os.walk` calls."""
    return {
        "is_git": project.is_git,
        "tracked": sorted(project.tracked),
        "untracked": sorted(project.untracked),
        "binary": sorted(project.binary),
        "skipped_files": list(project.skipped_files),
        "files": [(sf.rel, sf.secrets_only, sf.signature) for sf in project.files],
    }


def _run_wave_task(
    task_name: str,
    root_str: str,
    worker_opts: Dict[str, Any],
    routes: Optional[List[Route]] = None,
) -> TaskResult:
    """Execute one wave task inside a worker process."""
    warnings.simplefilter("ignore", SyntaxWarning)  # as in scanner.scan: the scanned code's escapes are not ours
    warnings.filterwarnings("ignore", "invalid escape sequence", DeprecationWarning)
    GUARD.reset(float(worker_opts["file_timeout"]))
    H.CUSTOM.reset(
        list(worker_opts["auth_helpers"]),
        list(worker_opts["sanitizers"]),
        list(worker_opts["public_paths"]),
    )
    previous_cache, previous_disk = store.ENABLED, files.DISK
    store.ENABLED = bool(worker_opts["cache"])
    try:
        project = Project(
            Path(root_str),
            list(worker_opts["excludes"]),
            int(worker_opts["max_file_bytes"]),
            prediscovered=worker_opts.get("prediscovered"),
            ignore_file=bool(worker_opts.get("ignore_file", True)),
            ignore_lines=worker_opts.get("ignore_lines"),
        )
        files.DISK = project.disk
        GUARD.scale_to(len(project.files))
        project.preload()
        raw: List[Finding] = []
        emit = raw.append
        found_routes: List[Route] = []
        w_analyzers: List[Dict[str, Any]] = []
        w_call_stats: Dict[str, int] = {}
        if task_name in WAVE2_TASKS:
            GUARD.run("<project>", "file views", _prime_file_state, project)
        if task_name == "js":
            found_routes.extend(JsScanner(project, emit).run())
        elif task_name == "py_jvm":
            found_routes.extend(PyScanner(project, emit).run() + JvmScanner(project, emit).run())
            cs = getattr(project, "call_stats", None)
            if isinstance(cs, dict):
                w_call_stats = {"resolved": int(cs.get("resolved", 0) or 0), "unresolved": int(cs.get("unresolved", 0) or 0)}
        elif task_name == "other_langs":
            found_routes.extend(GoScanner(project, emit).run())
            found_routes.extend(RustScanner(project, emit).run())
            found_routes.extend(CsScanner(project, emit).run())
            found_routes.extend(PhpScanner(project, emit).run())
            found_routes.extend(RubyScanner(project, emit).run())
            found_routes.extend(SwiftScanner(project, emit).run())
            found_routes.extend(ElixirScanner(project, emit).run())
            DartScanner(project, emit).run()
            XxeScanner(project, emit).run()
            GuardScanner(project, emit).run()
            found_routes.extend(PolyScanner(project, emit).run())
            found_routes.extend(rpcscan.routes(project))
        elif task_name == "secrets":
            SecretScanner(project, emit).run()
        elif task_name == "project":
            ps = ProjectScanner(project, emit, routes or [], parts="main")
            ps.run()
            w_analyzers = list(getattr(ps, "analyzer_ledger", ()))
        elif task_name == "project_api":
            ps = ProjectScanner(project, emit, routes or [], parts="api")
            ps.run()
            w_analyzers = list(getattr(ps, "analyzer_ledger", ()))
        elif task_name == "quality_ui":
            QualityScanner(project, emit).run()
            UiScanner(project, emit).run()
        elif task_name == "data_rel_ai_contracts":
            all_routes = routes or []
            DataScanner(project, emit, all_routes).run()
            ReliabilityScanner(project, emit, all_routes).run()
            AiScanner(project, emit, all_routes).run()
            ContractScanner(project, emit, all_routes).run()
        # the secrets task reads every file, so it knows which ones are generated bundles (checked for secrets only)
        generated = [sf.rel for sf in project.files if sf.skip_reason == "generated_bundle"] if task_name == "secrets" else []
        return (task_name, raw, found_routes, list(GUARD.skipped), list(GUARD.internal_errors), generated,
                [sf.rel for sf in project.files if sf.changed], project.disk, w_analyzers, w_call_stats)
    finally:
        files.DISK = previous_disk
        store.ENABLED = previous_cache


def _non_file_main_on_spawn() -> bool:
    """True when running under spawn start method without a real `__main__.__file__`."""
    import multiprocessing

    main_file = getattr(sys.modules.get("__main__"), "__file__", None)
    start_method = multiprocessing.get_start_method(allow_none=True) or (
        "spawn" if sys.platform in ("win32", "darwin") else "fork"
    )
    return start_method == "spawn" and main_file in (None, "<stdin>", "<string>")


def _shutdown_pool(pool: Any, *, force: bool) -> None:
    """Tear down a ProcessPoolExecutor without blocking on hung workers when `force=True`."""
    shutdown = getattr(pool, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown(wait=not force, cancel_futures=force)
        except TypeError:
            shutdown(wait=not force)
    if force:
        procs = getattr(pool, "_processes", None) or {}
        for proc in list(procs.values()):
            try:
                if proc.is_alive():
                    proc.terminate()
            except (OSError, AttributeError):
                continue


def _merge_wave1_results(
    wave1_results: Dict[str, TaskResult], generated: List[str], changed: Set[str],
    disk: Dict[tuple, Any], raw: List[Finding], all_routes: List[Route],
    skipped: List[str], internal_errors: List[str], call_stats: Dict[str, int],
) -> None:
    for name in WAVE1_TASKS:
        _t, w_raw, w_routes, w_skip, w_err, w_gen, w_changed, w_disk, _w_an, w_cs = wave1_results[name]
        generated.extend(w_gen)
        changed.update(w_changed)
        disk.update(w_disk)
        raw.extend(w_raw)
        all_routes.extend(w_routes)
        skipped.extend(w_skip)
        internal_errors.extend(w_err)
        call_stats["resolved"] += int(w_cs.get("resolved", 0) or 0)
        call_stats["unresolved"] += int(w_cs.get("unresolved", 0) or 0)


def _merge_wave2_results(
    wave2_results: Dict[str, TaskResult], changed: Set[str], disk: Dict[tuple, Any],
    raw: List[Finding], skipped: List[str], internal_errors: List[str],
    analyzers: List[Dict[str, Any]],
) -> None:
    for name in WAVE2_TASKS:
        _t, w_raw, _w_routes, w_skip, w_err, _w_gen, w_changed, w_disk, w_an, _w_cs = wave2_results[name]
        changed.update(w_changed)
        disk.update(w_disk)
        raw.extend(w_raw)
        skipped.extend(w_skip)
        internal_errors.extend(w_err)
        analyzers.extend(w_an)
    analyzers.sort(key=lambda a: str(a.get("analyzer", "")))


def run_parallel(
    project: Project,
    opts: Any,
    jobs: int,
) -> ParallelOutcome:
    """Run built-in Wave 1 and Wave 2 analyzers in parallel across up to 4 processes.

    When worker execution or pool creation fails, discards any partial parallel results and returns
    `ParallelOutcome(ok=False, ...)` with diagnostics so callers fall back cleanly to sequential mode.
    """
    if _non_file_main_on_spawn():
        return ParallelOutcome(ok=False, fallback_reason="non_file_main")
    worker_opts: Dict[str, Any] = {
        "excludes": list(opts.excludes),
        "ignore_file": not opts.no_config,
        "ignore_lines": list(opts.ignore_lines) if getattr(opts, "ignore_lines", None) is not None else None,
        "max_file_bytes": int(opts.max_file_bytes),
        "file_timeout": float(opts.file_timeout),
        "auth_helpers": list(opts.auth_helpers),
        "sanitizers": list(opts.sanitizers),
        "public_paths": list(opts.public_paths),
        "cache": bool(opts.cache and store.ENABLED),
        "prediscovered": _export_discovered(project),
    }
    scan_timeout = getattr(opts, "scan_timeout", None)
    wave_timeout = max(1.0, float(scan_timeout)) if scan_timeout is not None else DEFAULT_WAVE_TIMEOUT
    root_str = str(project.root)
    workers = min(max(1, jobs), MAX_WORKERS)
    raw: List[Finding] = []
    all_routes: List[Route] = []
    skipped: List[str] = []
    generated: List[str] = []
    internal_errors: List[str] = []
    changed: set = set()  # files a worker read in another version than the one discovered
    disk: Dict[tuple, Any] = {}
    analyzers: List[Dict[str, Any]] = []
    call_stats: Dict[str, int] = {"resolved": 0, "unresolved": 0}

    def _collect_wave(
        futs: Dict[str, concurrent.futures.Future],
    ) -> Tuple[Optional[Dict[str, TaskResult]], Optional[Tuple[str, Exception]]]:
        results: Dict[str, TaskResult] = {}
        deadline = time.monotonic() + wave_timeout
        for name, fut in futs.items():
            try:
                results[name] = fut.result(timeout=max(0.05, deadline - time.monotonic()))
            except Exception as exc:
                for pending in futs.values():
                    pending.cancel()
                return None, (name, exc)
            except KeyboardInterrupt:
                for pending in futs.values():  # Ctrl+C: do not start the tasks still waiting
                    pending.cancel()
                raise
        return results, None

    pool: Any = None
    force_stop = False
    try:
        pool = concurrent.futures.ProcessPoolExecutor(max_workers=workers)
        wave1_futs = {
            name: pool.submit(_run_wave_task, name, root_str, worker_opts, None)
            for name in WAVE1_TASKS
        }
        wave1_results, wave1_err = _collect_wave(wave1_futs)
        if wave1_err is not None or wave1_results is None:
            force_stop = True
            task_name, exc = wave1_err or ("wave1", RuntimeError("unknown wave 1 failure"))
            return ParallelOutcome(
                ok=False,
                fallback_reason="worker_error",
                failed_task=task_name,
                error=f"parallel worker task {task_name!r} failed ({type(exc).__name__}: {str(exc)[:300]}); fell back to sequential execution",
            )
        _merge_wave1_results(wave1_results, generated, changed, disk, raw, all_routes, skipped, internal_errors, call_stats)

        wave2_futs = {
            name: pool.submit(_run_wave_task, name, root_str, worker_opts, all_routes)
            for name in WAVE2_TASKS
        }
        wave2_results, wave2_err = _collect_wave(wave2_futs)
        if wave2_err is not None or wave2_results is None:
            force_stop = True
            task_name, exc = wave2_err or ("wave2", RuntimeError("unknown wave 2 failure"))
            return ParallelOutcome(
                ok=False,
                fallback_reason="worker_error",
                failed_task=task_name,
                error=f"parallel worker task {task_name!r} failed ({type(exc).__name__}: {str(exc)[:300]}); fell back to sequential execution",
            )
        _merge_wave2_results(wave2_results, changed, disk, raw, skipped, internal_errors, analyzers)
    except BaseException as exc:
        force_stop = True
        if isinstance(exc, KeyboardInterrupt):
            raise
        return ParallelOutcome(
            ok=False,
            fallback_reason="pool_error",
            error=f"parallel worker pool failed ({type(exc).__name__}: {str(exc)[:300]}); fell back to sequential execution",
        )
    finally:
        if pool is not None:
            _shutdown_pool(pool, force=force_stop)
    if changed:
        # each worker reads the files itself, so some may have seen the old text and some the new one; one process
        # reads every file once
        return ParallelOutcome(
            ok=False,
            fallback_reason="files_changed",
            error=f"{len(changed)} files changed during the parallel scan ({', '.join(sorted(changed)[:3])}); "
                  "scanned again in one process",
        )
    return ParallelOutcome(
        ok=True,
        disk=disk,
        generated=generated,
        findings=raw,
        routes=all_routes,
        skipped=skipped,
        internal_errors=internal_errors,
        analyzers=analyzers,
        call_stats=call_stats,
    )
