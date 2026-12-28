"""Formal machine-readable scan coverage reporting across language, domain, and history analyzers."""
from __future__ import annotations

import ast
import math
import os
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from .files import Project, SourceFile
from .store import loads_json, loads_toml

LANG_EXTS: Dict[str, Tuple[str, ...]] = {
    "python": (".py",),
    "javascript": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".html", ".htm"),
    "go": (".go",),
    "jvm": (".java", ".kt", ".kts"),
    "csharp": (".cs", ".cshtml", ".razor"),
    "rust": (".rs",),
    "php": (".php", ".phtml"),
    "ruby": (".rb", ".erb"),
    "swift": (".swift",),
    "elixir": (".ex", ".exs", ".heex"),
    "dart": (".dart",),
}

GUARD_LANG_MAP = {
    "Python analysis": "python",
    "Python taint": "python",
    "JavaScript lexing": "javascript",
    "function index": "javascript",
    "data flow": "javascript",
    "JavaScript checks": "javascript",
    "Go analysis": "go",
    "JVM analysis": "jvm",
    "C# analysis": "csharp",
    "Rust analysis": "rust",
    "PHP analysis": "php",
    "Ruby analysis": "ruby",
    "Swift analysis": "swift",
    "Elixir analysis": "elixir",
    "Dart analysis": "dart",
    "secret scan": "secrets",
    "git history secrets": "git_history",
    "dependency checks": "deps",
}


def _ext(rel: str) -> str:
    return os.path.splitext(rel.lower())[1]


def _parser_for(bucket: str, parser_mode: Dict[str, str]) -> str:
    if bucket == "python":
        return "ast"
    if bucket == "go":
        return parser_mode.get("go", "regex")
    if bucket == "jvm":
        return parser_mode.get("java", "regex")
    if bucket == "rust":
        return parser_mode.get("rust", "regex")
    if bucket == "javascript":
        js_modes = {parser_mode.get(k, "regex") for k in ("js", "ts", "tsx")}
        return "lexer+tree-sitter" if "tree-sitter" in js_modes else "lexer"
    if bucket in ("csharp", "php", "ruby", "swift", "elixir", "dart"):
        return "lexer"
    if bucket == "git_history":
        return "git-log-stream"
    return "rules"


def _bucket_matches(sf: SourceFile, exts: Tuple[str, ...]) -> bool:
    return _ext(sf.rel) in exts


NOT_SOURCE = ("binary", "generated_bundle")

# source languages with no analyzer here: such files are only checked for secrets, so they are unknown surface
NO_ANALYZER_EXTS = frozenset((
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm", ".scala", ".sc", ".groovy", ".clj", ".cljs",
    ".lua", ".pl", ".pm", ".r", ".jl", ".hs", ".erl", ".hrl", ".fs", ".fsx", ".vb", ".ml", ".zig", ".nim", ".cr",
    ".f90", ".cob", ".pas", ".sol", ".ps1", ".sh", ".bash", ".zsh"))
UNKNOWN_LISTED = 200  # the list is capped, the count is not


SOURCE_EXTS = frozenset(e for exts in LANG_EXTS.values() for e in exts) | NO_ANALYZER_EXTS


def _bad_manifest(sf: SourceFile) -> bool:
    """A package.json or pyproject.toml nobody can read: its dependencies and settings go unchecked."""
    name = sf.rel.rsplit("/", 1)[-1]
    if name not in ("package.json", "pyproject.toml") or sf.text is None or sf.is_test:
        return False
    try:
        (loads_json if name == "package.json" else loads_toml)(sf.text)
    except ValueError:
        return True
    return False


def unknown_surface(project: Project, timed_out: bool = False, guard_skipped: Any = ()) -> Dict[str, Any]:
    """Files the scanner could not read, parse or understand, or whose checks ran out of their time budget:
    counted and listed, never skipped silently."""
    files = _unknown_files(project, timed_out, guard_skipped)
    return {"count": len(files), "files": files[:UNKNOWN_LISTED]}


def _unknown_files(project: Project, timed_out: bool, guard_skipped: Any) -> List[Dict[str, str]]:
    over_budget = set()
    for entry in guard_skipped:
        rel, _sep, rest = str(entry).partition(": ")
        if "took longer than" in rest:
            over_budget.add(rel)
    files: List[Dict[str, str]] = []
    for sf in project.files:
        reason = "timed_out" if sf.rel in over_budget else ""
        if reason:
            pass
        elif sf.skip_reason in ("size_limit", "read_error", "symlink_escape"):
            reason = sf.skip_reason
        elif sf.skip_reason == "binary" and _ext(sf.rel) in SOURCE_EXTS:
            reason = "binary_content"  # a NUL byte in a .js file: the runtime still runs it
        elif _ext(sf.rel) in NO_ANALYZER_EXTS:
            reason = "no_analyzer"
        elif sf.kind == "py" and sf.text is not None and not sf.secrets_only:
            if "ast" not in sf.cache and "unparsed" not in sf.cache and not timed_out:
                try:  # the Python pass did not run on this scan (a cached result): parse here
                    sf.cache["ast"] = ast.parse(sf.text, filename=sf.rel)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    sf.cache["unparsed"] = True
            if sf.cache.get("unparsed"):
                reason = "parse_error"
        elif _bad_manifest(sf):
            reason = "parse_error"
        if reason:
            files.append({"file": sf.rel, "reason": reason})
    for item in project.skipped_files:  # a folder or a file discovery was not allowed to read
        if item.get("reason") == "read_error":
            files.append({"file": item["file"], "reason": "read_error"})
    return files


def summarize(project: Project, unknown: List[Dict[str, str]], guard_entries: List[Any], routes: List[Any],
              reasons: List[str], code_checked: bool) -> Dict[str, Any]:
    """How much of the project this scan looked at, in the numbers every report shows. `code_checked` is False when
    the scan's time limit cut the code checks short: then no file was fully analyzed."""
    source = [sf for sf in project.files if _ext(sf.rel) in SOURCE_EXTS and sf.skip_reason != "generated_bundle"]
    why = Counter(u["reason"] for u in unknown)
    stopped = {rel for rel, _step in map(_parse_guard, guard_entries)}
    missed = {u["file"] for u in unknown} | stopped
    analyzed = sum(1 for sf in source if sf.rel not in missed) if code_checked else 0
    unsupported = Counter(_ext(u["file"]) for u in unknown if u["reason"] == "no_analyzer")
    out: Dict[str, Any] = {
        "complete": not (reasons or unknown),
        "source_files": len(source),
        "source_files_analyzed": analyzed,
        # rounded down: 100 means every file
        "percent_analyzed": math.floor(1000 * analyzed / len(source)) / 10 if source else None,
        "unsupported_files": why["no_analyzer"],
        "unsupported_types": dict(sorted(unsupported.items())),
        "parser_failures": why["parse_error"],
        "timeouts": len({sf.rel for sf in project.files} & stopped),
        "unreadable_files": sum(why[r] for r in ("size_limit", "read_error", "symlink_escape", "binary_content")),
        "generated_files": sum(1 for sf in project.files if sf.skip_reason == "generated_bundle"),
        "excluded_folders": sorted(project.excluded_dirs)[:UNKNOWN_LISTED],
        "excluded_files": project.excluded_count,
        "links_out_of_project": sum(1 for item in project.skipped_files if item.get("reason") == "symlink_escape"),
        "routes_found": len(routes),
        "routes_not_analyzed": sum(1 for r in routes if not r.resolved or r.file in stopped),
    }
    out["complete"] = out["complete"] and not out["routes_not_analyzed"]
    out["headline"] = headline(out)
    return out


def _n(count: int, what: str) -> str:
    return f"{count} {what}{'' if count == 1 else 's'}"


def headline(s: Dict[str, Any]) -> str:
    """One line for every report. A complete and an incomplete scan never start with the same words."""
    if s["source_files"]:
        share = f"{s['source_files_analyzed']} of {_n(s['source_files'], 'source file')} analyzed ({s['percent_analyzed']:g}%)"
    else:
        share = "no source files found"
    if s["complete"]:
        return f"Complete scan: {share}"
    types = ", ".join(f"{ext} {n}" for ext, n in s["unsupported_types"].items())
    parts = [text for count, text in (
        (s["unsupported_files"], f"{s['unsupported_files']} in languages with no analyzer ({types})"),
        (s["parser_failures"], f"{s['parser_failures']} could not be parsed"),
        (s["unreadable_files"], f"{s['unreadable_files']} could not be read or are too large"),
        (s["timeouts"], f"{s['timeouts']} stopped by a time or nesting limit"),
        (s["routes_not_analyzed"], f"{_n(s['routes_not_analyzed'], 'route')} with a handler that was not analyzed"),
    ) if count]
    return "; ".join([f"INCOMPLETE SCAN: {share}", *parts])


def left_out(s: Dict[str, Any]) -> str:
    """What was left out on purpose: not a gap, but a reader should see it. Empty when nothing was."""
    folders = s["excluded_folders"]
    return "; ".join(text for count, text in (
        (s["generated_files"], f"{_n(s['generated_files'], 'generated or minified file')} (checked for secrets only)"),
        (len(folders), f"{_n(len(folders), 'folder')} of dependencies, vendored code, build output or another repository "
                       f"({', '.join(folders[:5])}{', ...' if len(folders) > 5 else ''})"),
        (s["excluded_files"], f"{_n(s['excluded_files'], 'file')} by exclude patterns"),
        (s["links_out_of_project"], f"{_n(s['links_out_of_project'], 'file')} behind a link out of the project"),
    ) if count)


def _parse_guard(entry: Any) -> Tuple[str, str]:
    if isinstance(entry, dict):
        return str(entry.get("file", "")), str(entry.get("step", ""))
    text = str(entry)
    rel, sep, rest = text.partition(": ")
    if not sep:
        return "", text
    for step_name in GUARD_LANG_MAP:
        if rest.startswith(step_name):
            return rel, step_name
    return rel, rest.split(":", 1)[0].strip()


def _history_status_label(raw: Any) -> str:
    """Map git-history status to a static allowlisted literal (prevents taint flow into CLI logs)."""
    if raw == "truncated_commits":
        return "truncated_commits"
    if raw == "truncated_size":
        return "truncated_size"
    if raw == "timeout":
        return "timeout"
    if raw == "git_error":
        return "git_error"
    if raw == "not_git":
        return "not_git"
    if raw == "complete":
        return "complete"
    return "unknown"


def _attach_analyzers_and_calls(
    out: Dict[str, Any], analyzers: Optional[List[Dict[str, Any]]], call_stats: Optional[Dict[str, int]],
) -> None:
    if analyzers is not None:
        out["analyzers"] = list(analyzers)
    if call_stats is not None:
        out["call_graph"] = {
            "resolved": int(call_stats.get("resolved", 0) or 0),
            "unresolved": int(call_stats.get("unresolved", 0) or 0),
        }


def build(
    project: Project,
    opts: Any,
    guard_skipped: list,
    guard_errors: list,
    parser_mode: Dict[str, str],
    history_info: Optional[Dict[str, Any]],
    scan_timed_out: bool = False,
    external_status: Optional[Dict[str, Dict[str, str]]] = None,
    routes: Optional[list] = None,
    code_checked: bool = True,
    analyzers: Optional[List[Dict[str, Any]]] = None,
    call_stats: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """Summarize exact analyzer coverage, skipped inputs, errors, and incomplete reasons."""
    skipped_size = [sf.rel for sf in project.files if sf.skip_reason == "size_limit"]
    skipped_read = [sf.rel for sf in project.files if sf.skip_reason == "read_error"]
    skipped_binary = [sf.rel for sf in project.files if sf.skip_reason == "binary"]
    skipped_symlink = [item["file"] for item in getattr(project, "skipped_files", []) if item.get("reason") == "symlink_escape"]

    guard_skip_by_bucket: Dict[str, List[str]] = {}
    for entry in guard_skipped:
        rel, step = _parse_guard(entry)
        b = GUARD_LANG_MAP.get(step, "other")
        guard_skip_by_bucket.setdefault(b, []).append(rel)

    guard_err_by_bucket: Dict[str, List[str]] = {}
    for entry in guard_errors:
        rel, step = _parse_guard(entry)
        b = GUARD_LANG_MAP.get(step, "other")
        guard_err_by_bucket.setdefault(b, []).append(rel)

    scanners: Dict[str, Dict[str, Any]] = {}
    for bucket, exts in LANG_EXTS.items():
        # binary files and generated bundles are not source code for this language: not matched, not a gap
        matched = [sf for sf in project.files if _bucket_matches(sf, exts) and sf.skip_reason not in NOT_SOURCE]
        analyzed = [sf for sf in matched if sf.text is not None]
        g_skips = sorted(set(guard_skip_by_bucket.get(bucket, [])))
        g_errs = sorted(set(guard_err_by_bucket.get(bucket, [])))
        # any other file that could not be read is a gap, whatever the reason, so matched = analyzed + skipped
        size_or_io_skips = [sf.rel for sf in matched if sf.text is None]
        if not matched:
            status = "not_applicable"
        elif g_errs and not analyzed:
            status = "failed"
        elif size_or_io_skips or g_skips or g_errs:
            status = "partial"
        else:
            status = "complete"
        scanners[bucket] = {
            "status": status,
            "parser": _parser_for(bucket, parser_mode),
            "files_matched": len(matched),
            "files_analyzed": max(0, len(analyzed) - len(g_skips)),
            "skipped_files": sorted(set(size_or_io_skips + g_skips)),
            "errors": g_errs,
        }

    sec_skips = sorted(set(guard_skip_by_bucket.get("secrets", [])))
    sec_errs = sorted(set(guard_err_by_bucket.get("secrets", [])))
    sec_io = [sf.rel for sf in project.files if sf.skip_reason in ("size_limit", "read_error")]
    scanners["secrets"] = {
        "status": "partial" if (sec_skips or sec_errs or sec_io) else ("complete" if project.files else "not_applicable"),
        "parser": "rules",
        "files_matched": len(project.files),
        "files_analyzed": max(0, len(project.files) - len(sec_io) - len(sec_skips) - len(skipped_binary)),
        "skipped_files": sorted(set(sec_io + sec_skips)),
        "errors": sec_errs,
    }

    if history_info is None:
        hst = "complete"
        scanners["git_history"] = {"status": "not_applicable", "parser": "git-log-stream", "commits_scanned": 0}
    else:
        hst = _history_status_label(history_info.get("status", "complete"))
        if hst in ("truncated_commits", "truncated_size", "timeout"):
            mapped = "partial"
        elif hst == "git_error":
            mapped = "failed"
        elif hst == "not_git":
            mapped = "skipped"
        else:
            mapped = "complete"
        scanners["git_history"] = {
            "status": mapped,
            "detail": hst,
            "parser": "git-log-stream",
            "commits_scanned": history_info.get("commits_scanned", 0),
            "bytes_scanned": history_info.get("bytes_scanned", 0),
        }

    unlisted = sum(1 for item in project.skipped_files if item.get("reason") == "read_error")
    replaced = sum(1 for sf in project.files if sf.skip_reason == "symlink_escape")

    incomplete_reasons: List[str] = []
    if skipped_size:
        incomplete_reasons.append(f"{len(skipped_size)} files skipped (size > {opts.max_file_bytes} bytes)")
    if skipped_read or unlisted:
        incomplete_reasons.append(f"{len(skipped_read) + unlisted} files unreadable (OS I/O error)")
    if replaced:
        incomplete_reasons.append(f"{replaced} files replaced during the scan by a link out of the project")
    if guard_skipped:
        incomplete_reasons.append(f"{len(guard_skipped)} analyzer steps skipped (timeout or recursion guard)")
    if guard_errors:
        incomplete_reasons.append(f"{len(guard_errors)} internal analyzer errors")
    if history_info and scanners["git_history"]["status"] in ("partial", "failed"):
        incomplete_reasons.append(f"git history scan {hst}")
    if scan_timed_out:
        incomplete_reasons.append(f"scan_timeout ({opts.scan_timeout}s limit reached; remaining stages skipped)")
    ext_map = dict(external_status or {})
    for tool_name, info in sorted(ext_map.items()):
        if info.get("isolation") == "partial":
            detail = info.get("detail") or "repo ignore files may apply"
            incomplete_reasons.append(f"{tool_name} partially isolated under --no-config ({detail})")
        elif info.get("status") == "failed":
            incomplete_reasons.append(f"{tool_name} {info.get('detail') or 'failed'}")

    unknown = _unknown_files(project, scan_timed_out, guard_skipped)
    out: Dict[str, Any] = {
        "summary": summarize(project, unknown, [*guard_skipped, *guard_errors], routes or [], incomplete_reasons, code_checked),
        "overall_status": "partial" if incomplete_reasons else "complete",
        "config_mode": "ignored (--no-config)" if getattr(opts, "no_config", False) else "project",
        "files_discovered": len(project.files),
        "files_analyzed": len(project.files) - len(skipped_size) - len(skipped_read),
        "files_skipped_size": len(skipped_size),
        "files_skipped_timeout": len(guard_skipped),
        "files_skipped_symlink": len(skipped_symlink),
        "files_read_error": len(skipped_read),
        "files_skipped_binary": len(skipped_binary),
        "internal_errors": len(guard_errors),
        "scan_timed_out": scan_timed_out,
        "incomplete_reasons": incomplete_reasons,
        "scanners": scanners,
        "external": ext_map,
        "unknown_surface": {"count": len(unknown), "files": unknown[:UNKNOWN_LISTED]},
    }
    _attach_analyzers_and_calls(out, analyzers, call_stats)
    return out
