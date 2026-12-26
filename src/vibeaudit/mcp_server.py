"""`vibeaudit mcp`: a Model Context Protocol server over stdio, so coding agents can audit their own work.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio transport). Logs go to stderr.
Tools: scan_project, scan_file, audit_current_file, list_routes, check_package, verify_package,
simulate_migration, explain_rule, auto_repair, repo_map, map_symbol, map_file, map_path. All are read-only: auto_repair returns a diff and never writes
a file, and audit_current_file scans unsaved content in memory.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from pathlib import Path
from typing import IO, Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .store import loads_json, read_bounded_bytes, read_confined_bytes, verify_confined_path

ECOSYSTEMS = ("PyPI", "npm", "Pub", "RubyGems", "Go", "Maven", "crates.io", "NuGet", "Packagist")

SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_FINDINGS = 200
MAX_LINE_BYTES = 10_000_000
MAX_BATCH = 50
MAX_ROOTS_WAIT_MESSAGES = 16

_BUDGET = {"type": "integer", "minimum": 300, "maximum": 200_000, "default": 2000,
           "description": "Longest answer, in tokens estimated as characters / 3."}

TOOLS = [
    {
        "name": "scan_project",
        "description": ("Audit a project directory for security, AI and quality issues typical of AI-generated code "
                        "(secrets, missing auth, injection, unsafe model output, hallucinated packages, ...). Returns "
                        "findings with file, line, severity, why it matters and how to fix it."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory (absolute, or relative to the server's working directory)."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "default": "low"},
                "offline": {"type": "boolean", "default": True, "description": "Skip package registry and vulnerability lookups."},
                "no_config": {"type": "boolean", "default": False, "description": "Ignore repository config and feedback files (fail-closed for untrusted code)."},
                "trust_repo_config": {"type": "boolean", "default": False, "description": "Opt in to reading repository config when running with --untrusted or VIBEAUDIT_MCP_UNTRUSTED=1."},
                "changes": {"type": "string", "description": "Only report changed lines: 'staged', or a git revision such as 'origin/main'."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_file",
        "description": "Audit one file in the context of its project (auth middleware and helpers elsewhere still count).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "The file to report on."},
                "project": {"type": "string", "description": "Project root; defaults to the git repository containing the file."},
                "no_config": {"type": "boolean", "default": False, "description": "Ignore repository config and feedback files."},
                "trust_repo_config": {"type": "boolean", "default": False, "description": "Opt in to repository config in untrusted mode."},
            },
            "required": ["file"],
        },
    },
    {
        "name": "list_routes",
        "description": "List every HTTP entry point with method, path, location and whether it has a visible auth check, writes data or calls a paid AI API.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "no_config": {"type": "boolean", "default": False},
                "trust_repo_config": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "check_package",
        "description": ("Before adding a dependency: check that it exists on PyPI, npm, Pub, or RubyGems, is not brand new, "
                        "is not one keystroke away from a popular package (PyPI/npm), and (with a version) has no known vulnerabilities."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "ecosystem": {"type": "string", "enum": list(ECOSYSTEMS)},
                "version": {"type": "string", "description": "Exact version to check against OSV (optional)."},
            },
            "required": ["name", "ecosystem"],
        },
    },
    {
        "name": "explain_rule",
        "description": "Explain a vibeaudit rule id (for example AUTH001): what it means, why it matters and how to fix it.",
        "inputSchema": {"type": "object", "properties": {"rule_id": {"type": "string"}}, "required": ["rule_id"]},
    },
    {
        "name": "auto_repair",
        "description": ("Propose deterministic fixes as a unified diff for findings that have one obvious repair "
                        "(request timeouts, output token limits, guarded JSON parsing of model output, pinned JWT "
                        "algorithms, Decimal money columns, CORS origins with credentials, Redis key expiries). Nothing is written: "
                        "review the diff and apply it yourself. Findings it cannot rewrite are listed with the reason."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "file": {"type": "string", "description": "Only fix this file (relative to the project, or absolute)."},
                "rules": {"type": "array", "items": {"type": "string"}, "description": "Only fix these rule ids."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "fix_prompt",
        "description": ("A fix brief for one finding, for you to act on: what is wrong, why it matters, the code around "
                        "it, the data flow from source to sink, and how to fix it. Pass the finding's fingerprint (from "
                        "scan_project or scan_file). After editing, call validate_fix to prove the finding is gone."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "fingerprint": {"type": "string", "description": "The finding's fingerprint (32 hex characters)."},
            },
            "required": ["path", "fingerprint"],
        },
    },
    {
        "name": "validate_fix",
        "description": ("Re-scan after a fix and report whether the finding is gone, and whether the edited file now "
                        "has findings it did not have before (a fix that adds a new problem is not done)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "rule_id": {"type": "string", "description": "The rule of the finding that was fixed, e.g. BE001."},
                "file": {"type": "string", "description": "The file it was in, relative to the project."},
                "fingerprint": {"type": "string", "description": "Its fingerprint from before the fix (optional)."},
                "before": {"type": "array", "items": {"type": "string"},
                           "description": "Fingerprints of that file's findings before the fix, to spot new ones."},
            },
            "required": ["path", "rule_id", "file"],
        },
    },
    {
        "name": "regression_test",
        "description": ("A permanent security regression test for one finding: pytest with the framework's test client "
                        "(Flask, FastAPI, Django) or node:test + fetch (Express, Next.js) that sends the attack request "
                        "and fails while it succeeds. Covers IDOR, missing auth, SQL and command injection, SSRF, path "
                        "traversal and XSS. Add the returned text to the project's tests, fill in any TODO."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "fingerprint": {"type": "string", "description": "The finding's fingerprint (32 hex characters)."},
            },
            "required": ["path", "fingerprint"],
        },
    },
    {
        "name": "audit_current_file",
        "description": ("Audit the file you are editing, optionally from its unsaved or not yet written content, in "
                        "the context of its project. Fast on repeated calls: unchanged files are not analysed again."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "The file (it may not exist yet when content is given)."},
                "content": {"type": "string", "description": "The file's current text, used instead of what is on disk."},
                "project": {"type": "string", "description": "Project root; defaults to the git repository containing the file."},
            },
            "required": ["file"],
        },
    },
    {
        "name": "verify_package",
        "description": ("Before installing or importing a package: whether it exists, is brand new, looks like a "
                        "typosquat, has known vulnerabilities (with a version), whether a Python import name belongs to "
                        "a differently named package (cv2 is opencv-python), and whether the project already declares "
                        "it. Ends with structured check fields and a verdict: ok, partial, caution or block."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Package name, or a Python import name."},
                "ecosystem": {"type": "string", "enum": list(ECOSYSTEMS)},
                "version": {"type": "string", "description": "Exact version to check against OSV (optional)."},
                "project": {"type": "string", "description": "Project directory, to report whether it already declares the package."},
            },
            "required": ["name", "ecosystem"],
        },
    },
    {
        "name": "simulate_migration",
        "description": ("Dry-run a PostgreSQL migration without a database: for each statement, the table lock it "
                        "takes, what that lock blocks, whether it rewrites the table or destroys data, and a safer way "
                        "to do it (CREATE INDEX CONCURRENTLY, NOT VALID constraints, batched backfills)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "A .sql migration file."},
                "sql": {"type": "string", "description": "The SQL itself, instead of a path."},
            },
        },
    },
    {
        "name": "repo_map",
        "description": ("Start here in an unfamiliar repository, before reading files: entry points, main modules, the most "
                        "connected functions, routes with their auth state, data stores, agent tools and findings by file, "
                        "within a token budget. Then ask map_symbol, map_file or map_path, and read only the lines they name."),
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Project directory."}, "budget": _BUDGET},
            "required": ["path"],
        },
    },
    {
        "name": "map_symbol",
        "description": ("Where a function, class, route, data store, service or agent tool is defined, what calls or uses it and "
                        "what it calls, with file and line. An ambiguous name returns the candidates."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "symbol": {"type": "string", "description": "A name, Class.method, FILE:NAME or FILE:LINE."},
                "budget": _BUDGET,
            },
            "required": ["path", "symbol"],
        },
    },
    {
        "name": "map_file",
        "description": "What one file defines (with line ranges), which files, stores and services it uses, and which files use it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "file": {"type": "string", "description": "The file, relative to the project."},
                "budget": _BUDGET,
            },
            "required": ["path", "file"],
        },
    },
    {
        "name": "map_path",
        "description": "The shortest way one function, class, route or file reaches another, with the line of every call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project directory."},
                "source": {"type": "string", "description": "Where to start: a name as for map_symbol, or a file."},
                "target": {"type": "string", "description": "What should be reached."},
                "budget": _BUDGET,
            },
            "required": ["path", "source", "target"],
        },
    },
    {
        "name": "doctor",
        "description": "Report vibeaudit version, rule counts, supported ecosystems, signed threat-feed status, offline OSV indexes and installed external scanners.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]
for _tool in TOOLS:  # a tool that writes must not be added to this list without changing this
    _tool["annotations"] = {"readOnlyHint": True}


class ToolError(Exception):
    pass


_EXPLICIT_ROOTS: Optional[List[Path]] = None
_SESSION_ROOTS: Optional[List[Path]] = None
_CLIENT_SUPPORTS_ROOTS: bool = False
_NEXT_SERVER_REQ_ID: int = 1
_UNTRUSTED_MODE: bool = False
_ALLOW_CLIENT_ROOTS: bool = False


def set_allow_client_roots(enabled: bool) -> None:
    """Allow client-supplied MCP workspace roots outside the server working directory (opt-in only)."""
    global _ALLOW_CLIENT_ROOTS
    _ALLOW_CLIENT_ROOTS = bool(enabled)


def _client_roots_allowed() -> bool:
    return _ALLOW_CLIENT_ROOTS or os.environ.get("VIBEAUDIT_MCP_ALLOW_CLIENT_ROOTS", "").strip().lower() in ("1", "true", "yes")


def set_untrusted(enabled: bool) -> None:
    """Configure fail-closed untrusted-project mode (ignore repo config/baselines/feedback by default)."""
    global _UNTRUSTED_MODE
    _UNTRUSTED_MODE = bool(enabled)


def _is_untrusted() -> bool:
    return _UNTRUSTED_MODE or os.environ.get("VIBEAUDIT_MCP_UNTRUSTED", "") in ("1", "true", "yes")


def set_roots(roots: Optional[List[Path]]) -> None:
    """Configure explicit server-side workspace confinement roots (cannot be widened by client)."""
    global _EXPLICIT_ROOTS
    if roots is None:
        _EXPLICIT_ROOTS = None
        return
    resolved: List[Path] = []
    for root in roots:
        if _remote(str(root)):
            raise ToolError("network, device and NUL paths are not allowed")
        cand = Path(root).expanduser().resolve()
        if not cand.is_dir():
            raise ToolError(f"not a directory: {root}")
        if cand not in resolved:
            resolved.append(cand)
    if not resolved:
        raise ToolError("at least one valid workspace root directory is required")
    _EXPLICIT_ROOTS = resolved


def reset_session() -> None:
    """Clear explicit and session-derived workspace roots (for clean test isolation and server teardown)."""
    global _EXPLICIT_ROOTS, _SESSION_ROOTS, _CLIENT_SUPPORTS_ROOTS, _NEXT_SERVER_REQ_ID, _UNTRUSTED_MODE, _ALLOW_CLIENT_ROOTS
    _EXPLICIT_ROOTS = None
    _SESSION_ROOTS = None
    _CLIENT_SUPPORTS_ROOTS = False
    _NEXT_SERVER_REQ_ID = 1
    _UNTRUSTED_MODE = False
    _ALLOW_CLIENT_ROOTS = False


def _remote(text: str) -> bool:
    """A UNC (\\\\host\\share), device (\\\\?\\) or //host path, or one with a NUL: resolving it could contact
    another machine (and send the user's credentials on Windows), so it is refused before touching the filesystem."""
    return "\x00" in text or text.replace("\\", "/").startswith("//")


def _uri_to_path(raw: Any) -> Optional[Path]:
    """The folder a client's root names, or None. The text is the client's: a malformed URI, an unknown `~user` or an
    impossible path is no root, never an exception that ends the server."""
    try:
        return _parse_root(raw)
    except (OSError, ValueError, RuntimeError):
        return None


def _parse_root(raw: Any) -> Optional[Path]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.startswith("file://"):
        parts = urllib.parse.urlsplit(text)
        if parts.netloc and parts.netloc.lower() != "localhost":
            return None  # a root on another host: see _remote
        # Convert file:///C:/... or file:///home/... across platforms cleanly
        candidate = Path(urllib.request.url2pathname(urllib.parse.unquote(parts.path)))
    else:
        candidate = Path(text)
    if _remote(str(candidate)):
        return None
    resolved = candidate.expanduser().resolve()
    return resolved if resolved.is_dir() else None


def _extract_init_roots(params: Dict[str, Any]) -> List[Path]:
    out: List[Path] = []
    candidates: List[Any] = [params.get("rootUri"), params.get("rootPath")]
    for key in ("workspaceFolders", "roots"):
        items = params.get(key)
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, dict):
                    candidates.append(entry.get("uri") or entry.get("path"))
                elif isinstance(entry, str):
                    candidates.append(entry)
    for item in candidates:
        resolved = _uri_to_path(item)
        if resolved is not None and resolved not in out:
            out.append(resolved)
    return out


def _allowed_roots() -> List[Path]:
    """Fail-closed allowlist of confined workspace roots.

    Precedence: explicit server `--root` / `set_roots()` > `VIBEAUDIT_MCP_ROOTS` env var >
    client-provided roots (only when `--allow-client-roots` / `VIBEAUDIT_MCP_ALLOW_CLIENT_ROOTS=1`) >
    server working directory. Never returns an unrestricted (`None`) boundary.
    """
    if _EXPLICIT_ROOTS is not None:
        return list(_EXPLICIT_ROOTS)
    raw = os.environ.get("VIBEAUDIT_MCP_ROOTS", "").strip()
    if raw:
        roots: List[Path] = []
        for item in raw.split(os.pathsep):
            part = item.strip()
            if not part or _remote(part):
                continue
            try:
                resolved = Path(part).expanduser().resolve()
            except OSError:
                continue
            if resolved.is_dir() and resolved not in roots:
                roots.append(resolved)
        if not roots:
            raise ToolError("VIBEAUDIT_MCP_ROOTS contains no valid directory paths")
        return roots
    if _client_roots_allowed() and _SESSION_ROOTS:
        return list(_SESSION_ROOTS)
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        cwd = None
    if cwd is not None and cwd.is_dir():
        return [cwd]
    raise ToolError("no safe workspace root established; pass --root or set VIBEAUDIT_MCP_ROOTS")


_AUDIT_LOCK = threading.Lock()
_AUDIT_EVENTS: List[Dict[str, Any]] = []
_MAX_AUDIT_EVENTS = 500


def record_audit_event(event: str, target: str, reason: str) -> None:
    """Thread-safe ring buffer recording denied workspace access and execution budget events."""
    entry: Dict[str, Any] = {
        "timestamp": round(time.time(), 3),
        "event": str(event),
        "target": str(target)[:300],
        "reason": str(reason)[:300],
    }
    with _AUDIT_LOCK:
        _AUDIT_EVENTS.append(entry)
        if len(_AUDIT_EVENTS) > _MAX_AUDIT_EVENTS:
            del _AUDIT_EVENTS[:-_MAX_AUDIT_EVENTS]
    if os.environ.get("VIBEAUDIT_MCP_AUDIT", "") in ("1", "true", "yes"):
        try:
            sys.stderr.write(json.dumps(entry) + "\n")
            sys.stderr.flush()
        except OSError:
            pass


def denied_audit_events() -> List[Dict[str, Any]]:
    with _AUDIT_LOCK:
        return [dict(e) for e in _AUDIT_EVENTS]


def clear_audit_events() -> None:
    with _AUDIT_LOCK:
        _AUDIT_EVENTS.clear()


def _check_allowed(target: Path, *, must_exist: bool = False) -> Path:
    """Resolve `target` (following symlinks) and verify it sits inside an allowed workspace root."""
    if _remote(str(target)):
        record_audit_event("denied_workspace_access", str(target), "remote_or_nul_path")
        raise ToolError("network, device and NUL paths are not allowed")
    try:
        resolved = target.expanduser().resolve(strict=must_exist)
    except FileNotFoundError:
        record_audit_event("denied_workspace_access", str(target), "path_not_found")
        raise ToolError(f"path not found: {target}") from None
    except (OSError, RuntimeError, ValueError) as e:  # ValueError: too long for the system, or not encodable
        record_audit_event("denied_workspace_access", str(target), f"invalid_path:{type(e).__name__}")
        raise ToolError(f"invalid path: {e}") from None
    roots = _allowed_roots()
    if not any(resolved.is_relative_to(r) for r in roots):
        record_audit_event("denied_workspace_access", str(target), "outside_allowed_roots")
        raise ToolError("path is outside allowed roots (set VIBEAUDIT_MCP_ROOTS or pass --root)")
    return resolved


def _resolve_root_and_rel(path: Path, *, dir_err: str = "path must be an existing .sql file") -> Tuple[Path, Path]:
    """Match `path` lexically to an allowed workspace root without resolving symlinks beneath that root."""
    if _remote(str(path)):
        record_audit_event("denied_workspace_access", str(path), "remote_or_nul_path")
        raise ToolError("network, device and NUL paths are not allowed")
    try:
        p_abs = Path(os.path.abspath(os.path.expanduser(str(path))))
    except (OSError, RuntimeError, ValueError) as e:
        record_audit_event("denied_workspace_access", str(path), f"invalid_path:{type(e).__name__}")
        raise ToolError(f"invalid path: {e}") from None
    roots = _allowed_roots()
    root_map = {r: r for r in roots}
    try:
        if p_abs.resolve(strict=False) in root_map:
            record_audit_event("denied_workspace_access", str(path), "not_regular_file")
            raise ToolError(dir_err)
    except (OSError, RuntimeError, ValueError):
        pass
    for anc in (p_abs.parent, *p_abs.parent.parents):
        try:
            anc_res = anc.resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            continue
        if anc_res in root_map:
            rel = p_abs.relative_to(anc)
            if not rel.parts:
                record_audit_event("denied_workspace_access", str(path), "not_regular_file")
                raise ToolError(dir_err)
            return root_map[anc_res], rel
    record_audit_event("denied_workspace_access", str(path), "outside_allowed_roots")
    raise ToolError("path is outside allowed roots (set VIBEAUDIT_MCP_ROOTS or pass --root)")


def _check_confined_file(path: Path, *, must_exist: bool = True) -> Path:
    """Validate every path component to `path` sits inside an allowed root without symlinks or junctions."""
    root, rel = _resolve_root_and_rel(path, dir_err=f"not a file: {path}")
    try:
        return verify_confined_path(root, rel, must_be_file=must_exist)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        record_audit_event("denied_workspace_access", str(path), "not_regular_file")
        raise ToolError(f"not a file: {path}") from None
    except PermissionError as e:
        reason = str(e) or "symlink_or_parent_race_rejected"
        record_audit_event("denied_workspace_access", str(path), reason)
        raise ToolError("path is outside allowed roots or is a symlink (set VIBEAUDIT_MCP_ROOTS or pass --root)") from None
    except (OSError, RuntimeError, ValueError) as e:
        record_audit_event("denied_workspace_access", str(path), f"invalid_path:{type(e).__name__}")
        raise ToolError(f"invalid path: {e}") from None


def _read_confined_text(path: Path, max_bytes: int) -> str:
    """Safely open and read a regular confined file using directory-pinned traversal."""
    root, rel = _resolve_root_and_rel(path, dir_err="path must be an existing .sql file")
    try:
        raw = read_confined_bytes(root, rel, max_bytes)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        record_audit_event("denied_workspace_access", str(path), "not_regular_file")
        raise ToolError("path must be an existing .sql file") from None
    except PermissionError as e:
        reason = str(e) or "symlink_or_parent_race_rejected"
        record_audit_event("denied_workspace_access", str(path), reason)
        raise ToolError("path is outside allowed roots or is a symlink (set VIBEAUDIT_MCP_ROOTS or pass --root)") from None
    except ValueError as e:
        if str(e) == "file_too_large":
            raise ToolError(f"the migration is larger than {max_bytes} bytes") from None
        raise ToolError(f"cannot read file safely: {e}") from None
    except OSError as e:
        record_audit_event("denied_workspace_access", str(path), f"io_error:{type(e).__name__}")
        raise ToolError(f"cannot read file safely: {e}") from None
    return raw.decode("utf-8", errors="replace")


def _dir(path: Any) -> str:
    if not isinstance(path, str) or not path:
        raise ToolError("path must be a non-empty string")
    resolved = _check_allowed(Path(path))
    if not resolved.is_dir():
        raise ToolError(f"not a directory: {path}")
    return str(resolved)


def _summary(res, findings) -> Dict[str, Any]:
    return {
        "root": res.root, "files_scanned": res.meta.get("files_scanned"), "score": res.score, "grade": res.grade,
        "scan_coverage": ((res.meta.get("coverage") or {}).get("summary") or {}).get("headline"),
        "counts": res.counts, "notes": res.meta.get("notes", []), "coverage": res.meta.get("coverage"),
        "policy": {
            "untrusted_mode": _is_untrusted(),
            "config_trusted": not bool(res.meta.get("no_config")),
            "config_disabled": list(res.meta.get("config_disabled") or []),
            "disabled": list(res.meta.get("disabled") or []),
            "excluded_files": int(res.meta.get("excluded_count") or 0),
            "feedback_hidden": int(res.meta.get("feedback_hidden") or 0),
            "feedback_demoted": dict(res.meta.get("feedback_demoted") or {}),
        },
        "findings": [{k: f.to_dict()[k] for k in ("rule_id", "severity", "title", "file", "line", "message", "snippet", "why", "fix", "fingerprint")}
                     for f in findings[:MAX_FINDINGS]],
        "truncated": len(findings) > MAX_FINDINGS,
    }


def _bool_flag(args: Optional[Dict[str, Any]], key: str) -> Optional[bool]:
    if not args or key not in args or args[key] is None:
        return None
    if not isinstance(args[key], bool):
        raise ToolError(f"{key} must be true or false")
    return args[key]


def _options(root: str, *, args: Optional[Dict[str, Any]] = None, **overrides: Any):
    """Build scan Options; ignore repository config/feedback in untrusted mode or when no_config=True."""
    from .config import ConfigError, project_options

    explicit_no_config = _bool_flag(args, "no_config")
    if explicit_no_config is None and "no_config" in overrides:
        explicit_no_config = bool(overrides.pop("no_config"))
    else:
        overrides.pop("no_config", None)
    trust_repo = _bool_flag(args, "trust_repo_config")
    if trust_repo is None and "trust_repo_config" in overrides:
        trust_repo = bool(overrides.pop("trust_repo_config"))
    else:
        overrides.pop("trust_repo_config", None)

    fail_closed = True if explicit_no_config is True else (
        False if (trust_repo is True or explicit_no_config is False) else _is_untrusted()
    )
    if fail_closed:
        from .scanner import Options

        overrides.pop("feedback", None)
        return Options(no_config=True, feedback=False, **overrides)
    try:
        return project_options(root, **overrides)
    except ConfigError as e:
        raise ToolError(str(e)) from None


PROJECT_MARKERS = (".git", ".vibeaudit.toml", "pyproject.toml", "package.json", "setup.py", "requirements.txt")


def tool_scan_project(args: Dict[str, Any]) -> Dict[str, Any]:
    from .gitdiff import DiffError, changed
    from .scanner import scan

    from .model import SEVERITIES

    root = _dir(args.get("path"))
    # arguments come from a model: check them against the schema instead of trusting their types
    severity = args.get("min_severity", "low")
    if severity not in SEVERITIES:
        raise ToolError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    offline = args.get("offline", True)
    if not isinstance(offline, bool):
        raise ToolError("offline must be true or false")
    changes_arg = args.get("changes")
    if changes_arg is not None and (not isinstance(changes_arg, str) or not changes_arg.strip()):
        raise ToolError("changes must be 'staged' or a git revision such as 'origin/main'")
    changes = None
    if changes_arg:
        try:
            changes = changed(Path(root), staged=changes_arg == "staged", base=None if changes_arg == "staged" else changes_arg)
        except DiffError as e:
            raise ToolError(f"cannot compute changes: {e}") from None
    opts = _options(root, args=args, offline=offline, external="none", min_severity=severity, changes=changes)
    res = scan(root, opts)
    return _summary(res, res.findings)


def tool_scan_file(args: Dict[str, Any]) -> Dict[str, Any]:
    from .scanner import scan

    file = args.get("file")
    if not isinstance(file, str) or not file:
        raise ToolError(f"not a file: {file}")
    target = _check_confined_file(Path(file), must_exist=True)
    root = _check_allowed(_root_for(target, args.get("project")))
    try:
        rel = target.relative_to(root).as_posix()
    except ValueError:
        raise ToolError("the file is not inside the project") from None
    res = scan(str(root), _options(str(root), args=args, offline=True, external="none"))
    return _summary(res, [f for f in res.findings if f.file == rel])


def tool_list_routes(args: Dict[str, Any]) -> Dict[str, Any]:
    from .scanner import scan

    root = _dir(args.get("path"))
    res = scan(root, _options(root, args=args, offline=True, external="none"))
    return {"routes": [r.to_dict() for r in sorted(res.routes, key=lambda r: (r.file, r.line))]}


def tool_check_package(args: Dict[str, Any]) -> Dict[str, Any]:
    return _package_report(args)


def _package_report(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import deps

    name, eco = args.get("name"), args.get("ecosystem")
    if not isinstance(name, str) or not name or eco not in ECOSYSTEMS:
        raise ToolError(f"name (string) and ecosystem ({', '.join(ECOSYSTEMS)}) are required")
    version = args.get("version")
    if version is not None and not isinstance(version, str):
        raise ToolError("version must be a string such as \"2.31.0\"")
    dep = deps.Dep(name, eco, "", 0, version or None)
    deps.BREAKER.reset()  # the server lives long: one network blip must not disable lookups for good
    if eco in deps.REGISTRY_ECOSYSTEMS:
        status, first, note = deps.registry_info(dep)
        reg_check = "passed" if status == "ok" else "failed" if status == "missing" else "unavailable"
    else:  # existence and age are looked up on PyPI, npm, Pub and RubyGems; OSV covers every ecosystem below
        status, first, note = "ok", None, f"registry existence is not checked for {eco}; vulnerabilities are"
        reg_check = "unsupported"
    ver_check = "passed" if dep.version else "missing"
    out: Dict[str, Any] = {"name": name, "ecosystem": eco, "registry": status,
                           "registry_check": reg_check, "version_check": ver_check,
                           "first_release": first.isoformat() if first else None,
                           "similar_popular_package": deps.typosquat_target(name, eco)}
    if note:
        out["note"] = note
    if status == "missing":
        out["advice"] = "This package does not exist. Do not install it; an attacker could register the name."
    elif status == "error":
        out["advice"] = "The registry could not be reached; the package was not verified."
    vuln_check = "skipped"
    if dep.version and status == "ok":
        try:
            vulns = deps.osv_lookup([dep]).get((eco, name, dep.version), [])
            out["vulnerabilities"] = [v.get("id") for v in vulns]
            vuln_check = "failed" if out["vulnerabilities"] else "passed"
        except ConnectionError:
            out["vulnerabilities"] = None
            vuln_check = "unavailable"
    out["vulnerability_check"] = vuln_check
    deps.save_caches()
    return out


def tool_explain_rule(args: Dict[str, Any]) -> Dict[str, Any]:
    from .rule_examples import get_example
    from .rules import CATEGORIES, RULES

    rule = RULES.get(str(args.get("rule_id", "")).upper())
    if rule is None:
        raise ToolError(f"unknown rule: {args.get('rule_id')}")
    return {"id": rule.id, "title": rule.title, "category": CATEGORIES[rule.category], "severity": rule.severity,
            "why": rule.why, "fix": rule.fix, "cwe": rule.cwe, "owasp": rule.owasp, "example": get_example(rule.id)}


def tool_fix_prompt(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import explain
    from .scanner import scan

    root = _dir(args.get("path"))
    fp = args.get("fingerprint")
    if not (isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{32}", fp)):
        raise ToolError("fingerprint must be 32 hex characters (from scan_project or scan_file)")
    res = scan(root, _options(root, args=args, offline=True, external="none"))
    f = next((x for x in res.findings if x.fingerprint == fp), None)
    if f is None:
        raise ToolError("no such finding in the current scan (already fixed, or the file changed)")
    try:
        text = read_confined_bytes(Path(root), Path(f.file), 2_000_000).decode("utf-8", errors="replace")
    except (OSError, PermissionError, ValueError):
        text = ""
    e = explain.explain(f, text)
    lines = [f"Fix vibeaudit finding {f.rule_id} ({f.severity}) in {f.file}:{f.line}: {e.get('title', f.title)}.",
             f"Problem: {f.message}", f"Why it matters: {e.get('why', f.why)}", f"How to fix: {e.get('fix', f.fix)}"]
    if e.get("flow"):
        lines.append("Data flow (source to sink):")
        lines += [f"  line {s['line']}: {s['code'].strip()}" + (f"  ({s['note']})" if s.get("note") else "") for s in e["flow"]]
    if e.get("code"):
        lines.append("Code:")
        lines += [f"  {c['line']:>5} | {c['code']}" for c in e["code"]]
    lines.append("Change only what the fix needs, keep behaviour the same, then call validate_fix with "
                 f"rule_id={f.rule_id!r}, file={f.file!r} and fingerprint={f.fingerprint!r}.")
    before = [x.fingerprint for x in res.findings if x.file == f.file]
    return {"prompt": "\n".join(lines), "rule_id": f.rule_id, "file": f.file, "line": f.line,
            "fingerprint": f.fingerprint, "before": before}


def tool_validate_fix(args: Dict[str, Any]) -> Dict[str, Any]:
    from .rules import RULES
    from .scanner import scan

    root = _dir(args.get("path"))
    rule = str(args.get("rule_id", "")).upper()
    file = args.get("file")
    if rule not in RULES:
        raise ToolError(f"unknown rule: {args.get('rule_id')}")
    if not isinstance(file, str) or not file:
        raise ToolError("file is required")
    before = args.get("before") or []
    if not isinstance(before, list):
        raise ToolError("before must be a list of fingerprints")
    from .feedback import relative_path

    rel = relative_path(Path(root), file)
    if Path(rel).is_absolute() or ".." in Path(rel).parts or not _check_confined_file(Path(root) / rel, must_exist=False).is_relative_to(Path(root).resolve()):
        raise ToolError("file must be inside the project")
    res = scan(root, _options(root, args=args, offline=True, external="none", feedback=False))
    in_file = [f for f in res.findings if f.file == rel]
    fp = args.get("fingerprint")
    still = [f for f in in_file if f.fingerprint == fp] if fp else [f for f in in_file if f.rule_id == rule]
    new = [f for f in in_file if before and f.fingerprint not in before and f not in still]
    # the same rule newly reported in another file: the code was moved or wrapped, not fixed
    moved = [f for f in res.findings if before and f.file != rel and f.rule_id == rule and f.fingerprint not in before]
    syntax = _syntax_error(Path(root) / rel, root=Path(root), rel=Path(rel))
    fixed = not still and not new and not moved and not syntax
    verdict = ("the file no longer parses: " + syntax if syntax else
               "not fixed: the finding is still reported" if still else
               "not fixed: the same issue is now reported in another file" if moved else
               "the finding is gone, but the fix added new findings in the file" if new else
               "fixed as far as the scanner can tell: the finding is gone, nothing new appeared and the file parses. "
               "Run the tests, and add the regression_test tool's test for this fingerprint (taken before the fix) "
               "so the attack stays refused")
    # the same words as `vibeaudit fix`: no code is run here, so a clean rescan is never `validated`
    return {"fixed": fixed, "status": "pattern-removed-only" if fixed else "failed", "verdict": verdict, "syntax_error": syntax,
            "still_reported": [f.to_dict() for f in still], "new_findings": [f.to_dict() for f in new],
            "moved_to": [f.to_dict() for f in moved]}


def _syntax_error(path: Path, *, root: Optional[Path] = None, rel: Optional[Path] = None) -> str:
    """Parse Python and JSON with the standard library; other languages are left to the project's own build."""
    try:
        if root is not None and rel is not None:
            text = read_confined_bytes(root, rel, 2_000_000).decode("utf-8")
        else:
            text = read_bounded_bytes(path, 2_000_000).decode("utf-8")
    except (OSError, PermissionError, ValueError, UnicodeDecodeError):
        return ""
    try:
        if path.suffix == ".py":
            import ast
            ast.parse(text, filename=path.name)
        elif path.suffix == ".json":
            loads_json(text)
    except SyntaxError as e:
        return f"{path.name} line {e.lineno}: {e.msg}"
    except ValueError as e:
        return f"{path.name}: {e}"
    return ""


def tool_auto_repair(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import fix
    from .rules import RULES

    root = _dir(args.get("path"))
    rules = args.get("rules", [])
    if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
        raise ToolError("rules must be a list of rule ids")
    unknown = [r for r in rules if r.upper() not in RULES]
    if unknown:
        raise ToolError(f"unknown rule: {', '.join(unknown)}")
    only = args.get("file")
    if only is not None:
        if not isinstance(only, str) or not only:
            raise ToolError("file must be a non-empty string")
        from .files import not_relative

        if not Path(only).is_absolute() and not_relative(only):  # `C:\x` on POSIX is not a name inside the project
            raise ToolError("the file is not inside the project")
        target = _check_confined_file(Path(only) if Path(only).is_absolute() else Path(root) / only, must_exist=True)
        try:
            only = target.relative_to(Path(root).resolve()).as_posix()
        except ValueError:
            raise ToolError("the file is not inside the project") from None
    plan = fix.plan(root, rules, _options(root, args=args, offline=True, external="none"))
    if only is not None:
        plan.changes = [c for c in plan.changes if c.file == only]
        plan.skipped = [(f, r) for f, r in plan.skipped if f.file == only]

    def brief(f) -> Dict[str, Any]:
        return {"rule_id": f.rule_id, "file": f.file, "line": f.line, "message": f.message}

    return {"diff": plan.diff(), "files": [c.file for c in plan.changes], "fixed": [brief(f) for f in plan.fixed][:MAX_FINDINGS],
            "not_fixed": [dict(brief(f), reason=r) for f, r in plan.skipped if f.rule_id in fix.FIXERS][:MAX_FINDINGS]}


def _root_for(target: Path, project: Any) -> Path:
    if project:
        return Path(_dir(project)).resolve()
    roots = _allowed_roots()
    containing = [r for r in roots if target.is_relative_to(r)]
    parents = [p for p in target.parents if any(p.is_relative_to(r) for r in containing)] if containing else list(target.parents)
    # the nearest folder that looks like a project root inside allowed roots; a git root wins over a nested manifest
    return next((p for p in parents if (p / ".git").exists()), None) or \
        next((p for p in parents if any((p / m).exists() for m in PROJECT_MARKERS)), target.parent)


MAX_CONTENT = 2_000_000
_WATCHERS: Dict[str, Any] = {}  # project root -> watch.Watcher, so repeated calls reuse unchanged files
MAX_WATCHERS = 4


def tool_audit_current_file(args: Dict[str, Any]) -> Dict[str, Any]:
    from .watch import Watcher

    file, content = args.get("file"), args.get("content")
    if content is not None and (not isinstance(content, str) or len(content) > MAX_CONTENT):
        raise ToolError(f"content must be a string of at most {MAX_CONTENT} characters")
    if not isinstance(file, str) or not file:
        raise ToolError(f"not a file: {file}")
    target = _check_confined_file(Path(file), must_exist=(content is None))
    root = _check_allowed(_root_for(target, args.get("project")))
    try:
        rel = target.relative_to(root).as_posix()
    except ValueError:
        raise ToolError("the file is not inside the project") from None
    opts = _options(str(root), args=args, offline=True, external="none")
    w = _WATCHERS.pop(str(root), None)
    if w is None or w.opts != opts:  # a changed configuration file changes the options: start again
        w = Watcher(str(root), opts)
    _WATCHERS[str(root)] = w  # most recently used last
    while len(_WATCHERS) > MAX_WATCHERS:
        _WATCHERS.pop(next(iter(_WATCHERS)))
    w.project.overlays = {rel: content.encode("utf-8", "replace")} if content is not None else {}
    w.changed()
    if w.project.get(rel) is None:
        raise ToolError("the file is excluded from the scan (configuration, .vibeauditignore or a skipped folder)")
    from .scanner import scan

    res = scan(str(root), opts, w.project)
    w.findings = {f.fingerprint: f for f in res.findings}
    out = _summary(res, [f for f in res.findings if f.file == rel])
    out["file"], out["unsaved_content"] = rel, content is not None
    return out


def tool_verify_package(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import deps
    from .qualityscan import IMPORT_TO_DIST

    name, eco = args.get("name"), args.get("ecosystem")
    if not isinstance(name, str) or not name or eco not in ECOSYSTEMS:
        raise ToolError(f"name (string) and ecosystem ({', '.join(ECOSYSTEMS)}) are required")
    out: Dict[str, Any] = {"requested": name}
    reasons: List[str] = []
    checked = name
    dists = IMPORT_TO_DIST.get(name) if eco == "PyPI" else None
    if dists and deps.pep503(name) not in dists:
        checked = dists[0]
        out["import_name_of"] = list(dists)
        reasons.append(f"`{name}` is an import name; the package to install is `{dists[0]}`"
                       + (f" (or {', '.join(dists[1:])})" if len(dists) > 1 else "") + ".")
    out.update(_package_report({"name": checked, "ecosystem": eco, "version": args.get("version")}))
    blocked = False
    cautioned = False
    partial = False
    if out.get("registry") == "missing":
        blocked = True
        reasons.append("It does not exist on the registry: an attacker could register the name.")
    if out.get("registry") == "malware":
        blocked = True
        reasons.append("The registry removed this package for security reasons (malware).")
    if eco in deps.REGISTRY_ECOSYSTEMS and out.get("registry") not in ("ok", "missing", "malware", "error"):
        cautioned = True
        reasons.append(f"Unexpected registry status {out.get('registry')!r}; the package was not verified.")
    if out.get("vulnerabilities"):
        blocked = True
        reasons.append(f"This version has known vulnerabilities: {', '.join(out['vulnerabilities'])}.")
    first = out.get("first_release")
    if first:
        import datetime as dt

        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(first)).days
        if age < deps.NEW_PACKAGE_DAYS:
            cautioned = True
            reasons.append(f"Its first release is only {age} days old.")
    if out.get("similar_popular_package"):
        cautioned = True
        reasons.append(f"The name is one keystroke away from the popular `{out['similar_popular_package']}`.")
    if out.get("registry") == "error":
        cautioned = True
        reasons.append("The registry could not be reached; the package was not verified.")
    if out.get("vulnerability_check") == "unavailable":
        cautioned = True
        reasons.append("OSV vulnerability lookup failed; known CVEs were not verified.")
    if eco not in deps.REGISTRY_ECOSYSTEMS:
        cautioned = True
        reasons.append(f"Existence and age are not checked for {eco}; only known vulnerabilities are.")
    if out.get("version_check") == "missing" or out.get("vulnerability_check") == "skipped":
        if out.get("registry") == "ok" or eco not in deps.REGISTRY_ECOSYSTEMS:
            partial = True
            reasons.append("No version was supplied, so known vulnerability (OSV) checks were skipped.")
    verdict = "block" if blocked else "caution" if cautioned else "partial" if partial else "ok"
    if args.get("project"):
        from .files import Project

        root = Path(_dir(args["project"]))
        key = deps.pep503(checked) if eco == "PyPI" else checked
        out["declared_in_project"] = [
            {"file": d.file, "line": d.line, "version": d.version}
            for d in deps.collect(Project(root)) if d.ecosystem == eco and (deps.pep503(d.name) if eco == "PyPI" else d.name) == key]
    out["verdict"], out["reasons"] = verdict, reasons
    return out


def tool_simulate_migration(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import migrations

    path, sql = args.get("path"), args.get("sql")
    if (path is None) == (sql is None):
        raise ToolError("give either path (a .sql file) or sql")
    if path is not None:
        if not isinstance(path, str) or not path.lower().endswith(".sql"):
            raise ToolError("path must be an existing .sql file")
        sql = _read_confined_text(Path(path), migrations.MAX_SQL)
    if not isinstance(sql, str):
        raise ToolError("sql must be a string")
    try:
        out = migrations.analyse(sql)
    except ValueError as e:
        raise ToolError(str(e)) from None
    if path is not None:
        out["path"] = path
    return out


def tool_regression_test(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import regress
    from .scanner import scan

    root = _dir(args.get("path"))
    fp = args.get("fingerprint")
    if not (isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{32}", fp)):
        raise ToolError("fingerprint must be 32 hex characters (from scan_project or scan_file)")
    res = scan(root, _options(root, args=args, offline=True, external="none", min_severity="info", include_preview=True))
    f = next((x for x in res.findings if x.fingerprint == fp), None)
    if f is None:
        raise ToolError("no such finding in the current scan (already fixed, or the file changed)")
    files = regress.build(root, [f], res.routes)
    if not files:
        raise ToolError(f"no regression test for {f.rule_id} here: covered are {', '.join(regress.COVERED)} on an HTTP route")
    name, text = next(iter(files.items()))
    return {"file": "tests/" + name, "test": text, "rule_id": f.rule_id, "fingerprint": fp,
            "run": "python -m pytest -q tests/" + name if name.endswith(".py") else "node --test tests/" + name}


def tool_doctor(args: Dict[str, Any]) -> Dict[str, Any]:
    from . import doctor

    return doctor.report()


def _map(args: Dict[str, Any], *names: str) -> Dict[str, Any]:
    """One question about the repository map (the overview without names), as text within the token budget."""
    from . import mapview, repomap

    root = _dir(args.get("path"))
    wanted = [args.get(n) for n in names]
    if not all(isinstance(w, str) and w.strip() and len(w) <= 500 for w in wanted):
        raise ToolError(f"{' and '.join(names)} must be a non-empty string of at most 500 characters")
    budget = args.get("budget", mapview.DEFAULT_BUDGET)
    if not isinstance(budget, int) or isinstance(budget, bool) or not mapview.MIN_BUDGET <= budget <= mapview.MAX_BUDGET:
        raise ToolError(f"budget must be a whole number from {mapview.MIN_BUDGET} to {mapview.MAX_BUDGET}")
    view = mapview.View(repomap.build(root, _options(root, args=args, offline=True, external="none")))
    if not names:
        return {"status": "found", "map": view.overview(budget)}
    words = [str(w) for w in wanted]
    if names and names[0] == "file":
        raw_file = words[0]
        if _remote(raw_file) or "\x00" in raw_file:
            raise ToolError("network, device and NUL paths are not allowed")
        if len(raw_file) >= 2 and raw_file[1] == ":" and raw_file[0].isalpha() and not Path(raw_file).is_absolute():
            raise ToolError("file must stay inside path")
        root_p = Path(root).resolve()
        cand = Path(raw_file) if Path(raw_file).is_absolute() else root_p / raw_file
        resolved_file = _check_confined_file(cand, must_exist=False)
        if not resolved_file.is_relative_to(root_p):
            raise ToolError("file must stay inside path")
        if Path(raw_file).is_absolute():
            words[0] = resolved_file.relative_to(root_p).as_posix()
    found = view.symbol(words[0]) if names[0] == "symbol" else view.file(words[0]) if names[0] == "file" else view.path(*words)
    return {"status": found["status"], "map": view.render(found, budget)}


HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "scan_project": tool_scan_project, "scan_file": tool_scan_file, "list_routes": tool_list_routes,
    "check_package": tool_check_package, "explain_rule": tool_explain_rule, "auto_repair": tool_auto_repair,
    "fix_prompt": tool_fix_prompt, "validate_fix": tool_validate_fix, "regression_test": tool_regression_test,
    "audit_current_file": tool_audit_current_file, "verify_package": tool_verify_package,
    "simulate_migration": tool_simulate_migration, "doctor": tool_doctor,
    "repo_map": _map, "map_symbol": lambda args: _map(args, "symbol"), "map_file": lambda args: _map(args, "file"),
    "map_path": lambda args: _map(args, "source", "target"),
}


def _maybe_adopt_init_roots(params: Dict[str, Any]) -> None:
    global _SESSION_ROOTS
    if not _client_roots_allowed():
        return
    init_roots = _extract_init_roots(params)
    if init_roots:
        _SESSION_ROOTS = init_roots


def handle(msg: Any) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC message; return the response, or None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request"}}
    method, mid = msg["method"], msg.get("id")
    if "id" not in msg:
        return None  # notification (notifications/initialized, notifications/cancelled, ...)
    raw_params = msg.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Invalid params"}}
    params = raw_params or {}

    def ok(result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    if method == "initialize":
        global _CLIENT_SUPPORTS_ROOTS
        caps = params.get("capabilities")
        _CLIENT_SUPPORTS_ROOTS = isinstance(caps, dict) and isinstance(caps.get("roots"), dict)
        _maybe_adopt_init_roots(params)
        wanted = params.get("protocolVersion")
        return ok({
            "protocolVersion": wanted if wanted in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "vibeaudit", "version": __version__},
            "instructions": ("Call scan_project (or scan_file) after writing or changing code, and check_package before "
                             "adding a dependency. Fix critical and high findings before handing work back. In an unfamiliar repository, "
                             "call repo_map first and map_symbol or map_file instead of reading whole files."),
        })
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        handler = HANDLERS.get(name) if isinstance(name, str) else None
        if handler is None:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Invalid params: arguments must be an object"}}
        args = raw_args or {}
        t0 = time.perf_counter()
        audit_enabled = os.environ.get("VIBEAUDIT_MCP_AUDIT", "") in ("1", "true", "yes")
        try:
            budget_s = float(os.environ.get("VIBEAUDIT_MCP_TOOL_TIMEOUT", "0") or 0)
        except ValueError:
            budget_s = 0.0
        try:
            data = handler(args)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if budget_s > 0 and elapsed_ms > budget_s * 1000.0:
                record_audit_event("tool_budget_exceeded", str(name), f"{elapsed_ms}ms > {budget_s * 1000.0}ms")
            if audit_enabled:
                sys.stderr.write(json.dumps({
                    "event": "mcp_tool_call", "tool": name, "status": "ok",
                    "duration_ms": elapsed_ms,
                }) + "\n")
                sys.stderr.flush()
            return ok({"content": [{"type": "text", "text": json.dumps(data, indent=2)}], "structuredContent": data, "isError": False})
        except ToolError as e:
            if audit_enabled:
                sys.stderr.write(json.dumps({
                    "event": "mcp_tool_call", "tool": name, "status": "tool_error",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }) + "\n")
                sys.stderr.flush()
            return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
        except Exception as e:  # noqa: BLE001 - report tool failures to the client instead of dying
            if audit_enabled:
                sys.stderr.write(json.dumps({
                    "event": "mcp_tool_call", "tool": name, "status": "internal_error",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }) + "\n")
                sys.stderr.flush()
            traceback.print_exc(file=sys.stderr)
            return ok({"content": [{"type": "text", "text": f"internal error: {type(e).__name__}: {str(e)[:300]}"}], "isError": True})
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _dispatch_line(line: str, stdout: IO[str]) -> Optional[str]:
    """Process one JSON-RPC line and return client notification method name if it was a notification."""
    if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
        response: Optional[Dict[str, Any]] = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}}
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()
        return None
    try:
        msg = loads_json(line)
    except ValueError:
        response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()
        return None
    notif_method: Optional[str] = None
    if isinstance(msg, list):  # batches (older protocol versions)
        if not msg:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        elif len(msg) > MAX_BATCH:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch too large"}}
        else:
            responses = [r for r in (handle(m) for m in msg) if r is not None]
            response = responses or None  # type: ignore[assignment]
    else:
        if isinstance(msg, dict) and "id" not in msg and isinstance(msg.get("method"), str):
            notif_method = msg["method"]
        response = handle(msg)
    if response is not None:
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()
    return notif_method


TOO_LARGE = "\x00too-large"


def _read_message(stdin: IO[str]) -> str:
    """One line of at most MAX_LINE_BYTES characters; a longer line is drained in bounded chunks and reported as
    TOO_LARGE, so a client that never sends a newline cannot make the server hold the whole input."""
    line = stdin.readline(MAX_LINE_BYTES + 1)
    if len(line) <= MAX_LINE_BYTES or line.endswith("\n"):
        return line
    while True:  # discard the rest of the oversized line
        chunk = stdin.readline(1 << 20)
        if not chunk or chunk.endswith("\n"):
            return TOO_LARGE


def _too_large(stdout: IO[str]) -> None:
    response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request too large"}}
    stdout.write(json.dumps(response) + "\n")
    stdout.flush()


def _request_client_roots(stdin: IO[str], stdout: IO[str]) -> None:
    """Query workspace roots via standard MCP server-to-client `roots/list` when client roots are opted in."""
    global _SESSION_ROOTS, _NEXT_SERVER_REQ_ID
    if not _client_roots_allowed() or _EXPLICIT_ROOTS is not None or os.environ.get("VIBEAUDIT_MCP_ROOTS", "").strip():
        return
    req_id = f"vibeaudit-roots-{_NEXT_SERVER_REQ_ID}"
    _NEXT_SERVER_REQ_ID += 1
    stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "roots/list", "params": {}}) + "\n")
    stdout.flush()
    for _ in range(MAX_ROOTS_WAIT_MESSAGES):
        raw_line = _read_message(stdin)
        if not raw_line:
            break
        if raw_line == TOO_LARGE:
            _too_large(stdout)
            continue
        text = raw_line.strip()
        if not text:
            continue
        try:
            msg = loads_json(text)
        except ValueError:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
            continue
        if isinstance(msg, dict) and msg.get("id") == req_id:
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("roots"), list):
                parsed: List[Path] = []
                for entry in result["roots"]:
                    uri = entry.get("uri") if isinstance(entry, dict) else entry
                    resolved = _uri_to_path(uri)
                    if resolved is not None and resolved not in parsed:
                        parsed.append(resolved)
                if parsed:
                    _SESSION_ROOTS = parsed
            return
        _dispatch_line(text, stdout)


def serve(stdin: IO[str], stdout: IO[str], *, roots: Optional[List[Path]] = None,
          untrusted: bool = False, allow_client_roots: bool = False) -> int:
    try:
        if roots is not None:
            set_roots(roots)
        if untrusted:
            set_untrusted(True)
        if allow_client_roots:
            set_allow_client_roots(True)
        while True:
            raw_line = _read_message(stdin)
            if not raw_line:
                break
            if raw_line == TOO_LARGE:
                _too_large(stdout)
                continue
            line = raw_line.strip()
            if not line:
                continue
            notif = _dispatch_line(line, stdout)
            if (notif in ("notifications/initialized", "notifications/roots/list_changed")
                    and _CLIENT_SUPPORTS_ROOTS and _client_roots_allowed()):
                _request_client_roots(stdin, stdout)
        return 0
    finally:
        reset_session()


def main(roots: Optional[List[str]] = None, *, untrusted: bool = False, allow_client_roots: bool = False) -> int:
    os.environ.setdefault("NO_COLOR", "1")
    explicit = [Path(r) for r in roots] if roots else None
    for stream in (sys.stdin, sys.stdout):  # MCP is UTF-8 whatever the locale says, and one bad byte is not the end
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    return serve(sys.stdin, sys.stdout, roots=explicit, untrusted=untrusted, allow_client_roots=allow_client_roots)
