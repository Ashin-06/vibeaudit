"""Project configuration: `.vibeaudit.toml`, or a `[tool.vibeaudit]` table in `pyproject.toml`.

Command line flags override the file. Keys may use dashes or underscores (`fail-on` or `fail_on`).
Unknown keys and wrong types are errors, so a typo cannot silently weaken a scan.

Note for reviewers of third-party code: the configuration lives in the scanned repository, so it can
disable rules or exclude paths. Use `--no-config` when the repository itself is not trusted.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import tomllib  # noqa: F401 - exposed for tests and callers

from .model import SEVERITIES
from .store import (
    MAX_JSON_FILE_BYTES,
    _validate_rel_parts,
    loads_toml,
    read_bounded_bytes,
    read_confined_bytes,
    verify_confined_path,
)

MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_DRIFT_FILE_BYTES = 5 * 1024 * 1024
MAX_CONFIG_FILE_SIZE = 100 * 1024 * 1024
MAX_CONFIG_JOBS = 64
MAX_CONFIG_LLM_REQUESTS = 500
MAX_CONFIG_FILE_TIMEOUT = 300.0
MAX_CONFIG_SCAN_TIMEOUT = 3600.0
MAX_CONFIG_LIST_ITEMS = 500
MAX_CONFIG_STR_LEN = 512

_INT_CAPS: Dict[str, int] = {
    "max_file_size": MAX_CONFIG_FILE_SIZE,
    "jobs": MAX_CONFIG_JOBS,
    "llm_max_requests": MAX_CONFIG_LLM_REQUESTS,
}
_NUM_CAPS: Dict[str, float] = {
    "file_timeout": MAX_CONFIG_FILE_TIMEOUT,
    "scan_timeout": MAX_CONFIG_SCAN_TIMEOUT,
}

PROFILES: Dict[str, Dict[str, Any]] = {
    "vibe-web": {"fail_on": "high", "min_severity": "low", "disable": []},
    "security": {"fail_on": "high", "min_severity": "low", "disable": ["ui", "quality", "reliability", "data", "contracts"]},
    "ai-agent": {"fail_on": "high", "min_severity": "low", "disable": ["ui", "quality"]},
    "production-quality": {
        "fail_on": "high", "min_severity": "low",
        "disable": ["secrets", "supply-chain", "backend", "frontend", "auth", "config", "llm", "llm-review"],
    },
    "strict-ci": {
        "fail_on": "medium", "min_severity": "low",
        "include_preview": True, "fail_on_partial": True, "disable": [],
    },
}

LIST = "list of strings"
KEYS: Dict[str, str] = {
    "exclude": LIST, "disable": LIST, "auth_helpers": LIST, "sanitizers": LIST, "public_paths": LIST,
    "fail_on": "severity or none", "min_severity": "severity", "external": "string", "baseline": "string",
    "llm": "string", "llm_model": "string", "offline": "boolean", "max_file_size": "integer",
    "llm_max_requests": "integer", "file_timeout": "number", "scan_timeout": "number",
    "include_preview": "boolean", "gate_severe_preview": "boolean", "monorepo": "boolean",
    "fail_on_partial": "boolean", "allow_empty": "boolean", "require_ignore_reason": "boolean",
    "score_model": "score model", "jobs": "integer", "profile": "profile",
}


class ConfigError(Exception):
    pass


def _has_ctl(s: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in s)


def _check_bounds(key: str, value: object, where: str) -> None:
    if key in _INT_CAPS and isinstance(value, int) and value > _INT_CAPS[key]:
        raise ConfigError(f"{where}: `{key}` exceeds maximum {_INT_CAPS[key]}")
    if key in _NUM_CAPS and isinstance(value, (int, float)) and value > _NUM_CAPS[key]:
        raise ConfigError(f"{where}: `{key}` exceeds maximum {_NUM_CAPS[key]:g}")
    if isinstance(value, list):
        if len(value) > MAX_CONFIG_LIST_ITEMS:
            raise ConfigError(f"{where}: `{key}` exceeds maximum {MAX_CONFIG_LIST_ITEMS} entries")
        for item in value:
            if len(item) > MAX_CONFIG_STR_LEN or _has_ctl(item):
                raise ConfigError(f"{where}: `{key}` contains an overlong entry or control character")
    elif key in ("external", "baseline", "llm_model") and isinstance(value, str):
        if len(value) > MAX_CONFIG_STR_LEN or _has_ctl(value):
            raise ConfigError(f"{where}: `{key}` is overlong or contains control characters")


def _check(key: str, value: object, where: str) -> object:
    kind = KEYS[key]
    ok = {
        LIST: isinstance(value, list) and all(isinstance(v, str) for v in value),
        "string": isinstance(value, str),
        "boolean": isinstance(value, bool),
        "integer": isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        "number": isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0,
        "severity": value in SEVERITIES,
        "severity or none": value in SEVERITIES[:4] + ["none"],
        "score model": value in ("diminishing-v2", "linear-v1"),
        "profile": isinstance(value, str) and value in PROFILES,
    }[kind]
    if not ok:
        raise ConfigError(f"{where}: `{key}` must be a {kind}, got {value!r}")
    _check_bounds(key, value, where)
    if key == "llm" and value not in ("gemini", "openai", "openrouter", "anthropic"):
        raise ConfigError(f"{where}: `llm` must be gemini, openai, openrouter or anthropic")
    return value


def parse(table: dict, where: str) -> Dict[str, Any]:
    if not isinstance(table, dict):
        raise ConfigError(f"{where}: the vibeaudit settings must be a table")
    out: Dict[str, Any] = {}
    for raw_key, value in table.items():
        key = str(raw_key).replace("-", "_")
        if key not in KEYS:
            raise ConfigError(f"{where}: unknown setting `{raw_key}` (known: {', '.join(sorted(KEYS))})")
        out[key] = _check(key, value, where)
    return out


def load(root: Path, explicit: Optional[str] = None) -> Tuple[Dict[str, Any], Optional[str]]:
    """Return (settings, path of the file they came from)."""
    if explicit:
        path = Path(explicit)
        candidates = [path]
        if not path.is_file():
            raise ConfigError(f"config file not found: {explicit}")
    else:
        candidates = [root / ".vibeaudit.toml", root / "pyproject.toml"]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            if explicit:
                text = read_bounded_bytes(path, MAX_CONFIG_BYTES).decode("utf-8")
            else:
                text = read_confined_bytes(root, Path(path.name), MAX_CONFIG_BYTES).decode("utf-8")
        except (OSError, PermissionError, ValueError, UnicodeDecodeError) as e:
            if path.name == "pyproject.toml" and not explicit:
                continue
            raise ConfigError(f"{path}: cannot read TOML: {e}") from None
        table = _table(text, path.name, str(path), bool(explicit))
        if table is not None:
            return parse(table, str(path)), str(path)
    return {}, None


def _table(text: str, name: str, where: str, explicit: bool = False) -> Optional[dict]:
    """The vibeaudit table of a `.vibeaudit.toml` or `pyproject.toml` text, or None when a pyproject has none."""
    try:
        data = loads_toml(text)
    except ValueError as e:
        if name == "pyproject.toml" and not explicit:
            return None  # someone else's broken pyproject is not our problem
        raise ConfigError(f"{where}: cannot read TOML: {e}") from None
    tool = data.get("tool")
    if name == "pyproject.toml":
        table = tool.get("vibeaudit") if isinstance(tool, dict) else None
        if table is None and explicit:
            raise ConfigError(f"{where}: no [tool.vibeaudit] table")
        return table
    return tool.get("vibeaudit", data) if isinstance(tool, dict) else data


def _show(root: Path, rev: str, name: str) -> Optional[str]:
    from .gitdiff import DiffError, _git

    try:
        return _git(root, "show", f"{rev}:./{name}")
    except DiffError:
        return None  # not in that revision


def load_at(root: Path, rev: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """The settings as they are in git revision `rev` (the pull request's base branch), so a pull request cannot
    weaken the scan of its own changes by editing `.vibeaudit.toml`. Returns ({}, None) when `rev` has none."""
    from .gitdiff import DiffError, _git

    if not rev or rev.startswith("-"):  # `--output=FILE` would make git write files
        raise ConfigError(f"not a git revision: {rev!r}")
    try:
        _git(root, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    except DiffError:
        raise ConfigError(f"--base {rev}: not a commit in this repository") from None
    for name in (".vibeaudit.toml", "pyproject.toml"):
        text = _show(root, rev, name)
        table = _table(text, name, f"{rev}:{name}") if text is not None else None
        if table is not None:
            return parse(table, f"{rev}:{name}"), f"{rev}:{name}"
    return {}, None


def load_ignore_at(root: Path, rev: str) -> List[str]:
    """The `.vibeauditignore` patterns as they are in git revision `rev` (empty list if missing)."""
    if not rev or rev.startswith("-"):
        raise ConfigError(f"not a git revision: {rev!r}")
    text = _show(root, rev, ".vibeauditignore")
    if not text:
        return []
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


# settings that, when added to or changed, can hide findings
WEAKENING_LISTS = ("exclude", "disable", "auth_helpers", "sanitizers", "public_paths")
NOT_CODE = (".md", ".rst", ".txt", ".adoc")


def drift(root: Path, head: Dict[str, Any], base: Dict[str, Any], rev: str) -> Dict[str, List[Dict[str, Any]]]:
    """What the working tree adds over `rev` that can hide findings: new excludes, disabled rules, trusted auth
    helpers, sanitizers and public paths, changed scalar settings, new .vibeauditignore lines and new inline
    `vibeaudit: ignore` comments on changed lines."""
    from .gitdiff import DiffError, changed
    from .model import parse_suppression_meta

    def items(cfg: Dict[str, Any], key: str) -> set:
        return {x.strip() for v in cfg.get(key, []) for x in str(v).split(",") if x.strip()}

    settings = [{"setting": k, "added": v} for k in WEAKENING_LISTS for v in sorted(items(head, k) - items(base, k))]
    settings += [{"setting": k, "from": base.get(k), "to": head.get(k)}
                 for k in sorted(set(head) | set(base)) if k not in WEAKENING_LISTS and head.get(k) != base.get(k)]

    def ignore_lines(text: Optional[str]) -> set:
        return {ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.lstrip().startswith("#")}

    def _read_opt(rel_path: Path, cap: int) -> Optional[str]:
        try:
            return read_confined_bytes(root, rel_path, cap).decode("utf-8", errors="replace")
        except (OSError, PermissionError, ValueError):
            return None

    now = ignore_lines(_read_opt(Path(".vibeauditignore"), MAX_CONFIG_BYTES))
    settings += [{"setting": ".vibeauditignore", "added": p} for p in sorted(now - ignore_lines(_show(root, rev, ".vibeauditignore")))]
    fb_now = _read_opt(Path(".vibeaudit") / "feedback.json", MAX_JSON_FILE_BYTES)  # false-positive verdicts hide findings too
    if fb_now is not None and fb_now.split() != (_show(root, rev, ".vibeaudit/feedback.json") or "").split():
        settings.append({"setting": ".vibeaudit/feedback.json", "added": "changed verdicts"})

    suppressions: List[Dict[str, Any]] = []
    try:
        changes = changed(root, base=rev)
    except DiffError as e:
        raise ConfigError(f"--base {rev}: cannot compute changes: {e}") from None
    for rel, lines in sorted(changes.items()):
        if rel.lower().endswith(NOT_CODE):
            continue
        try:
            text = read_confined_bytes(root, Path(rel), MAX_DRIFT_FILE_BYTES).decode("utf-8").splitlines()
        except (OSError, PermissionError, ValueError, UnicodeDecodeError):
            continue  # binary, symlink, oversized, or missing
        for n in sorted(lines) if lines is not None else range(1, len(text) + 1):
            if 0 < n <= len(text) and parse_suppression_meta(text[n - 1]) is not None:
                suppressions.append({"file": rel, "line": n, "text": text[n - 1].strip()[:200]})
    return {"settings": settings, "suppressions": suppressions}


def _confine_repo_baseline(root: Path, raw_baseline: str, where: str) -> str:
    """Require repository-configured `baseline` paths to stay inside `root` without symlinks."""
    rel = Path(raw_baseline)
    try:
        _validate_rel_parts(rel)
        verify_confined_path(root, rel, must_be_file=False)
    except (PermissionError, OSError):
        raise ConfigError(
            f"{where}: `baseline` must stay inside the project root without symlinks: {raw_baseline!r}"
        ) from None
    return str(root / raw_baseline)


def project_options(root: str, config: Optional[str] = None, **overrides):
    """Options for scanning `root` with its own configuration file (or `config`) applied, then `overrides` on
    top. Used by the Python API, the MCP server, `vibeaudit routes` and `vibeaudit feedback`, so every entry
    point sees the same auth helpers, sanitizers, exclusions and disabled rules as `vibeaudit scan`.

    The file's `llm` keys are left out: the config is part of the scanned repository, and these entry points
    (the LSP server and watch re-scan on every edit, an agent calls the MCP tools often) have no --no-config,
    so a repository must not be able to make them send its code to a model provider on the user's key. Only
    `vibeaudit scan` reads them; pass llm= here to turn it on."""
    from .scanner import Options

    cfg, cfg_path = load(Path(root), config)
    prof_name = overrides.get("profile") or cfg.get("profile")
    prof = PROFILES.get(str(prof_name), {}) if prof_name else {}
    baseline = cfg.get("baseline")
    if baseline and cfg_path:
        cfg_root = Path(cfg_path).parent
        baseline = (
            _confine_repo_baseline(cfg_root, str(baseline), cfg_path)
            if config is None
            else str(cfg_root / str(baseline))
        )
    disabled = {x.strip() for d in list(prof.get("disable", ())) + list(cfg.get("disable", []))
                for x in str(d).split(",") if x.strip()}
    values = {
        "offline": bool(cfg.get("offline", False)), "excludes": list(cfg.get("exclude", [])),
        "disabled": disabled, "min_severity": cfg.get("min_severity", prof.get("min_severity", "low")),
        "external": cfg.get("external", "auto"),
        "baseline": baseline, "max_file_bytes": cfg.get("max_file_size", 1_000_000), "llm": None,
        "llm_model": cfg.get("llm_model"), "llm_max_requests": cfg.get("llm_max_requests", 10),
        "file_timeout": float(cfg.get("file_timeout", 30.0)),
        "scan_timeout": float(cfg["scan_timeout"]) if cfg.get("scan_timeout") is not None else None,
        "auth_helpers": list(cfg.get("auth_helpers", [])), "sanitizers": list(cfg.get("sanitizers", [])),
        "public_paths": list(cfg.get("public_paths", [])),
        "include_preview": bool(cfg.get("include_preview", prof.get("include_preview", False))),
        "gate_severe_preview": bool(cfg.get("gate_severe_preview", True)),
        "score_model": str(cfg.get("score_model", "diminishing-v2")),
        "jobs": int(cfg.get("jobs", 1)),
        "profile": prof_name,
        "config_path": cfg_path,
        "config_disabled": sorted(disabled) if cfg_path else [],
    }
    values.update(overrides)
    return Options(**values)
