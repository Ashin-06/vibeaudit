"""Persistent content-hash scan cache and per-file secret scan cache."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional, Tuple

from . import __version__, feed, store, updater
from .files import VALUES, Project, SourceFile, _signature_of, not_relative
from .model import SEVERITIES, Finding, Route
from .projectscan import outer_repo_state

CACHE_FORMAT = 3
MAX_SECRET_CACHE_ENTRIES = 10_000
MAX_DISK_FACTS = 5000
MAX_SNAPSHOT_FINDINGS = 50_000
MAX_SNAPSHOT_ROUTES = 20_000
MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024
MAX_SECRET_CACHE_BYTES = 10 * 1024 * 1024
MAX_EVIDENCE_BYTES = 65_536
MAX_EVIDENCE_DEPTH = 6
MAX_EVIDENCE_KEYS = 128
MAX_EVIDENCE_LIST_ITEMS = 256
MAX_EVIDENCE_STRING_LEN = 4096
MAX_EVIDENCE_KEY_LEN = 128
MAX_EVIDENCE_NODES = 2000
MAX_ROUTE_BODY_LEN = 65_536
VALID_ROUTE_METHOD = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_-]{0,19}|\*)$")
VALID_EVIDENCE_TIERS = frozenset({"data_flow_evidence", "plausible_path", "capability_combination"})
RULE_ID = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
_CACHE_LOCK = threading.Lock()
_CACHE_KEY_NAME = ".cache_key"


def _read_existing_mac_key(key_path: Path) -> Optional[bytes]:
    if store._is_symlink_path(key_path):
        return None
    try:
        raw = store.read_bounded_bytes(key_path, 256).decode("ascii").strip()
        if len(raw) == 64:
            return bytes.fromhex(raw)
    except (OSError, ValueError):
        return None
    return None


def _cache_mac_key(create: bool = False) -> Optional[bytes]:
    seal_path = store.cache_dir() / _CACHE_KEY_NAME
    with _CACHE_LOCK:
        existing = _read_existing_mac_key(seal_path)
        if existing is not None or not create or store._is_symlink_path(seal_path):
            return existing
        try:
            seal_path.parent.mkdir(parents=True, exist_ok=True)
            seal = os.urandom(32)
            seal_bytes = seal.hex().encode("ascii")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(seal_path), flags, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(seal_bytes)
            return seal
        except FileExistsError:
            return _read_existing_mac_key(seal_path)
        except OSError:
            return None


def _canonical_body_bytes(doc: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "integrity"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _sign_doc(doc: Dict[str, Any]) -> str:
    mac_key = _cache_mac_key(create=True)
    if mac_key is None:
        return ""
    return hmac.new(mac_key, _canonical_body_bytes(doc), hashlib.sha256).hexdigest()


def _verify_doc(doc: Dict[str, Any]) -> bool:
    tag = doc.get("integrity")
    if not isinstance(tag, str) or len(tag) != 64:
        return False
    mac_key = _cache_mac_key(create=False)
    if mac_key is None:
        return False
    try:
        expected = hmac.new(mac_key, _canonical_body_bytes(doc), hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(tag, expected)


def _rel(v: Any) -> str:
    """A cached path must be relative to the scan root: no absolute, drive, UNC or `..` path from a tampered cache."""
    if not isinstance(v, str) or not v or "\x00" in v:
        raise ValueError("cached path must be a non-empty string")
    if not_relative(v):
        raise ValueError("cached path is not relative to the root")
    return v


def _bounded_str(v: Any, limit: int = 8192, *, name: str = "field") -> str:
    if not isinstance(v, str):
        raise ValueError(f"cached {name} must be a string")
    if "\x00" in v or len(v) > limit:
        raise ValueError(f"cached {name} exceeds bounds or contains NUL")
    return v


def _flag(v: Any) -> bool:
    if not isinstance(v, bool):
        raise ValueError("cached flag is not a boolean")
    return v


def _line(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ValueError("cached line is not a non-negative integer")
    return v


def _finding_to_cache(f: Finding) -> Dict[str, Any]:
    return {
        "rule_id": f.rule_id, "file": f.file, "line": f.line, "message": f.message,
        "severity": f.severity, "snippet": f.snippet, "source": f.source,
        "title": f.title, "category": f.category, "why": f.why, "fix": f.fix,
        "cwe": f.cwe, "owasp": f.owasp, "fingerprint": f.fingerprint,
        "preview": f.preview, "gates_in_preview": f.gates_in_preview,
        "llm_verdict": f.llm_verdict, "llm_reason": f.llm_reason,
        "reachable": f.reachable, "evidence": f.evidence, "dependency_reachability": f.dependency_reachability,
        "confidence": f.confidence, "asi": f.asi,
    }


def _validate_evidence_node(val: Any, depth: int, budget: List[int]) -> None:
    if depth > MAX_EVIDENCE_DEPTH:
        raise ValueError("cached evidence nesting exceeds maximum depth")
    budget[0] += 1
    if budget[0] > MAX_EVIDENCE_NODES:
        raise ValueError("cached evidence node count exceeds limit")
    if val is None or isinstance(val, bool) or isinstance(val, int):
        return
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError("cached evidence float must be finite")
        return
    if isinstance(val, str):
        if "\x00" in val or len(val) > MAX_EVIDENCE_STRING_LEN:
            raise ValueError("cached evidence string exceeds bounds")
        return
    if isinstance(val, list):
        if len(val) > MAX_EVIDENCE_LIST_ITEMS:
            raise ValueError("cached evidence list exceeds item limit")
        for item in val:
            _validate_evidence_node(item, depth + 1, budget)
        return
    if isinstance(val, dict):
        if len(val) > MAX_EVIDENCE_KEYS:
            raise ValueError("cached evidence dict exceeds key limit")
        for k, v in val.items():
            if not isinstance(k, str) or not k or len(k) > MAX_EVIDENCE_KEY_LEN or "\x00" in k:
                raise ValueError("cached evidence keys must be bounded strings")
            if k == "file" and v is not None:
                if not isinstance(v, str):
                    raise ValueError("cached evidence file must be a string")
                if v:
                    _rel(v)
            elif k == "line" and v is not None:
                _line(v)
            elif depth == 0 and k in ("source", "sink") and v is not None:
                if not isinstance(v, dict):
                    raise ValueError(f"cached evidence {k} must be a mapping")
                _validate_evidence_node(v, depth + 1, budget)
            elif depth == 0 and k in ("flow", "chain") and v is not None:
                if not isinstance(v, list):
                    raise ValueError(f"cached evidence {k} must be a list")
                for step in v:
                    if not isinstance(step, dict):
                        raise ValueError(f"cached evidence {k} elements must be mappings")
                _validate_evidence_node(v, depth + 1, budget)
            elif depth == 0 and k == "tier" and v is not None:
                if not isinstance(v, str) or v not in VALID_EVIDENCE_TIERS:
                    raise ValueError("cached evidence tier is invalid")
            else:
                _validate_evidence_node(v, depth + 1, budget)
        return
    raise ValueError("cached evidence contains unsupported value type")


def _validate_evidence(ev: Any) -> Optional[Dict[str, Any]]:
    """Schema-validate nested finding evidence loaded from disk, rejecting path escapes or extreme payloads."""
    if ev is None:
        return None
    if not isinstance(ev, dict):
        raise ValueError("cached evidence must be a mapping")
    _validate_evidence_node(ev, 0, [0])
    raw = json.dumps(ev, separators=(",", ":"), allow_nan=False)
    if len(raw.encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise ValueError("cached evidence exceeds byte limit")
    return ev


def _finding_from_cache(d: Any) -> Finding:
    """Rebuild a cached finding, rejecting anything a scan could not have produced (the cache sits outside the
    project, but a tampered file must not inject paths, severities or a dynamic confirmation)."""
    if not isinstance(d, dict):
        raise ValueError("cached finding must be a mapping")
    sev = _bounded_str(d.get("severity", ""), 32, name="severity")
    rid = _bounded_str(d["rule_id"], 80, name="rule_id")
    if (sev and sev not in SEVERITIES) or not RULE_ID.match(rid):
        raise ValueError("cached finding has an unknown severity or rule id")
    llm_verdict = d.get("llm_verdict")
    llm_reason = d.get("llm_reason")
    return Finding(
        rule_id=rid, file=_rel(d["file"]), line=_line(d["line"]),
        message=_bounded_str(d["message"], 8192, name="message"), severity=sev,
        snippet=_bounded_str(d.get("snippet", ""), 4096, name="snippet"),
        source=_bounded_str(d.get("source", "vibeaudit"), 64, name="source"),
        title=_bounded_str(d.get("title", ""), 512, name="title"),
        category=_bounded_str(d.get("category", ""), 64, name="category"),
        why=_bounded_str(d.get("why", ""), 4096, name="why"),
        fix=_bounded_str(d.get("fix", ""), 4096, name="fix"),
        cwe=_bounded_str(d.get("cwe", ""), 128, name="cwe"),
        owasp=_bounded_str(d.get("owasp", ""), 128, name="owasp"),
        fingerprint=_bounded_str(d.get("fingerprint", ""), 128, name="fingerprint"),
        preview=_flag(d.get("preview", False)),
        gates_in_preview=_flag(d.get("gates_in_preview", False)),
        llm_verdict=None if llm_verdict is None else _bounded_str(llm_verdict, 64, name="llm_verdict"),
        llm_reason=None if llm_reason is None else _bounded_str(llm_reason, 2048, name="llm_reason"),
        # never `confirmed`: only a probe in this run confirms a finding dynamically
        reachable=_bounded_str(d.get("reachable", "unknown"), 64, name="reachable"),
        evidence=_validate_evidence(d.get("evidence")),
        dependency_reachability=str(d.get("dependency_reachability")) if d.get("dependency_reachability") in (
            "reachable", "unreachable", "unknown") else "",
        confidence=str(d["confidence"]) if d.get("confidence") in ("high", "medium", "low") else "high",
        asi=_bounded_str(d.get("asi", ""), 128, name="asi"),
    )


VALID_EFFECT_VALUES = frozenset({"yes", "possible", "no", "unknown"})
VALID_ANALYZER_STATUSES = frozenset({"executed", "not_applicable", "disabled", "skipped", "failed", "partial", "timed_out"})


def _route_to_cache(r: Route) -> Dict[str, Any]:
    return {
        "file": r.file, "line": r.line, "path": r.path, "methods": list(r.methods),
        "body": r.body, "framework": r.framework, "lang": r.lang,
        "has_auth": r.has_auth, "calls_llm": r.calls_llm, "reads_body": r.reads_body,
        "params": list(r.params), "resolved": r.resolved,
        "effects": dict(r.effects),
        "body_params": list(r.body_params),
        "writes_data": None if r.writes_data is None else bool(r.writes_data),
    }


def _validate_effects(raw: Any) -> Dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > 16:
        raise ValueError("cached route effects must be a bounded mapping")
    out: Dict[str, str] = {}
    for k, v in raw.items():
        ks = _bounded_str(k, 64, name="route.effect_key")
        vs = _bounded_str(v, 32, name="route.effect_val")
        if vs not in VALID_EFFECT_VALUES:
            raise ValueError("cached route effect value is invalid")
        out[ks] = vs
    return out


def _nonneg_int(value: Any, name: str = "count") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10_000_000:
        raise ValueError(f"cached {name} must be a non-negative integer")
    return value


def _validate_analyzers(raw: Any) -> Optional[List[Dict[str, Any]]]:
    if raw is None:
        return None
    if not isinstance(raw, list) or len(raw) > 128:
        raise ValueError("cached analyzers must be a bounded list")
    out: List[Dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError("cached analyzer entry must be a mapping")
        status = _bounded_str(entry.get("status", ""), 32, name="analyzer.status")
        if status not in VALID_ANALYZER_STATUSES:
            raise ValueError("cached analyzer status is invalid")
        out.append({
            "analyzer": _bounded_str(entry.get("analyzer", ""), 64, name="analyzer.name"),
            "status": status,
            "files_considered": _nonneg_int(entry.get("files_considered", 0), "analyzer.files_considered"),
            "routes_considered": _nonneg_int(entry.get("routes_considered", 0), "analyzer.routes_considered"),
            "findings": _nonneg_int(entry.get("findings", 0), "analyzer.findings"),
            "skipped": _nonneg_int(entry.get("skipped", 0), "analyzer.skipped"),
            "errors": _nonneg_int(entry.get("errors", 0), "analyzer.errors"),
        })
    return out


def _validate_call_stats(raw: Any) -> Optional[Dict[str, int]]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("cached call_stats must be a mapping")
    return {
        "resolved": _nonneg_int(raw.get("resolved", 0), "call_stats.resolved"),
        "unresolved": _nonneg_int(raw.get("unresolved", 0), "call_stats.unresolved"),
    }


def _route_from_cache(d: Any) -> Route:
    if not isinstance(d, dict):
        raise ValueError("cached route must be a mapping")
    raw_methods = d.get("methods", ())
    if not isinstance(raw_methods, list) or len(raw_methods) > 16:
        raise ValueError("cached route methods must be a bounded list")
    methods = []
    for m in raw_methods:
        ms = _bounded_str(m, 20, name="route.method")
        if not VALID_ROUTE_METHOD.fullmatch(ms):
            raise ValueError("cached route method is invalid")
        methods.append(ms)
    raw_params = d.get("params", ())
    if not isinstance(raw_params, list) or len(raw_params) > 64:
        raise ValueError("cached route params must be a bounded list")
    params = [_bounded_str(p, 128, name="route.param") for p in raw_params]
    raw_bp = d.get("body_params", [])
    if not isinstance(raw_bp, list) or len(raw_bp) > 64:
        raise ValueError("cached route body_params must be a bounded list")
    body_params = [_bounded_str(p, 128, name="route.body_param") for p in raw_bp]
    wd_raw = d.get("writes_data")
    writes_data = None if wd_raw is None else _flag(wd_raw)
    return Route(
        file=_rel(d["file"]), line=_line(d["line"]), path=_bounded_str(d["path"], 1024, name="route.path"),
        methods=methods,
        body=_bounded_str(d.get("body", ""), MAX_ROUTE_BODY_LEN, name="route.body"),
        framework=_bounded_str(d.get("framework", ""), 64, name="route.framework"),
        lang=_bounded_str(d.get("lang", ""), 64, name="route.lang"),
        has_auth=_flag(d.get("has_auth", False)),
        calls_llm=_flag(d.get("calls_llm", False)),
        reads_body=_flag(d.get("reads_body", False)),
        params=params,
        resolved=_flag(d.get("resolved", True)),
        effects=_validate_effects(d.get("effects")),
        body_params=body_params,
        writes_data=writes_data,
    )


def _digest_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def project_fingerprint(project: Project, opts: Any, parser_mode: Dict[str, str]) -> str:
    """Deterministic SHA-256 fingerprint over options, parser mode, data files, git status and all scanned files."""
    h = hashlib.sha256()
    cached_feed = feed.cached()
    feed_ver = str(cached_feed.get("version")) if cached_feed else "shipped"
    feed_state = repr(sorted((str(k), repr(v)) for k, v in feed.status().items()))
    header = "|".join([
        str(CACHE_FORMAT),
        __version__,
        repr(sorted(parser_mode.items())),
        str(opts.max_file_bytes),
        str(opts.file_timeout),
        repr(list(opts.auth_helpers)),
        repr(list(opts.sanitizers)),
        repr(list(opts.public_paths)),
        repr(sorted(opts.excludes)),
        str(bool(getattr(opts, "no_config", False))),
        str(bool(getattr(opts, "feedback", True))),
        repr(sorted(getattr(opts, "config_disabled", ()))),
        repr(sorted(getattr(opts, "disabled", ()))),
        repr(list(getattr(opts, "ignore_lines", None) or ())),
        feed_ver,
        feed_state,
        # refreshed package and model lists; a retired model's message depends on the date
        repr([_signature_of(store.cache_dir() / "data" / name) for name in sorted(updater.FILES)]),
        dt.date.today().isoformat(),
        str(project.is_git),
        repr(sorted(project.binary)),  # a logo a page links to, a binary lockfile
        outer_repo_state(project.root),
        repr(sorted(
            (str(item.get("file", "")), str(item.get("reason", "")))
            for item in getattr(project, "skipped_files", ())
        )),
    ])
    h.update(header.encode("utf-8", "replace"))
    for sf in sorted(project.files, key=lambda s: s.rel):
        content = sf.raw_text if sf.raw_text is not None else (sf.text or "")
        text_hash = _digest_hex(content)
        rec = (
            f"\n{sf.rel}\0{sf.skip_reason or ''}\0{len(content)}\0"
            f"{int(sf.is_test)}\0{int(sf.is_example)}\0{int(sf.secrets_only)}\0{int(sf.is_vendored)}\0"
            f"{int(sf.rel in project.tracked)}\0{text_hash}"  # a committed .env is another finding than a local one
        )
        h.update(rec.encode("utf-8", "replace"))
    return h.hexdigest()


def _file_digest(path: Path) -> str:
    try:
        return store.sha256_file(path)
    except OSError:
        return ""


def _disk_to_cache(project: Project) -> Optional[List[List[Any]]]:
    """What the scan learnt from the disk beyond the listed files (Project.disk), relative to the root, or None when
    that cannot be written down. Files are kept by content: their times differ in every checkout."""
    out: List[List[Any]] = []
    for key, value in project.disk.items():
        kind, path, *rest = key
        if kind == "js exports":
            continue  # about a listed file, whose text is in the fingerprint
        try:
            rel = Path(os.path.relpath(path, project.root)).as_posix()
        except ValueError:  # on another drive
            return None
        if kind == "file":
            if _signature_of(Path(path)) != value:
                return None  # changed since the scan read it
            value = _file_digest(Path(path))
        out.append([kind, rel, *rest, value])
    return out


def _disk_unchanged(project: Project, items: Any) -> bool:
    """Every recorded fact still holds. Raises ValueError for an entry no scan could have written."""
    if not isinstance(items, list) or len(items) > MAX_DISK_FACTS:
        raise ValueError("cached disk facts are not a bounded list")
    for item in items:
        kind, rel, *rest, value = item
        if kind not in ("disk", "file", "copied_env") or not isinstance(rel, str) or "\0" in rel \
                or not_relative(rel) or rel.startswith(("/", "\\")) or PureWindowsPath(rel).drive:
            raise ValueError("cached disk fact is not about a path relative to the root")
        if rel != ".":
            try:
                store.verify_confined_path(project.root, Path(rel), must_be_file=False)
            except (OSError, PermissionError):
                raise ValueError("cached disk fact escapes project root") from None
        elif kind == "file":
            raise ValueError("cached file fact cannot reference root directory")
        path = Path(os.path.normpath(project.root / rel))
        if (_file_digest(path) if kind == "file" else VALUES[kind](project, str(path), *rest)) != value:
            return False
    return True


def _snapshot_path(root: Path) -> Path:
    try:
        key = _digest_hex(str(root.resolve()))[:24]
    except OSError:
        key = _digest_hex(str(root))[:24]
    return store.cache_dir() / "scans" / f"{key}.json"


def load_snapshot_info(project: Project, fingerprint: str) -> Tuple[Optional[Tuple[List[Finding], List[Route]]], Dict[str, Any]]:
    """Load cached built-in findings and routes of `project` with bounded read and telemetry."""
    info: Dict[str, Any] = {"hit": False, "reason": "miss", "read_ms": 0.0, "snapshot_bytes": 0, "cached_findings": 0}
    if not store.ENABLED:
        info["reason"] = "disabled"
        return None, info
    t0 = time.perf_counter()
    path = _snapshot_path(project.root)
    with _CACHE_LOCK:
        if store._is_symlink_path(path):
            info["reason"] = "symlink"
            info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return None, info
        try:
            st_size = path.stat().st_size
        except OSError:
            info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return None, info
        info["snapshot_bytes"] = st_size
        if st_size > MAX_SNAPSHOT_BYTES:
            info["reason"] = "oversized"
            info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return None, info
        doc = store.read_json(path, max_bytes=MAX_SNAPSHOT_BYTES, reject_symlink=True)
    if not isinstance(doc, dict):
        info["reason"] = "corrupt"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    if not _verify_doc(doc):
        info["reason"] = "tampered"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    if doc.get("format") != CACHE_FORMAT:
        info["reason"] = "format_mismatch"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    if doc.get("version") != __version__:
        info["reason"] = "version_mismatch"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    if doc.get("fingerprint") != fingerprint:
        info["reason"] = "fingerprint_mismatch"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    raw_findings = doc.get("findings")
    raw_routes = doc.get("routes")
    if (
        not isinstance(raw_findings, list)
        or not isinstance(raw_routes, list)
        or len(raw_findings) > MAX_SNAPSHOT_FINDINGS
        or len(raw_routes) > MAX_SNAPSHOT_ROUTES
    ):
        info["reason"] = "corrupt"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    try:
        if not _disk_unchanged(project, doc.get("disk")):
            info["reason"] = "disk_changed"
            info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return None, info
        findings = [_finding_from_cache(item) for item in raw_findings]
        routes = [_route_from_cache(item) for item in raw_routes]
        analyzers = _validate_analyzers(doc.get("analyzers"))
        call_stats = _validate_call_stats(doc.get("call_stats"))
    except (KeyError, TypeError, ValueError, AttributeError):
        info["reason"] = "corrupt"
        info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return None, info
    info["hit"] = True
    info["reason"] = "hit"
    info["cached_findings"] = len(findings)
    info["read_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    if analyzers is not None:
        info["analyzers"] = analyzers
    if call_stats is not None:
        info["call_stats"] = call_stats
    return (findings, routes), info


def save_snapshot_info(
    project: Project,
    fingerprint: str,
    findings: List[Finding],
    routes: List[Route],
    analyzers: Optional[List[Dict[str, Any]]] = None,
    call_stats: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """Persist built-in findings and routes of `project` atomically and return write telemetry."""
    out: Dict[str, Any] = {"written": False, "write_ms": 0.0, "snapshot_bytes": 0, "cached_findings": 0}
    if not store.ENABLED or len(findings) > MAX_SNAPSHOT_FINDINGS:
        return out
    t0 = time.perf_counter()
    disk = _disk_to_cache(project)
    if disk is None:
        return out
    doc: Dict[str, Any] = {
        "format": CACHE_FORMAT,
        "version": __version__,
        "fingerprint": fingerprint,
        "disk": disk,
        "findings": [_finding_to_cache(f) for f in findings],
        "routes": [_route_to_cache(r) for r in routes],
    }
    if analyzers is not None:
        doc["analyzers"] = list(analyzers)
    if call_stats is not None:
        doc["call_stats"] = {
            "resolved": int(call_stats.get("resolved", 0) or 0),
            "unresolved": int(call_stats.get("unresolved", 0) or 0),
        }
    doc["integrity"] = _sign_doc(doc)
    if not doc["integrity"]:
        return out
    payload = json.dumps(doc, indent=1, sort_keys=True).encode("utf-8")
    if len(payload) > MAX_SNAPSHOT_BYTES:
        out["write_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return out
    with _CACHE_LOCK:
        ok = store.write_atomic(_snapshot_path(project.root), payload)
    out["written"] = ok
    out["write_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    if ok:
        out["snapshot_bytes"] = len(payload)
        out["cached_findings"] = len(findings)
    return out


def _secret_cache_path() -> Path:
    return store.cache_dir() / "scans" / "secret_files.json"


def secret_file_key(sf: SourceFile, text: str, bundle: bool, bare_public: bool) -> str:
    content_hash = _digest_hex(text)
    raw = (
        f"{CACHE_FORMAT}|{__version__}|{sf.rel}|{sf.kind}|"
        f"{int(sf.is_test)}|{int(sf.is_example)}|{int(sf.is_one_off)}|"
        f"{int(bundle)}|{int(bare_public)}|{content_hash}"
    )
    return _digest_hex(raw)[:32]


def load_secret_cache() -> Dict[str, List[Dict[str, Any]]]:
    if not store.ENABLED:
        return {}
    doc = store.read_json(_secret_cache_path(), max_bytes=MAX_SECRET_CACHE_BYTES, reject_symlink=True)
    if not isinstance(doc, dict) or doc.get("format") != CACHE_FORMAT or not isinstance(doc.get("entries"), dict):
        return {}
    if not _verify_doc(doc):
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for k, v in doc["entries"].items():
        if isinstance(k, str) and isinstance(v, list):
            out[k] = [item for item in v if isinstance(item, dict)]
            if len(out) >= MAX_SECRET_CACHE_ENTRIES:
                break
    return out


def save_secret_cache(entries: Dict[str, List[Dict[str, Any]]]) -> None:
    if not store.ENABLED:
        return
    if len(entries) > MAX_SECRET_CACHE_ENTRIES:
        keys = list(entries.keys())[-MAX_SECRET_CACHE_ENTRIES:]
        entries = {k: entries[k] for k in keys}
    doc: Dict[str, Any] = {"format": CACHE_FORMAT, "entries": entries}
    doc["integrity"] = _sign_doc(doc)
    if doc["integrity"]:
        store.write_json(_secret_cache_path(), doc)
