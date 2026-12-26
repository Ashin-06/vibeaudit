"""Dependency checks: hallucinated packages (registry lookups), typosquats, new packages and known CVEs (OSV)."""
from __future__ import annotations

import datetime as dt
import functools
import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .files import Project, SourceFile
from .model import Finding
from .store import TimedCache, loads_json, loads_toml, open_safe_https, read_confined_bytes, validate_http_url

Emit = Callable[[Finding], None]
USER_AGENT = "vibeaudit (+https://github.com/Ashin-06/vibeaudit)"
TIMEOUT = 10
MAX_JSON_RESPONSE = 10 * 1024 * 1024
NEW_PACKAGE_DAYS = 30
REGISTRY_ECOSYSTEMS = ("PyPI", "npm", "Pub", "RubyGems")


def _read_confined_lock(root: Path, rel: str) -> str:
    try:
        return read_confined_bytes(root, Path(rel), MAX_LOCK_BYTES).decode("utf-8", errors="replace").replace("\r\n", "\n")
    except (OSError, PermissionError, ValueError):
        return ""


@dataclass
class Dep:
    name: str
    ecosystem: str  # "PyPI", "npm", "Pub", "RubyGems", "Go", "Maven", "crates.io", "NuGet", "Packagist"
    file: str
    line: int
    version: Optional[str] = None  # exact pinned version, when known
    checkable: bool = True  # False for private registries, git/file/url specs


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _load_popular(fn: str) -> List[str]:
    from .updater import _names, data_bytes

    return _names(data_bytes(fn))


_POPULAR: Dict[str, Tuple[Set[str], List[str]]] = {}


def popular(ecosystem: str) -> Tuple[Set[str], List[str]]:
    """(every known-popular name, the most popular names that typosquatters target)."""
    if ecosystem not in _POPULAR:
        names = _load_popular("pypi_top.txt.gz" if ecosystem == "PyPI" else "npm_top.txt.gz")
        if ecosystem == "PyPI":
            names = [pep503(n) for n in names]
        _POPULAR[ecosystem] = (set(names), names[:3000])
    return _POPULAR[ecosystem]


def edit_distance_one(a: str, b: str) -> bool:
    """True when a and b differ by one insert, delete, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def _adjacent_swap_or_repeat(a: str, b: str) -> bool:
    """True when `a` and `b` differ only by an adjacent swap, or `a` adds/drops one repeated character."""
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    short, long = (a, b) if len(a) < len(b) else (b, a)
    if len(long) - len(short) != 1:
        return False
    i = 0
    while i < len(short) and short[i] == long[i]:
        i += 1
    if not (short[i:] == long[i + 1:]):
        return False
    # Only flag single-char insertion/deletion when it duplicates an adjacent letter (expresss/express)
    # or is 6+ chars long; stops unrelated 5-char English words from colliding (flash/slash, chart/chat).
    return (i > 0 and long[i] == long[i - 1]) or (i + 1 < len(long) and long[i] == long[i + 1])


KNOWN_TYPOSQUATS: Dict[str, Dict[str, str]] = {
    "PyPI": {
        "reqeusts": "requests",
        "rquests": "requests",
        "requets": "requests",
        "urllib": "urllib3",
        "colourama": "colorama",
        "python-dateutils": "python-dateutil",
        "beautifulsoup": "beautifulsoup4",
        "scikitlearn": "scikit-learn",
        "dajngo": "django",
        "flaks": "flask",
        "fatsapi": "fastapi",
    },
    "npm": {
        "expresss": "express",
        "exprss": "express",
        "crossenv": "cross-env",
        "loadsh": "lodash",
        "lodahs": "lodash",
        "axois": "axios",
        "axioz": "axios",
        "babelcli": "babel-cli",
        "mongose": "mongoose",
        "reactt": "react",
    },
}


def typosquat_target(name: str, ecosystem: str) -> Optional[str]:
    if ecosystem not in ("PyPI", "npm"):
        return None
    known, targets = popular(ecosystem)
    key = pep503(name) if ecosystem == "PyPI" else name.lower()
    if key in known or len(key) < 5:
        return None
    curated = KNOWN_TYPOSQUATS.get(ecosystem, {}).get(key)
    if curated:
        return curated
    scoped = key.startswith("@")
    squashed = re.sub(r"[-_.]", "", key)
    # Use top 1000 packages for heuristic matching to avoid unrelated real words in the long tail (e.g. phpass)
    for t in targets[:1000]:
        if t.startswith("@") != scoped or len(t) < 5:
            continue
        if squashed == re.sub(r"[-_.]", "", t) and key != t:
            return t
        if len(key) < 6:
            if _adjacent_swap_or_repeat(key, t):
                return t
        elif len(key) >= 6:
            # For 6-char names, also avoid unrelated 1-char substitutions unless adjacent swap / insert / delete / 7+
            if len(key) != len(t) and _adjacent_swap_or_repeat(key, t):
                return t
            if len(key) >= 7 and edit_distance_one(key, t):
                return t
            if len(key) == 6 and _adjacent_swap_or_repeat(key, t):
                return t
    return None


# ------------------------------------------------------------------ parsing
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _line_of(sf: SourceFile, needle: str) -> int:
    rx = re.compile(r"(?<![\w.@/-])" + re.escape(needle) + r"(?![\w-])", re.I)
    for i, ln in enumerate(sf.lines, 1):
        if rx.search(ln):
            return i
    return 1


def parse_requirement(spec: str) -> Optional[Tuple[str, Optional[str]]]:
    spec = spec.split("#", 1)[0].split(";", 1)[0].strip()
    if not spec or spec.startswith("-") or "://" in spec or spec.startswith((".", "/", "git+")) or " @ " in spec:
        return None
    m = REQ_LINE.match(spec)
    if not m:
        return None
    rest = m.group(3).strip()
    pin = re.fullmatch(r"===?\s*([A-Za-z0-9.+!_-]+)", rest)
    return m.group(1), (pin.group(1) if pin else None)


def collect(project: Project) -> List[Dep]:
    """Every declared dependency. Computed once per project (the quality and dependency scanners both need
    it), and kept by a long-lived Project while the manifests and lockfiles it read are unchanged."""
    from . import files

    cached = getattr(project, "_deps", None)
    if cached is not None and files.still_valid(project, cached[0]):
        if files.READS is not None:
            files.READS.update(cached[0])  # a step that uses the result depends on what it was computed from
        return list(cached[1])
    reads: dict = {}
    saved, files.READS = files.READS, reads
    try:
        result = _collect(project)
    finally:
        files.READS = saved
    if saved is not None:
        saved.update(reads)
    project._deps = (reads, result)  # type: ignore[attr-defined]
    return list(result)


def _collect(project: Project) -> List[Dep]:
    deps: List[Dep] = []
    npm_private_scopes: Set[str] = set()
    for f in project.files:
        if f.rel.rsplit("/", 1)[-1] == ".npmrc" and f.text:
            npm_private_scopes |= set(re.findall(r"^\s*(@[\w-]+):registry\s*=", f.text, re.M))
    for f in project.files:
        name = f.rel.rsplit("/", 1)[-1]
        if name == "go.mod" and f.text is not None and not f.is_test:
            for mod, version, line, indirect in go_requires(f.text):
                if not indirect:
                    deps.append(Dep(mod, "Go", f.rel, line, version))
        if name == "composer.json" and f.text is not None and not f.is_test and "/vendor/" not in "/" + f.rel:
            locked = composer_locked(project, f.rel)
            for pkg, line in composer_dependencies(f.text):
                deps.append(Dep(pkg, "Packagist", f.rel, line, locked.get(pkg.lower())))
            continue
        if name == "Cargo.toml" and f.text is not None and not f.is_test:
            locked = cargo_locked(project, f.rel)
            for crate, line in cargo_dependencies(f.text):
                deps.append(Dep(crate, "crates.io", f.rel, line, locked.get(crate)))
            continue
        if name in ("pom.xml", "build.gradle", "build.gradle.kts") and f.text is not None and not f.is_test:
            deps.extend(Dep(mod, "Maven", f.rel, line, version) for mod, version, line in maven_dependencies(name, f.text))
            continue
        if is_gradle_catalog(name) and f.text is not None and not f.is_test:
            deps.extend(Dep(mod, "Maven", f.rel, line, exact or None)
                        for mod, _spec, exact, line in gradle_catalog_declared(f.text))
            continue
        if (name.endswith(".csproj") or name == "Directory.Packages.props") and f.text is not None and not f.is_test:
            deps.extend(Dep(pkg, "NuGet", f.rel, line, version) for pkg, version, line in nuget_dependencies(f.text))
            continue
        if name == "pubspec.yaml" and f.text is not None and not f.is_test:
            locked = pubspec_locked(project, f.rel)
            for pkg, pub_ver, line in pubspec_dependencies(f.text):
                deps.append(Dep(pkg, "Pub", f.rel, line, pub_ver or locked.get(pkg)))
            continue
        if name == "Gemfile" and f.text is not None and not f.is_test:
            locked = gemfile_locked(project, f.rel)
            for gem, gem_ver, line in gemfile_dependencies(f.text):
                deps.append(Dep(gem, "RubyGems", f.rel, line, gem_ver or locked.get(gem.lower())))
            continue
        requirements = bool(re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name) or re.search(r"(?:^|/)requirements/[^/]+\.txt$", f.rel))
        # the name first: only manifests are read, so a long-lived Project keeps the result while code changes
        if not (requirements or name in ("pyproject.toml", "package.json")) or f.is_test or f.text is None:
            continue
        if requirements:
            private = bool(re.search(r"^\s*(?:--index-url\b|-i\s)", f.text, re.M))  # PyPI replaced by another index
            for i, line_txt in enumerate(f.lines, 1):
                parsed = parse_requirement(line_txt)
                if parsed:
                    deps.append(Dep(parsed[0], "PyPI", f.rel, i, parsed[1], not private))
        elif name == "pyproject.toml":
            try:
                data = loads_toml(f.text)
            except (ValueError, TypeError):
                continue
            # Every level is checked for its type: a hand-edited or broken pyproject must not stop the scan.
            def strings(value) -> List[str]:
                return [s for s in value if isinstance(s, str)] if isinstance(value, list) else []

            table = _dict(data.get("project"))
            specs: List[str] = strings(table.get("dependencies"))
            for group in _dict(table.get("optional-dependencies")).values():
                specs += strings(group)
            for group in _dict(data.get("dependency-groups")).values():
                specs += strings(group)
            poetry = _dict(_dict(data.get("tool")).get("poetry"))
            pnames = list(_dict(poetry.get("dependencies")).keys())
            for grp in _dict(poetry.get("group")).values():
                pnames += list(_dict(_dict(grp).get("dependencies")).keys())
            specs += [n for n in pnames if n.lower() != "python"]
            own = pep503(str(table.get("name", "") or poetry.get("name", "")))
            for spec in specs:
                parsed = parse_requirement(str(spec))
                if parsed and pep503(parsed[0]) != own:
                    deps.append(Dep(parsed[0], "PyPI", f.rel, _line_of(f, parsed[0]), parsed[1]))
        elif name == "package.json":
            try:
                data = loads_json(f.text)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            locked = _npm_lock_versions(project, f)
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                section = data.get(key)
                if not isinstance(section, dict):
                    continue
                for dep, ver in section.items():
                    ver = str(ver)
                    real = dep
                    if ver.startswith("npm:"):
                        real = ver[4:].rsplit("@", 1)[0] if ver[4:].count("@") > (1 if ver[4:].startswith("@") else 0) else ver[4:]
                    ok = not re.match(r"(?:file|link|workspace|portal|git|git\+\w+|github|https?):", ver) and "/" not in ver.split("@")[0]
                    scope = real.split("/")[0] if real.startswith("@") else ""
                    if scope in npm_private_scopes:
                        ok = False
                    exact = locked.get(dep) or (ver if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.]+)?", ver) else None)
                    deps.append(Dep(real, "npm", f.rel, _line_of(f, '"' + dep + '"'), exact, ok))
    _fill_from_lockfiles(project, deps)
    return deps


PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")
JS_LOCKS = ("pnpm-lock.yaml", "yarn.lock", "bun.lock")


def _fill_from_lockfiles(project: Project, deps: List[Dep]) -> None:
    """Resolve exact versions from the lockfile next to each manifest, so OSV can check them."""
    cache: Dict[Tuple[str, str], Tuple[str, str]] = {}
    for d in deps:
        if d.version or not d.checkable:
            continue
        folder = d.file.rsplit("/", 1)[0] if "/" in d.file else ""
        for lock in (PY_LOCKS if d.ecosystem == "PyPI" else JS_LOCKS):
            key = (folder, lock)
            if key not in cache:
                path = project.root / folder / lock if folder else project.root / lock
                rel_lock = f"{folder}/{lock}" if folder else lock
                try:
                    from .files import file_signature

                    cache[key] = (lock, _read_confined_lock(project.root, rel_lock) if file_signature(path) else "")
                except OSError:
                    cache[key] = (lock, "")
            version = _locked_version(*cache[key], d)
            if version:
                d.version = version
                break


@functools.lru_cache(maxsize=8)
def _parsed_toml(text: str) -> Optional[dict]:
    """A lockfile parsed once, not once per dependency looked up in it (a poetry.lock takes seconds)."""
    try:
        return loads_toml(text)
    except (ValueError, TypeError):
        return None


@functools.lru_cache(maxsize=8)
def _parsed_json(text: str) -> object:
    try:
        return loads_json(text)
    except ValueError:
        return None


def _locked_version(lock: str, text: str, d: Dep) -> Optional[str]:
    if not text:
        return None
    name = re.escape(d.name)
    if lock in ("poetry.lock", "uv.lock", "pdm.lock"):
        toml_data = _parsed_toml(text)
        if toml_data is None:
            return None
        for pkg in toml_data.get("package", []) if isinstance(toml_data.get("package"), list) else []:
            if isinstance(pkg, dict) and pep503(str(pkg.get("name", ""))) == pep503(d.name) and isinstance(pkg.get("version"), str):
                return pkg["version"]
        return None
    if lock == "Pipfile.lock":
        json_data = _parsed_json(text)
        if json_data is None:
            return None
        for section in ("default", "develop"):
            for pkg, info in _dict(_dict(json_data).get(section)).items():
                if pep503(pkg) == pep503(d.name) and isinstance(_dict(info).get("version"), str):
                    return info["version"].lstrip("=")
        return None
    if lock == "pnpm-lock.yaml":
        for rx in (r"^\s+'?" + name + r"'?:\n\s+specifier: [^\n]*\n\s+version: '?([0-9][^\s('\n]*)",  # v6 / v9 importers
                   r"^\s+'?" + name + r"'?: '?([0-9][^\s('\n]*)",  # v5 importers
                   r"^\s+'?/?" + name + r"@([0-9][^:(\s']*)'?:"):  # packages section
            m = re.search(rx, text, re.M)
            if m:
                return m.group(1)
        return None
    if lock == "yarn.lock":
        m = re.search(r'^"?' + name + r'@[^\n]*:\n\s+version:? "?([0-9][^"\s]*)', text, re.M)
        return m.group(1) if m else None
    if lock == "bun.lock":
        m = re.search(r'"' + name + r'": \["' + name + r'@([0-9][^"]*)"', text)
        return m.group(1) if m else None
    return None


def _npm_lock_versions(project: Project, pkg: SourceFile) -> Dict[str, str]:
    base = pkg.rel.rsplit("/", 1)[0] + "/" if "/" in pkg.rel else ""
    rel = base + "package-lock.json"
    raw = _read_confined_lock(project.root, rel)
    if not raw:
        return {}
    try:
        data = loads_json(raw)
    except ValueError:
        return {}
    out: Dict[str, str] = {}
    if not isinstance(data, dict):
        return out
    for key, val in _dict(data.get("packages")).items():
        if key.startswith("node_modules/") and key.count("node_modules/") == 1 and isinstance(val, dict) and "version" in val:
            out[key[len("node_modules/"):]] = str(val["version"])
    for key, val in _dict(data.get("dependencies")).items():
        if isinstance(val, dict) and "version" in val:
            out.setdefault(key, str(val["version"]))
    return out


# ------------------------------------------------------------------ network
RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3
MAX_RETRY_AFTER = 10.0
BREAKER_THRESHOLD = 5  # consecutive transport failures before a host is considered down for this run


class _Breaker:
    """Stops hammering a host that is down, so an outage costs seconds, not minutes."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.failures: Dict[str, int] = {}

    def open(self, host: str) -> bool:
        with self.lock:
            return self.failures.get(host, 0) >= BREAKER_THRESHOLD

    def record(self, host: str, ok: bool) -> None:
        with self.lock:
            self.failures[host] = 0 if ok else self.failures.get(host, 0) + 1

    def reset(self) -> None:
        with self.lock:
            self.failures.clear()


BREAKER = _Breaker()


def _retry_after(err: urllib.error.HTTPError, attempt: int) -> float:
    try:
        value = float(err.headers.get("Retry-After", "")) if err.headers else -1.0
    except (TypeError, ValueError):
        value = -1.0
    if value < 0:
        value = 0.5 * (2 ** attempt)
    return min(value, MAX_RETRY_AFTER)


def _get_json(url: str, data: Optional[bytes] = None) -> Tuple[int, Optional[dict]]:
    """GET (or POST when `data` is given) a JSON document.

    Returns (status, document). status is the HTTP status, or 0 when the request could not be completed
    (timeout, DNS, connection reset, rate limited after retries, invalid JSON). The document is None
    unless a JSON object came back with status 200. Only a definite 404/410 means "does not exist".
    """
    validate_http_url(url)
    host = urllib.parse.urlsplit(url).netloc
    if BREAKER.open(host):
        return 0, None
    req = urllib.request.Request(  # noqa: S310 - scheme validated above
        url, data=data, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                 **({"Content-Type": "application/json"} if data else {})},
    )
    for attempt in range(MAX_ATTEMPTS):
        try:
            with open_safe_https(req, timeout=TIMEOUT) as resp:  # noqa: S310 - scheme and redirects validated
                status = getattr(resp, "status", 200)
                raw = resp.read(MAX_JSON_RESPONSE + 1)
                if len(raw) > MAX_JSON_RESPONSE:
                    raise ValueError("JSON response exceeds size limit")
                doc = loads_json(raw.decode("utf-8"))
            BREAKER.record(host, True)
            if status == 200 and isinstance(doc, dict):
                return status, doc
            return 0, None
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                BREAKER.record(host, True)
                return e.code, None
            if e.code not in RETRY_STATUS or attempt == MAX_ATTEMPTS - 1:
                BREAKER.record(host, e.code not in RETRY_STATUS)
                return 0, None
            time.sleep(_retry_after(e, attempt))
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
            if attempt == MAX_ATTEMPTS - 1 or BREAKER.open(host):
                BREAKER.record(host, False)
                return 0, None
            time.sleep(0.5 * (2 ** attempt))
    return 0, None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


REGISTRY_CACHE = TimedCache("registry.json", 24 * 3600)
OSV_CACHE = TimedCache("osv.json", 24 * 3600)


def save_caches() -> None:
    REGISTRY_CACHE.save()
    OSV_CACHE.save()


def registry_info(dep: Dep) -> Tuple[str, Optional[dt.datetime], str]:
    """Return (status, first_release, note); status is ok | missing | malware | error.

    Answers are cached for a day; "missing" only for an hour, because a name can be registered at any time."""
    key = f"{dep.ecosystem}:{pep503(dep.name) if dep.ecosystem == 'PyPI' else dep.name.lower()}"
    hit = REGISTRY_CACHE.get(key)
    if isinstance(hit, list) and len(hit) == 3 and (hit[0] != "missing" or REGISTRY_CACHE.get(key, ttl=3600) is not None):
        return str(hit[0]), _parse_time(hit[1]), str(hit[2])
    status, first, note = _registry_lookup(dep)
    if status != "error":
        REGISTRY_CACHE.put(key, [status, first.isoformat() if first else None, note])
    return status, first, note


def _registry_lookup(dep: Dep) -> Tuple[str, Optional[dt.datetime], str]:
    if dep.ecosystem == "PyPI":
        code, data = _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(pep503(dep.name))}/json")
        if code in (404, 410):
            return "missing", None, ""
        if not data:
            return "error", None, ""
        times = []
        for files in _dict(data.get("releases")).values():
            for f in files if isinstance(files, list) else []:
                if isinstance(f, dict) and isinstance(f.get("upload_time_iso_8601"), str):
                    times.append(f["upload_time_iso_8601"])
        return "ok", _parse_time(min(times) if times else None), ""
    if dep.ecosystem == "Pub":
        code, data = _get_json(f"https://pub.dev/api/packages/{urllib.parse.quote(dep.name)}")
        if code in (404, 410):
            return "missing", None, ""
        if not data:
            return "error", None, ""
        times = [v["published"] for v in (data.get("versions") or [])
                 if isinstance(v, dict) and isinstance(v.get("published"), str)]
        latest = _dict(data.get("latest")).get("published")
        first = min(times) if times else (latest if isinstance(latest, str) else None)
        return "ok", _parse_time(first), ""
    if dep.ecosystem == "RubyGems":
        code, data = _get_json(f"https://rubygems.org/api/v1/gems/{urllib.parse.quote(dep.name)}.json")
        if code in (404, 410):
            return "missing", None, ""
        if not data:
            return "error", None, ""
        created = data.get("created_at") or data.get("version_created_at")
        return "ok", _parse_time(created if isinstance(created, str) else None), ""
    code, data = _get_json("https://registry.npmjs.org/" + urllib.parse.quote(dep.name, safe="@"))
    if code in (404, 410):
        return "missing", None, ""
    if not data:
        return "error", None, ""
    latest = str(_dict(data.get("dist-tags")).get("latest", ""))
    if latest == "0.0.1-security" or "security holding" in str(data.get("description", "")).lower():
        return "malware", None, "removed from npm for security reasons (malware)"
    created = _dict(data.get("time")).get("created")
    return "ok", _parse_time(created if isinstance(created, str) else None), ""


def _parse_time(s: Optional[str]) -> Optional[dt.datetime]:
    if not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


OSV_SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def osv_lookup(deps: List[Dep]) -> Dict[Tuple[str, str, str], List[dict]]:
    pinned = [d for d in deps if d.version and d.checkable]
    uniq: List[Tuple[str, str, str]] = sorted({(d.ecosystem, d.name, d.version) for d in pinned if d.version})
    out: Dict[Tuple[str, str, str], List[dict]] = {}
    if not uniq:
        return out
    ids_for: Dict[Tuple[str, str, str], List[str]] = {}
    for i in range(0, len(uniq), 500):
        chunk = uniq[i:i + 500]
        body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]}).encode()
        _code, data = _get_json("https://api.osv.dev/v1/querybatch", body)
        results = data.get("results") if data else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ConnectionError("OSV query failed")
        for key, res in zip(chunk, results, strict=True):
            vulns = _dict(res).get("vulns")
            ids = [str(v["id"]) for v in vulns if isinstance(v, dict) and "id" in v] if isinstance(vulns, list) else []
            if ids:
                ids_for[key] = ids
    all_ids = sorted({i for ids in ids_for.values() for i in ids})[:200]
    details: Dict[str, object] = {i: OSV_CACHE.get(i) for i in all_ids}
    todo = [i for i, d in details.items() if not isinstance(d, dict)]
    with ThreadPoolExecutor(8) as ex:
        fetched = dict(zip(todo, ex.map(lambda i: _get_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(i)}")[1], todo), strict=True))
    for vid, doc in fetched.items():
        details[vid] = doc
        if isinstance(doc, dict):
            # only what the report uses: an advisory body can be tens of kilobytes
            OSV_CACHE.put(vid, {k: doc[k] for k in ("id", "summary", "affected", "database_specific", "severity") if k in doc})
    for key, ids in ids_for.items():
        out[key] = [d if isinstance(d, dict) else {"id": vid} for vid in ids for d in (details.get(vid),)]
    return out


def _fixed_versions(vuln: dict, name: str, ecosystem: str = "") -> List[str]:
    fixed = []
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if str(pkg.get("name", "")).lower() not in (name.lower(), pep503(name)):
            continue
        if ecosystem and pkg.get("ecosystem") and pkg.get("ecosystem") != ecosystem:
            continue
        for rng in aff.get("ranges", []) or []:
            fixed += [ev["fixed"] for ev in rng.get("events", []) if "fixed" in ev]
    return fixed


# ------------------------------------------------------------------ checks
class DepScanner:
    def __init__(self, project: Project, emit: Emit, offline: bool, risk_signals: bool = False):
        self.p = project
        self.emit = emit
        self.offline = offline
        self.risk_signals = risk_signals and not offline
        self.notes: List[str] = []

    def add(self, dep: Dep, rule: str, msg: str, sev: str = "", confidence: str = "", reach: str = "") -> None:
        sf = self.p.get(dep.file)
        self.emit(Finding(rule, dep.file, dep.line, msg, sev, sf.line(dep.line).strip() if sf else "",
                          confidence=confidence or "high", dependency_reachability=reach))

    def run(self) -> None:
        try:
            self._run()
        finally:
            save_caches()

    def _run(self) -> None:
        deps = collect(self.p)
        if not deps:
            return
        from . import feed

        known_slop = feed.slopsquatted()  # works offline: the list ships with the package
        slopped = set()
        for d in deps:
            entry = known_slop.get((d.ecosystem, feed.norm(d.name, d.ecosystem))) if d.checkable else None
            if entry is not None:
                self.add(d, "DEP001", f"`{d.name}` is a known slopsquatted name: {entry['note']}.")
                slopped.add((d.ecosystem, d.name))
        squats: Dict[Tuple[str, str], str] = {}
        for d in deps:
            if not d.checkable or (d.ecosystem, d.name) in slopped or d.ecosystem not in ("PyPI", "npm"):
                continue
            target = typosquat_target(d.name, d.ecosystem)
            if target:
                squats[(d.ecosystem, d.name)] = target
        if self.offline:
            for d in deps:
                if (d.ecosystem, d.name) in squats:
                    k_norm = pep503(d.name) if d.ecosystem == "PyPI" else d.name.lower()
                    curated = k_norm in KNOWN_TYPOSQUATS.get(d.ecosystem, {})
                    self.add(d, "DEP002", f"`{d.name}` is one character away from the popular package `{squats[(d.ecosystem, d.name)]}`.",
                             sev="medium" if curated else "low", confidence="medium" if curated else "low")
            from . import bundle

            trans = locked_packages(self.p, deps)
            found, missing = bundle.offline_vulns(deps + trans)
            used = sorted({d.ecosystem for d in deps if d.version and d.checkable} - set(missing))
            if used:
                self.notes.append("Offline: known vulnerabilities checked against the imported OSV index ("
                                  + ", ".join(f"{e} from {bundle.index_age(e)}" for e in used) + ").")
            if missing:
                self.notes.append(f"Offline: known vulnerabilities of {', '.join(missing)} packages were not checked "
                                  "(import a bundle made with `vibeaudit update --export FILE --osv ...`).")
            self._report_vulns(deps, found)
            self._report_vulns(trans, found, transitive=True)
            return
        known_pypi, _ = popular("PyPI")
        known_npm, _ = popular("npm")
        to_check = sorted({(d.ecosystem, d.name) for d in deps if d.checkable and d.ecosystem in REGISTRY_ECOSYSTEMS
                           and (d.ecosystem, d.name) not in slopped and not (
            (d.ecosystem == "PyPI" and pep503(d.name) in known_pypi) or (d.ecosystem == "npm" and d.name.lower() in known_npm))})
        by_key = {(d.ecosystem, d.name): d for d in deps}
        BREAKER.reset()
        with ThreadPoolExecutor(8) as ex:
            infos = dict(zip(to_check, ex.map(lambda k: registry_info(by_key[k]), to_check), strict=True))
        errors = sum(1 for s, _t, _n in infos.values() if s == "error")
        if errors:
            self.notes.append(f"{errors} registry lookups failed (network); those packages were not verified.")
        now = dt.datetime.now(dt.timezone.utc)
        for d in deps:
            key = (d.ecosystem, d.name)
            if key in slopped:
                continue
            status, first, note = infos.get(key, ("ok", None, ""))
            if status == "missing":
                self.add(d, "DEP001", f"`{d.name}` does not exist on {d.ecosystem}.")
                continue
            if status == "malware":
                self.add(d, "DEP001", f"`{d.name}` was {note}.")
                continue
            if key in squats:
                old = first is not None and (now - first).days > 2 * 365
                self.add(d, "DEP002", f"`{d.name}` is one character away from the popular package `{squats[key]}`.",
                         "low" if old else "", confidence="low" if old else "high")
            if first is not None and (now - first).days < NEW_PACKAGE_DAYS:
                self.add(d, "DEP003", f"`{d.name}` was first published {max(0, (now - first).days)} days ago.")
        from . import supplychain

        supplychain.private_names(deps, infos, self.add)
        if self.risk_signals:
            self.notes += supplychain.risk_signals(self.p, deps, self.add, lambda sf, line, rule, msg: self.emit(
                Finding(rule, sf.rel, line, msg, "", sf.line(line).strip()[:200])))
        try:
            vulns = osv_lookup(deps)
        except ConnectionError:
            self.notes.append("OSV vulnerability lookup failed (network); known CVEs were not checked.")
            return
        self._report_vulns(deps, vulns)
        trans = locked_packages(self.p, deps)
        try:
            vulns = osv_lookup(trans) if trans else {}
        except ConnectionError:
            self.notes.append("OSV lookup of the lockfiles' transitive dependencies failed (network); they were not checked.")
            return
        self._report_vulns(trans, vulns, transitive=True)

    def _report_vulns(self, deps: List[Dep], vulns: Dict[Tuple[str, str, str], List[dict]], transitive: bool = False) -> None:
        reported = set()
        index = ImportIndex(self.p) if any(k in vulns for k in ((d.ecosystem, d.name, d.version or "") for d in deps)) else None
        for d in deps:
            key = (d.ecosystem, d.name, d.version or "")
            if key not in vulns or (d.file, key) in reported:
                continue
            reported.add((d.file, key))
            items = vulns[key]
            sev = "low"
            for v in items:
                s = OSV_SEV.get(str((v.get("database_specific") or {}).get("severity", "")).upper(), "high")
                sev = s if ["critical", "high", "medium", "low"].index(s) < ["critical", "high", "medium", "low"].index(sev) else sev
            ids = ", ".join(sorted(v.get("id", "?") for v in items)[:6]) + (" ..." if len(items) > 6 else "")
            fix = _upgrade_target(items, d)
            reach, why = index.reachability(d, items, transitive) if index else ("unknown", "")
            note = f" Reachability: {reach}{f' ({why})' if why else ''}."
            if transitive:
                fix = f" Version {fix} fixes them." if fix else ""
                self.add(d, "DEP009", f"{d.name} {d.version}, installed as a dependency of another package, has {len(items)} "
                                      f"known {_vulns(len(items))} ({ids}).{fix} Update the package that pulls it in, or pin "
                                      "a fixed version with an override (npm `overrides`, pnpm/yarn `resolutions`, a "
                                      "constraint for Python)." + note, sev, reach=reach)
                continue
            fix = f" Upgrade to at least {fix}." if fix else ""
            self.add(d, "DEP004", f"{d.name} {d.version} has {len(items)} known {_vulns(len(items))} ({ids}).{fix}{note}",
                     sev, reach=reach)


# ------------------------------------------------------------------ reachability of vulnerable dependencies
# Module level: does non-test project code import the package? Symbol level, where the advisory names the affected
# functions (Go vulndb `imports[].symbols`, RustSec `affects.functions`, `affected_functions`): does the code that
# imports it mention one of them? Unreachable is a lower-priority label, never a suppression.
# Limitation: textual import and symbol matching, no call graph; a package loaded only through a framework, plugin
# entry point or CLI reads as unreachable. Upgrade path: resolve calls with the interprocedural engine.
_IMPORT_RX = {
    "PyPI": re.compile(r"^[ \t]*(?:from[ \t]+([A-Za-z_]\w*)|import[ \t]+([A-Za-z_][\w. \t,]*))", re.M),
    "npm": re.compile(r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s+)['"]([^'"./][^'"]*)['"]""", re.M),
    "Go": re.compile(r'"([\w.~-]+(?:/[\w.~-]+)+)"'),
    "crates.io": re.compile(r"\b(?:use|extern\s+crate)\s+([a-z_]\w*)|\b([a-z_]\w*)::"),
    "Pub": re.compile(r"package:([a-z_]\w*)/"),
    "RubyGems": re.compile(r"""\brequire\s*\(?\s*['"]([\w./-]+)['"]"""),
}
_SOURCE_EXT = {"PyPI": (".py",), "npm": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"),
               "Go": (".go",), "crates.io": (".rs",), "Pub": (".dart",), "RubyGems": (".rb",)}


def _module_keys(ecosystem: str, m: "re.Match[str]") -> List[str]:
    if ecosystem == "PyPI":
        if m.group(1):
            return [m.group(1)]
        return [part.split()[0].split(".")[0] for part in m.group(2).split(",") if part.strip()]
    raw = next(g for g in m.groups() if g)
    if ecosystem == "npm":
        parts = raw.split("/")
        return ["/".join(parts[:2]) if raw.startswith("@") else parts[0]]
    if ecosystem == "RubyGems":
        return [raw, raw.split("/")[0]]
    return [raw]


class ImportIndex:
    """Which project files import which modules, per ecosystem, read once per scan."""

    def __init__(self, project: Project):
        self.p = project
        self._by_eco: Dict[str, Dict[str, Set[str]]] = {}

    def modules(self, ecosystem: str) -> Optional[Dict[str, Set[str]]]:
        """module key -> non-test files importing it; None when vibeaudit cannot read that ecosystem's imports."""
        if ecosystem not in _IMPORT_RX:
            return None
        if ecosystem not in self._by_eco:
            found: Dict[str, Set[str]] = {}
            for sf in self.p.files:
                if sf.is_test or not sf.rel.lower().endswith(_SOURCE_EXT[ecosystem]) or not sf.text:
                    continue
                for m in _IMPORT_RX[ecosystem].finditer(sf.text):
                    for key in _module_keys(ecosystem, m):
                        found.setdefault(key, set()).add(sf.rel)
            self._by_eco[ecosystem] = found
        return self._by_eco[ecosystem]

    def importers(self, d: Dep) -> Optional[Set[str]]:
        mods = self.modules(d.ecosystem)
        if mods is None:
            return None
        out: Set[str] = set()
        for key, files in mods.items():
            if _imports_package(d.ecosystem, key, d.name):
                out |= files
        return out

    def reachability(self, d: Dep, advisories: List[dict], transitive: bool = False) -> Tuple[str, str]:
        files = self.importers(d)
        if files is None:
            return "unknown", f"vibeaudit does not read {d.ecosystem} imports"
        if not files:
            if transitive:
                return "unknown", "no project code imports it directly; it may run through the package that pulls it in"
            return "unreachable", ("no project code imports it; it may still load through a framework, plugin or CLI, "
                                   "so it stays reported")
        symbols = [_affected_symbols(v, d.name) for v in advisories]
        if any(not s for s in symbols):  # an advisory without symbols: module level is the best we can say
            return "reachable", f"imported by {_first(files)}"
        texts = {f: (self.p.get(f).text or "") for f in files}  # type: ignore[union-attr]
        for names in symbols:
            for sym in sorted(names):
                for f, text in sorted(texts.items()):
                    if re.search(rf"\b{re.escape(sym)}\b", text):
                        return "reachable", f"{f} references the affected `{sym}`"
        listed = sorted({s for names in symbols for s in names})
        return "unreachable", (f"imported by {_first(files)}, but no reference to the affected "
                               f"{', '.join(f'`{s}`' for s in listed[:5])}")


def _first(files: Set[str]) -> str:
    first = sorted(files)[0]
    return first + (f" and {len(files) - 1} more" if len(files) > 1 else "")


def _imports_package(ecosystem: str, key: str, name: str) -> bool:
    if ecosystem == "PyPI":
        from .qualityscan import IMPORT_TO_DIST
        dist = pep503(name)
        if dist in {pep503(key), pep503("python-" + key), pep503(key + "-python"), pep503("py" + key)}:
            return True
        return any(dist == pep503(c) or (c.endswith("*") and dist.startswith(pep503(c[:-1])))
                   for c in IMPORT_TO_DIST.get(key, ()))
    if ecosystem == "Go":
        return key == name or key.startswith(name + "/")
    if ecosystem == "crates.io":
        return key == name.replace("-", "_")
    if ecosystem == "RubyGems":
        return key in (name, name.replace("-", "/"))
    return key == name


def _affected_symbols(vuln: dict, name: str) -> Set[str]:
    """Function or method names the advisory says are vulnerable; empty when it names none."""
    out: Set[str] = set()
    for aff in vuln.get("affected", []) or []:
        pkg = _dict(aff.get("package"))
        if pkg.get("name") and pkg.get("name") != name:
            continue
        spec = _dict(aff.get("ecosystem_specific"))
        raw: List[str] = []
        for imp in spec.get("imports", []) or []:
            raw += [str(s) for s in (_dict(imp).get("symbols") or [])]
        raw += [str(s) for s in (_dict(spec.get("affects")).get("functions") or [])]
        raw += [str(s) for s in (spec.get("affected_functions") or [])]
        for s in raw:
            last = re.split(r"::|\.", s)[-1]
            if re.fullmatch(r"[A-Za-z_]\w*", last):
                out.add(last)
    return out


def _vulns(n: int) -> str:
    return "vulnerability" if n == 1 else "vulnerabilities"


def _upgrade_target(items: List[dict], d: Dep) -> Optional[str]:
    """Smallest version that fixes every advisory: per advisory the first fix above the current
    version (stable releases preferred), then the highest of those."""
    current = _vkey(d.version or "0")
    needed = []
    for v in items:
        later = [f for f in _fixed_versions(v, d.name, d.ecosystem) if _vkey(f) > current]
        stable = [f for f in later if re.fullmatch(r"[\d.]+", f)]
        pool = stable or later
        if pool:
            needed.append(min(pool, key=_vkey))
    return max(needed, key=_vkey) if needed else None


def _vkey(v: str) -> Tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", v))


# ------------------------------------------------------------------ Composer (PHP)
def composer_dependencies(text: str) -> List[Tuple[str, int]]:
    """(package, line) of a composer.json's `require` (not `require-dev`; not php, ext-* or lib-* platform packages)."""
    data = _dict(_parsed_json(text))
    out: List[Tuple[str, int]] = []
    start = text.find('"require"')
    for pkg in _dict(data.get("require")):
        if not isinstance(pkg, str) or "/" not in pkg:
            continue  # php, ext-json, composer-plugin-api
        at = text.find('"' + pkg + '"', max(0, start))
        out.append((pkg, text.count("\n", 0, at) + 1 if at >= 0 else 1))
    return out


def _composer_lock(text: str) -> List[Tuple[str, str, int]]:
    """(name, version without a leading v, offset) of every non-dev package in a composer.lock."""
    data = _dict(_parsed_json(text))
    out: List[Tuple[str, str, int]] = []
    for pkg in data.get("packages") or []:
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
            version = pkg["version"][1:] if pkg["version"].startswith("v") else pkg["version"]
            out.append((pkg["name"], version, max(0, text.find('"name": "' + pkg["name"] + '"'))))
    return out


def composer_locked(project: Project, manifest: str) -> Dict[str, str]:
    """Package (lower case) -> locked version, from the composer.lock beside the manifest."""
    lock = project.get("/".join(manifest.split("/")[:-1] + ["composer.lock"]))
    if lock is None or not lock.text:
        return {}
    return {n.lower(): v for n, v, _off in _composer_lock(lock.text)}


# ------------------------------------------------------------------ Cargo (Rust)
CARGO_SECTION = re.compile(r"^\[(?:target\.[^\]]+\.)?(dependencies|dev-dependencies|build-dependencies|workspace\.dependencies)\]\s*$", re.M)
CARGO_LOCK_PACKAGE = re.compile(r'^\[\[package\]\]\s*\nname\s*=\s*"([^"\n]+)"\s*\nversion\s*=\s*"([^"\n]+)"(?:\s*\nsource\s*=\s*"([^"\n]*)")?', re.M)


def cargo_dependencies(text: str) -> List[Tuple[str, int]]:
    """(crate, line) of the runtime dependencies of a Cargo.toml (not dev- or build-dependencies; not path or
    git dependencies, which are not on crates.io; a `package = "..."` rename uses the real crate name)."""
    out: List[Tuple[str, int]] = []
    sections = list(CARGO_SECTION.finditer(text))
    for s in sections:
        if s.group(1) in ("dev-dependencies", "build-dependencies"):
            continue
        end = text.find("\n[", s.end())
        block = text[s.end():end if end >= 0 else len(text)]
        for m in re.finditer(r'(?m)^[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*(.+)$', block):
            value = m.group(2)
            if re.search(r"\b(?:path|git)\s*=", value) or re.search(r"\bworkspace\s*=\s*true", value):
                continue
            renamed = re.search(r'\bpackage\s*=\s*"([^"]+)"', value)
            out.append((renamed.group(1) if renamed else m.group(1), text.count("\n", 0, s.end() + m.start()) + 1))
    return out


def _cargo_lock(text: str) -> List[Tuple[str, str, int, bool]]:
    """(name, version, offset, from a registry) of every package in a Cargo.lock."""
    return [(m.group(1), m.group(2), m.start(), bool(m.group(3) and m.group(3).startswith("registry+")))
            for m in CARGO_LOCK_PACKAGE.finditer(text)]


def cargo_locked(project: Project, manifest: str) -> Dict[str, str]:
    """Crate -> locked version, from the Cargo.lock beside the manifest or in a parent folder (a workspace)."""
    parts = manifest.split("/")[:-1]
    for k in range(len(parts), -1, -1):
        lock = project.get("/".join(parts[:k] + ["Cargo.lock"]))
        if lock is not None and lock.text:
            out: Dict[str, str] = {}
            for name, version, _off, registry in _cargo_lock(lock.text):
                if registry:
                    out.setdefault(name, version)
            return out
    return {}


# ------------------------------------------------------------------ transitive dependencies (DEP009)
LOCK_MANIFESTS = {"package.json": "npm", "pyproject.toml": "PyPI", "Pipfile": "PyPI", "go.mod": "Go", "Cargo.toml": "crates.io",
                  "composer.json": "Packagist", "pubspec.yaml": "Pub", "Gemfile": "RubyGems"}
LOCKS = {"npm": ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"),
         "PyPI": ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"),
         "Go": ("go.mod",),  # its `// indirect` requirements
         "crates.io": ("Cargo.lock",),
         "Packagist": ("composer.lock",),
         "Pub": ("pubspec.lock",),
         "RubyGems": ("Gemfile.lock",)}
MAX_LOCK_BYTES = 30_000_000


def locked_packages(project: Project, direct: List[Dep]) -> List[Dep]:
    """Packages installed through a lockfile that no manifest names: the transitive dependencies. Packages the
    lockfile marks as development-only are left out. One Dep per (lockfile, name, version)."""
    from .files import file_signature

    direct_names = {(d.ecosystem, pep503(d.name) if d.ecosystem == "PyPI" else d.name) for d in direct}
    out: List[Dep] = []
    folders = sorted({(f.rel.rsplit("/", 1)[0] if "/" in f.rel else "", LOCK_MANIFESTS[f.rel.rsplit("/", 1)[-1]])
                      for f in project.files if f.rel.rsplit("/", 1)[-1] in LOCK_MANIFESTS})
    for folder, eco in folders:
        for lock in LOCKS[eco]:
            path = project.root / folder / lock if folder else project.root / lock
            rel = f"{folder}/{lock}" if folder else lock
            try:
                if not file_signature(path) or path.stat().st_size > MAX_LOCK_BYTES:
                    continue
            except OSError:
                continue
            text = _read_confined_lock(project.root, rel)
            if not text:
                continue
            seen: Set[Tuple[str, str]] = set()
            for name, version, line in _lock_entries(lock, text):
                key = pep503(name) if eco == "PyPI" else name
                if (eco, key) in direct_names or (key, version) in seen or not re.match(r"v?\d", version):
                    continue
                seen.add((key, version))
                out.append(Dep(name, eco, rel, line, version))
            break  # one lockfile per folder, as the package manager uses
    return out


def _line_at(offsets: List[int], off: int) -> int:
    import bisect

    return bisect.bisect_right(offsets, off) + 1


def _lock_entries(lock: str, text: str) -> List[Tuple[str, str, int]]:
    """(name, version, line) of every non-development package in a lockfile."""
    newlines = [m.start() for m in re.finditer("\n", text)]
    if lock == "Cargo.lock":
        return [(n, v, _line_at(newlines, off)) for n, v, off, registry in _cargo_lock(text) if registry]
    if lock == "composer.lock":
        return [(n, v, _line_at(newlines, off)) for n, v, off in _composer_lock(text)]
    line = functools.partial(_line_at, newlines)
    out: List[Tuple[str, str, int]] = []
    if lock == "package-lock.json":
        data = _dict(_parsed_json(text))
        where = {m.group(1): m.start() for m in re.finditer(r'(?m)^\s*"((?:[^"\n]*/)?node_modules/[^"\n]+)":\s*\{', text)}
        for key, val in _dict(data.get("packages")).items():
            if "node_modules/" not in key or not isinstance(val, dict) or val.get("dev") or val.get("devOptional") or val.get("link"):
                continue
            version = val.get("version")
            if isinstance(version, str):
                out.append((key.rsplit("node_modules/", 1)[1], version, line(where.get(key, 0))))
    elif lock in ("poetry.lock", "uv.lock", "pdm.lock"):
        data = _parsed_toml(text) or {}
        starts = [m.start() for m in re.finditer(r"(?m)^\[\[package\]\]", text)]
        for i, pkg in enumerate(data.get("package", []) if isinstance(data.get("package"), list) else []):
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str) or not isinstance(pkg.get("version"), str):
                continue
            groups = pkg.get("groups")
            if pkg.get("category") == "dev" or (isinstance(groups, list) and groups and not {"main", "default"} & set(groups)):
                continue
            out.append((pkg["name"], pkg["version"], line(starts[i]) if i < len(starts) else 1))
    elif lock == "Pipfile.lock":
        default_at = max(text.find('"default"'), 0)
        for name, info in _dict(_dict(_parsed_json(text)).get("default")).items():
            version = _dict(info).get("version")
            if isinstance(version, str):
                m = re.compile(r'(?m)^\s*"%s":\s*\{' % re.escape(name)).search(text, default_at)
                out.append((name, version.lstrip("="), line(m.start()) if m else 1))
    elif lock == "pnpm-lock.yaml":
        start = re.search(r"(?m)^packages:\s*$", text)
        if start:
            end = re.search(r"(?m)^\S", text[start.end():])
            section = start.end() + (end.start() if end else len(text) - start.end())
            for m in re.finditer(r"(?m)^  '?/?((?:@[^@/\s']+/)?[^@/\s'(]+)[@/](\d[^\s:'()]*)[^\n]*:[ \t]*\n((?:    [^\n]*\n){0,40})",
                                 text[start.end():section]):
                if re.search(r"(?m)^    dev: true$", m.group(3)):
                    continue
                out.append((m.group(1), m.group(2), line(start.end() + m.start())))
    elif lock == "yarn.lock":
        for m in re.finditer(r'(?m)^"?((?:@[^@/\s"]+/)?[^@\s"]+)@[^\n]*:\n(?:  [^\n]*\n){0,3}?  version:? "?(\d[^"\s]*)', text):
            if "use.local" not in m.group(2):  # a workspace package
                out.append((m.group(1), m.group(2), line(m.start())))
    elif lock == "go.mod":
        out.extend((mod, version, line) for mod, version, line, indirect in go_requires(text) if indirect)
    elif lock == "bun.lock":
        for m in re.finditer(r'(?m)^\s*"[^"\n]+":\s*\[\s*"((?:@[^@/"]+/)?[^@"]+)@(\d[^"]*)"', text):
            out.append((m.group(1), m.group(2), line(m.start())))
    elif lock == "pubspec.lock":
        return [(n, v, _line_at(newlines, off)) for n, v, off, is_dev in _pubspec_lock(text) if not is_dev]
    elif lock == "Gemfile.lock":
        return [(n, v, _line_at(newlines, off)) for n, v, off in _gemfile_lock(text)]
    return out


GO_REQUIRE = re.compile(r"^[ \t]*(?:require[ \t]+)?([\w.~-]+(?:/[\w.~-]+)*)[ \t]+(v[\w.+-]+)[ \t]*(//[ \t]*indirect\b)?", re.M)


def go_requires(text: str) -> List[Tuple[str, str, int, bool]]:
    """(module, version, line, indirect) of every `require` in a go.mod, single-line or in a block."""
    out: List[Tuple[str, str, int, bool]] = []
    lines = text.splitlines()
    in_block = False
    for n, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith("require") and line.endswith("("):
            in_block = True
            continue
        if in_block and line.startswith(")"):
            in_block = False
            continue
        if in_block or line.startswith("require "):
            m = GO_REQUIRE.match(raw)
            if m:
                out.append((m.group(1), m.group(2), n, bool(m.group(3))))
    return out


# ------------------------------------------------------------------ Maven and Gradle (Java and Kotlin)
POM_DEP = re.compile(r"<dependency>(.*?)</dependency>", re.S)
POM_PROP = re.compile(r"<properties>(.*?)</properties>", re.S)
GRADLE_DEP = re.compile(
    r"""^[ \t]*(implementation|api|compile|runtimeOnly|compileOnly|kapt|annotationProcessor|testImplementation)[ \t]*\(?[ \t]*["']([\w.\-]+):([\w.\-]+)(?::([\w.\-+]+))?["']""",
    re.M)


def _tag(block: str, name: str) -> str:
    m = re.search(r"<%s>\s*([^<]{1,200}?)\s*</%s>" % (name, name), block)
    return m.group(1) if m else ""


def maven_declared(name: str, text: str) -> List[Tuple[str, str, int, bool]]:
    """(group:artifact, version as written, line, test or provided) of every dependency of a pom.xml or build.gradle(.kts).
    ${properties} are resolved; a managed version (from a BOM or a parent) is empty, an unknown property stays `${...}`."""
    out: List[Tuple[str, str, int, bool]] = []
    if name == "pom.xml":
        props: Dict[str, str] = {}
        for pm in POM_PROP.finditer(text):
            props.update({k: v.strip() for k, v in re.findall(r"<([\w.\-]+)>([^<]{1,100})</\1>", pm.group(1))})
        for m in POM_DEP.finditer(text):
            block = m.group(1)
            group, artifact, version = _tag(block, "groupId"), _tag(block, "artifactId"), _tag(block, "version")
            version = re.sub(r"\$\{([\w.\-]+)\}", lambda x: props.get(x.group(1), x.group(0)), version)
            if group and artifact:
                out.append((f"{group}:{artifact}", version, text.count("\n", 0, m.start()) + 1,
                            _tag(block, "scope") in ("test", "provided", "system")))
        return out
    for m in GRADLE_DEP.finditer(text):
        out.append((f"{m.group(2)}:{m.group(3)}", m.group(4) or "", text.count("\n", 0, m.start()) + 1, "test" in m.group(1).lower()))
    return out


def maven_dependencies(name: str, text: str) -> List[Tuple[str, str, int]]:
    """(group:artifact, version, line) of the pinned, non-test dependencies of a pom.xml or build.gradle(.kts).
    Versions from ${properties} are resolved; managed versions (from a BOM or a parent) are left out."""
    return [(mod, version, line) for mod, version, line, dev in maven_declared(name, text)
            if not dev and re.match(r"\d", version) and "${" not in version]


MAVEN_EXACT_VERSION = re.compile(r"\d[\w.-]*")


def is_gradle_catalog(name: str) -> bool:
    """True for Gradle Version Catalog files (`libs.versions.toml`, `*.versions.toml`)."""
    return len(name) > len(".versions.toml") and name.endswith(".versions.toml")


def _strip_toml_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _toml_catalog_lines(text: str) -> Dict[Tuple[str, str], int]:
    """(section, alias) -> 1-based line number for `[libraries]` and `[plugins]` entries in a Gradle version catalog."""
    out: Dict[Tuple[str, str], int] = {}
    section = ""
    for n, raw in enumerate(text.splitlines(), 1):
        body = raw.strip()
        if not body or body.startswith("#"):
            continue
        if body.startswith("[") and not body.startswith("[["):
            close = body.find("]")
            if close <= 1:
                continue
            header = body[1:close].strip()
            section = header
            head, dot, rest = header.partition(".")
            head_clean = _strip_toml_quotes(head)
            if dot and head_clean in ("libraries", "plugins"):
                alias = _strip_toml_quotes(rest.partition(".")[0])
                if alias:
                    out.setdefault((head_clean, alias), n)
            continue
        if section in ("libraries", "plugins") and "=" in body:
            lhs = body.partition("=")[0].strip()
            if not lhs:
                continue
            if lhs[0] in ("'", '"'):
                end = lhs.find(lhs[0], 1)
                alias = lhs[1:end] if end > 0 else lhs[1:]
            else:
                alias = lhs.partition(".")[0].strip()
            if alias:
                out.setdefault((section, alias), n)
    return out


def _gradle_version_spec(raw: object) -> Tuple[str, str]:
    """(spec as written, exact version or "") from a Gradle catalog version string or rich version table."""
    if isinstance(raw, str):
        s = raw.strip()
        return s, (s if MAVEN_EXACT_VERSION.fullmatch(s) else "")
    if isinstance(raw, dict):
        for key in ("strictly", "require", "prefer"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                s = val.strip()
                return s, (s if MAVEN_EXACT_VERSION.fullmatch(s) else "")
    return "", ""


def _resolve_gradle_version(raw: object, versions: Dict[str, Tuple[str, str]]) -> Tuple[str, str]:
    if isinstance(raw, dict) and "ref" in raw:
        ref = raw.get("ref")
        if isinstance(ref, str) and ref.strip():
            ref = ref.strip()
            if ref in versions:
                return versions[ref]
            return f"version.ref={ref}", ""
        return "", ""
    return _gradle_version_spec(raw)


def gradle_catalog_declared(text: str) -> List[Tuple[str, str, str, int]]:
    """(group:artifact, spec, exact_version, line) of every library and plugin in a Gradle Version Catalog TOML.
    Missing, dynamic, range or unresolvable version references keep exact_version empty (never guessed)."""
    data = _dict(_parsed_toml(text))
    if not data:
        return []
    lines = _toml_catalog_lines(text)
    versions: Dict[str, Tuple[str, str]] = {}
    for alias, raw_ver in _dict(data.get("versions")).items():
        if isinstance(alias, str) and alias:
            versions[alias] = _gradle_version_spec(raw_ver)

    out: List[Tuple[str, str, str, int]] = []
    for alias, entry in _dict(data.get("libraries")).items():
        if not isinstance(alias, str) or not alias:
            continue
        line = lines.get(("libraries", alias), 1)
        if isinstance(entry, str):
            parts = [p.strip() for p in entry.strip().split(":")]
            if len(parts) == 3 and parts[0] and parts[1]:
                spec, exact = _gradle_version_spec(parts[2])
                out.append((f"{parts[0]}:{parts[1]}", spec, exact, line))
            elif len(parts) == 2 and parts[0] and parts[1]:
                out.append((f"{parts[0]}:{parts[1]}", "", "", line))
        elif isinstance(entry, dict):
            coord = ""
            mod = entry.get("module")
            grp, nm = entry.get("group"), entry.get("name")
            if isinstance(mod, str) and mod.count(":") == 1:
                g, a = (p.strip() for p in mod.split(":", 1))
                if g and a:
                    coord = f"{g}:{a}"
            elif isinstance(grp, str) and isinstance(nm, str) and grp.strip() and nm.strip():
                coord = f"{grp.strip()}:{nm.strip()}"
            if coord:
                spec, exact = _resolve_gradle_version(entry.get("version"), versions)
                out.append((coord, spec, exact, line))

    for alias, entry in _dict(data.get("plugins")).items():
        if not isinstance(alias, str) or not alias:
            continue
        line = lines.get(("plugins", alias), 1)
        if isinstance(entry, str):
            parts = [p.strip() for p in entry.strip().split(":")]
            if len(parts) == 2 and parts[0]:
                pid = parts[0]
                spec, exact = _gradle_version_spec(parts[1])
                out.append((f"{pid}:{pid}.gradle.plugin", spec, exact, line))
            elif len(parts) == 1 and parts[0]:
                pid = parts[0]
                out.append((f"{pid}:{pid}.gradle.plugin", "", "", line))
        elif isinstance(entry, dict):
            pid_raw = entry.get("id")
            if isinstance(pid_raw, str) and pid_raw.strip():
                pid = pid_raw.strip()
                spec, exact = _resolve_gradle_version(entry.get("version"), versions)
                out.append((f"{pid}:{pid}.gradle.plugin", spec, exact, line))

    return out


# ------------------------------------------------------------------ NuGet (C#)
NUGET_REF = re.compile(r"<Package(?:Reference|Version)\s+([^>]{0,400}?)(?:/>|>(.{0,400}?)</Package(?:Reference|Version)>)", re.S)


NUGET_CONFIG = re.compile(r"<package\s+id=\"([\w.\-]{1,200})\"\s+version=\"([^\"]{1,60})\"")


def nuget_declared(text: str) -> List[Tuple[str, str, int]]:
    """(package, version as written or "", line) of every PackageReference, PackageVersion and packages.config item."""
    out: List[Tuple[str, str, int]] = []
    for m in NUGET_REF.finditer(text):
        attrs, body = m.group(1), m.group(2) or ""
        pkg = re.search(r"\bInclude\s*=\s*\"([\w.\-]{1,200})\"", attrs)
        version = re.search(r"\bVersion\s*=\s*\"([^\"]{1,60})\"", attrs) or re.search(r"<Version>\s*([^<]{1,60}?)\s*</Version>", body)
        if pkg:
            out.append((pkg.group(1), version.group(1) if version else "", text.count("\n", 0, m.start()) + 1))
    out += [(m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1) for m in NUGET_CONFIG.finditer(text)]
    return out


def nuget_dependencies(text: str) -> List[Tuple[str, str, int]]:
    """(package, version, line) of the pinned PackageReference / PackageVersion items of a .csproj or
    Directory.Packages.props. Floating (1.*) and range versions are left out."""
    return [(pkg, version.strip("[]"), line) for pkg, version, line in nuget_declared(text)
            if re.fullmatch(r"\[?\d[\w.\-+]{0,50}\]?", version)]


# ------------------------------------------------------------------ Pub (Flutter / Dart)
_PUB_EXACT_VER = re.compile(r"^['\"]?(\d+\.\d+\.\d+(?:[+-][\w.]+)?)['\"]?$")
_GEM_LINE = re.compile(r"""^[ \t]*gem\s+['"]([A-Za-z0-9_.-]{1,120})['"](.*)$""")


def pubspec_dependencies(text: str) -> List[Tuple[str, Optional[str], int]]:
    """(package, exact_version, line) of non-SDK, hosted runtime dependencies in a pubspec.yaml."""
    lines = text.splitlines()
    in_deps = False
    base_indent: Optional[int] = None
    entries: List[Tuple[str, Optional[str], int, bool]] = []
    for n, raw in enumerate(lines, 1):
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_deps = bool(re.match(r"dependencies\s*:", stripped))
            base_indent = None
            continue
        if not in_deps:
            continue
        if base_indent is None or indent <= base_indent:
            base_indent = indent
            m = re.match(r"([A-Za-z_][A-Za-z0-9_.-]{0,120})\s*:(.*)$", stripped.strip())
            if not m:
                continue
            name, rest = m.group(1), m.group(2).strip()
            vm = _PUB_EXACT_VER.match(rest) if rest else None
            entries.append((name, vm.group(1) if vm else None, n, False))
        elif entries:
            child = stripped.strip()
            name, ver, line, skip = entries[-1]
            if re.match(r"(?:sdk|path|git)\s*:", child):
                entries[-1] = (name, ver, line, True)
            elif child.startswith("version:"):
                vm = _PUB_EXACT_VER.match(child.split(":", 1)[1].strip())
                if vm:
                    entries[-1] = (name, vm.group(1), line, skip)
    return [(name, ver, line) for name, ver, line, skip in entries if not skip]


def _pubspec_lock(text: str) -> List[Tuple[str, str, int, bool]]:
    """(name, version, offset, is_dev) of every hosted package in a pubspec.lock."""
    lines = text.splitlines(keepends=True)
    in_pkgs = False
    current: Optional[str] = None
    cur_off = 0
    source = ""
    version = ""
    is_dev = False
    out: List[Tuple[str, str, int, bool]] = []
    offset = 0

    def flush() -> None:
        if current and source == "hosted" and version:
            out.append((current, version, cur_off, is_dev))

    for raw in lines:
        line_str = raw.rstrip("\r\n")
        stripped = line_str.strip()
        if not line_str or stripped.startswith("#"):
            offset += len(raw)
            continue
        indent = len(line_str) - len(line_str.lstrip(" "))
        if indent == 0:
            flush()
            current = None
            in_pkgs = line_str.rstrip() == "packages:"
        elif in_pkgs and indent == 2 and stripped.endswith(":"):
            flush()
            current = stripped[:-1].strip().strip("'\"")
            cur_off, source, version, is_dev = offset, "", "", False
        elif in_pkgs and current and indent == 4:
            if stripped.startswith("source:"):
                source = stripped.split(":", 1)[1].strip().strip("'\"")
            elif stripped.startswith("version:"):
                version = stripped.split(":", 1)[1].strip().strip("'\"")
            elif stripped.startswith("dependency:"):
                is_dev = "direct dev" in stripped
        offset += len(raw)
    flush()
    return out


def pubspec_locked(project: Project, manifest: str) -> Dict[str, str]:
    """Package -> locked version from the pubspec.lock beside pubspec.yaml."""
    from .files import file_signature

    folder = manifest.rsplit("/", 1)[0] if "/" in manifest else ""
    rel = f"{folder}/pubspec.lock" if folder else "pubspec.lock"
    path = project.root / rel
    try:
        if not file_signature(path):
            return {}
    except OSError:
        return {}
    text = _read_confined_lock(project.root, rel)
    return {name: ver for name, ver, _off, _dev in _pubspec_lock(text)} if text else {}


# ------------------------------------------------------------------ RubyGems (Ruby / Rails)
def gemfile_dependencies(text: str) -> List[Tuple[str, Optional[str], int]]:
    """(gem, exact_version, line) of runtime gems declared in a Gemfile (skipping dev/test groups and path/git gems)."""
    out: List[Tuple[str, Optional[str], int]] = []
    block_stack: List[bool] = []  # True if dev/test-only group block
    for n, raw in enumerate(text.splitlines(), 1):
        code = raw.split("#", 1)[0].strip()
        if not code:
            continue
        one_line = re.match(r"group\b(.+?)\bdo\s+(.+?)\s+end\s*$", code)
        if one_line:
            groups = set(re.findall(r":([A-Za-z_]\w*)", one_line.group(1)))
            if groups and groups <= {"development", "test"}:
                continue
            code = one_line.group(2).strip()
        gm = re.match(r"group\b(.+)\bdo\s*$", code)
        if gm:
            groups = set(re.findall(r":([A-Za-z_]\w*)", gm.group(1)))
            block_stack.append(bool(groups) and groups <= {"development", "test"})
            continue
        if code == "end" and block_stack:
            block_stack.pop()
            continue
        if any(block_stack):
            continue
        m = _GEM_LINE.match(code)
        if not m:
            continue
        name, rest = m.group(1), m.group(2)
        if re.search(r"\b(?:path|git|github|gist|bitbucket)\s*:", rest):
            continue
        inline_grp = re.search(r"\bgroup\s*:\s*(\[[^\]]{1,80}\]|:[A-Za-z_]\w*)", rest)
        if inline_grp:
            groups = set(re.findall(r":([A-Za-z_]\w*)", inline_grp.group(1)))
            if groups and groups <= {"development", "test"}:
                continue
        vm = re.search(r"""^\s*,\s*['"](?:=\s*)?(\d+\.\d+(?:\.\d+){0,2}(?:[.-][A-Za-z0-9.]+)?)['"]""", rest)
        out.append((name, vm.group(1) if vm else None, n))
    return out


def _gemfile_lock(text: str) -> List[Tuple[str, str, int]]:
    """(name, version, offset) of every gem in the GEM/specs section of Gemfile.lock."""
    out: List[Tuple[str, str, int]] = []
    in_gem = False
    in_specs = False
    offset = 0
    for raw in text.splitlines(keepends=True):
        line_str = raw.rstrip("\r\n")
        if line_str and not line_str[0].isspace():
            in_gem = line_str.strip() == "GEM"
            in_specs = False
        elif in_gem and line_str == "  specs:":
            in_specs = True
        elif in_gem and in_specs and line_str.startswith("    ") and not line_str.startswith("      "):
            m = re.match(r"^    ([A-Za-z0-9_.-]{1,120})\s+\((\d[^)\s-]{0,40})(?:-[^)\s]+)?\)\s*$", line_str)
            if m:
                out.append((m.group(1), m.group(2), offset))
        offset += len(raw)
    return out


def gemfile_locked(project: Project, manifest: str) -> Dict[str, str]:
    """Gem (lower case) -> locked version from the Gemfile.lock beside Gemfile."""
    from .files import file_signature

    folder = manifest.rsplit("/", 1)[0] if "/" in manifest else ""
    rel = f"{folder}/Gemfile.lock" if folder else "Gemfile.lock"
    path = project.root / rel
    try:
        if not file_signature(path):
            return {}
    except OSError:
        return {}
    text = _read_confined_lock(project.root, rel)
    return {name.lower(): ver for name, ver, _off in _gemfile_lock(text)} if text else {}
