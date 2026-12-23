"""Offline and air-gapped use: a data bundle made on a connected machine and imported on one without network.

    vibeaudit update --export bundle.zip --osv PyPI,npm    # connected machine
    vibeaudit update --import bundle.zip                    # air-gapped machine, then: vibeaudit scan --offline

The bundle holds the data files `vibeaudit update` refreshes (popular-package lists, retired model ids, the
signed threat feed when one is installed) and,
with --osv, a compact vulnerability index per ecosystem built from OSV's public dumps. Every member is listed
with its SHA-256 in manifest.json; an import accepts only known member names, checks sizes, hashes and
contents, and writes nothing until the whole bundle is valid.

The index keeps, per package, each advisory's explicitly listed affected versions (OSV lists them for PyPI
and npm) and its version ranges (for the "upgrade to" advice). An offline scan reports a pinned version that
is listed as affected. Advisories with ranges but no version list cannot be matched without the registry's
version order and are counted, not used.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import hmac
import io
import json
import re
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .store import cache_dir, loads_json, open_safe_https, read_bounded_bytes, validate_http_url, write_atomic

OSV_DUMP = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven", "crates.io", "NuGet", "Packagist", "Pub", "RubyGems")
SEMVER_ECOSYSTEMS = ("Go", "crates.io", "Packagist", "Pub")  # advisories give SEMVER ranges, not version lists


def range_types(ecosystem: str) -> tuple:
    """Range types matched as semver: Packagist and Pub advisories use ECOSYSTEM ranges over semver versions."""
    return ("SEMVER", "ECOSYSTEM") if ecosystem in ("Packagist", "Pub") else ("SEMVER",)
MAX_DUMP = 1_500_000_000  # bytes of one OSV all.zip download
MAX_INDEX = 400_000_000  # bytes of one uncompressed index
MAX_DATA = 10_000_000
MAX_MANIFEST_BYTES = 1_000_000
MAX_BUNDLE_MEMBERS = 64
MAX_BUNDLE_UNCOMPRESSED = 600_000_000
MAX_DUMP_MEMBERS = 250_000
MAX_DUMP_MEMBER_BYTES = 20_000_000
MAX_DUMP_UNCOMPRESSED = 2_000_000_000
MAX_COMPRESSION_RATIO = 200
RATIO_CHECK_MIN_BYTES = 1_000_000
FORMAT = 1


class BundleError(Exception):
    pass


def norm(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


# ------------------------------------------------------------------ the index
def _index_advisory(
    doc: dict, ecosystem: str, counts: Dict[str, int], packages: Dict[str, List[dict]]
) -> None:
    """Record affected package entries from one parsed OSV advisory document."""
    counts["advisories"] += 1
    used = False
    for aff in doc.get("affected") or []:
        pkg = (aff or {}).get("package") or {}
        if pkg.get("ecosystem") != ecosystem or not isinstance(pkg.get("name"), str):
            continue
        versions = [v for v in aff.get("versions") or [] if isinstance(v, str)]
        # Go advisories list no versions, only SEMVER ranges: keep those and match the ranges offline
        semver = ecosystem in SEMVER_ECOSYSTEMS and any((r or {}).get("type") in range_types(ecosystem)
                                                        for r in aff.get("ranges") or [])
        if not versions and not semver:
            counts["without_versions"] += 1
            continue
        severity = (doc.get("database_specific") or {}).get("severity")
        packages.setdefault(norm(pkg["name"], ecosystem), []).append({
            "id": str(doc.get("id", "?")), "summary": str(doc.get("summary", ""))[:300],
            "database_specific": {"severity": severity} if isinstance(severity, str) else {},
            "affected": [{"package": pkg, "ranges": aff.get("ranges") or []}], "versions": versions})
        used = True
    counts["used"] += used


def build_index(dump: bytes, ecosystem: str) -> Tuple[bytes, Dict[str, int]]:
    """A gzipped JSON index from an OSV all.zip of one ecosystem, and counts for the log."""
    packages: Dict[str, List[dict]] = {}
    counts = {"advisories": 0, "used": 0, "without_versions": 0}
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(dump)) as z:
        infos = z.infolist()
        if len(infos) > MAX_DUMP_MEMBERS:
            raise BundleError(f"OSV dump has too many entries ({len(infos)} > {MAX_DUMP_MEMBERS})")
        for info in infos:
            if not info.filename.endswith(".json") or info.file_size > MAX_DUMP_MEMBER_BYTES:
                continue
            raw = _read_member(z, info, MAX_DUMP_MEMBER_BYTES)
            total_uncompressed += len(raw)
            if total_uncompressed > MAX_DUMP_UNCOMPRESSED:
                raise BundleError("OSV dump uncompressed size exceeds limit")
            try:
                doc = loads_json(raw)
            except ValueError:
                continue
            if isinstance(doc, dict) and not doc.get("withdrawn"):
                _index_advisory(doc, ecosystem, counts, packages)
    index = {"format": FORMAT, "ecosystem": ecosystem, "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "counts": counts, "packages": packages}
    return gzip.compress(json.dumps(index, separators=(",", ":")).encode("utf-8")), counts


def _check_index(data: bytes, ecosystem: str) -> dict:
    try:
        raw = gzip.GzipFile(fileobj=io.BytesIO(data)).read(MAX_INDEX + 1)
    except (OSError, EOFError) as e:
        raise BundleError(f"the {ecosystem} index is not gzip data ({e})") from None
    if len(raw) > MAX_INDEX:
        raise BundleError(f"the {ecosystem} index is larger than {MAX_INDEX} bytes")
    try:
        index = loads_json(raw)
    except ValueError:
        raise BundleError(f"the {ecosystem} index is not JSON") from None
    if not (isinstance(index, dict) and index.get("format") == FORMAT and index.get("ecosystem") == ecosystem
            and isinstance(index.get("packages"), dict)):
        raise BundleError(f"the {ecosystem} index has an unknown format")
    for name, entries in index["packages"].items():
        if not (isinstance(name, str) and isinstance(entries, list) and all(
                isinstance(e, dict) and isinstance(e.get("id"), str) and isinstance(e.get("versions"), list) for e in entries)):
            raise BundleError(f"the {ecosystem} index has a malformed entry for {name!r}")
    return index


_LOADED: Dict[str, Optional[dict]] = {}


def index_path(ecosystem: str) -> Path:
    return cache_dir() / "osv" / f"{ecosystem}.json.gz"


def load_index(ecosystem: str) -> Optional[dict]:
    """The imported index for an ecosystem, or None."""
    if ecosystem not in _LOADED:
        try:
            _LOADED[ecosystem] = _check_index(read_bounded_bytes(index_path(ecosystem), MAX_INDEX), ecosystem)
        except (OSError, ValueError, BundleError):
            _LOADED[ecosystem] = None
    return _LOADED[ecosystem]


def version_key(version: str, ecosystem: str) -> str:
    """Versions that are equal compare equal: PEP 440 ignores trailing zero release segments (OSV lists Django
    "3.2", a requirement pins "3.2.0"); npm versions are exact semver strings."""
    v = version.strip().lower()
    v = v[1:] if v.startswith("v") else v
    if ecosystem != "PyPI":
        return v
    m = re.match(r"(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return v
    parts = [str(int(p)) for p in m.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts) + m.group(2)


def offline_vulns(deps) -> Tuple[Dict[Tuple[str, str, str], List[dict]], List[str]]:
    """Known vulnerabilities of pinned dependencies from the imported indexes (no network), in the shape
    deps.osv_lookup() returns, and the ecosystems that had no index."""
    out: Dict[Tuple[str, str, str], List[dict]] = {}
    missing = set()
    for d in deps:
        if not d.version or not d.checkable:
            continue
        index = load_index(d.ecosystem)
        if index is None:
            missing.add(d.ecosystem)
            continue
        want = version_key(d.version, d.ecosystem)
        hits = [e for e in index["packages"].get(norm(d.name, d.ecosystem), [])
                if any(version_key(v, d.ecosystem) == want for v in e["versions"])
                or (not e["versions"] and d.ecosystem in SEMVER_ECOSYSTEMS
                    and semver_affected(d.version, e["affected"], range_types(d.ecosystem)))]
        if hits:
            out[(d.ecosystem, d.name, d.version)] = [{k: v for k, v in e.items() if k != "versions"} for e in hits]
    return out, sorted(missing)


def _semver_key(version: str) -> Tuple:
    """Sort key for a Go module version (semver 2.0: a pre-release, including a pseudo-version, sorts before its
    release)."""
    v = version.strip()
    v = v[1:] if v[:1] in ("v", "V") else v
    v = v.split("+", 1)[0]
    core, _, pre = v.partition("-")
    nums = []
    for part in (core.split(".") + ["0", "0", "0"])[:3]:
        nums.append(int(part) if part.isdigit() else 0)
    if not pre:
        return (*nums, 1, ())
    ids = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split("."))
    return (*nums, 0, ids)


def semver_affected(version: str, affected: list, types: tuple = ("SEMVER",)) -> bool:
    """True when `version` falls in a SEMVER range of the advisory (OSV: events in order; introduced opens a
    range, fixed closes it before that version, last_affected closes it after)."""
    key = _semver_key(version)
    for aff in affected or []:
        for rng in (aff or {}).get("ranges") or []:
            if (rng or {}).get("type") not in types:
                continue
            hit = False
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                    if intro == "0" or key >= _semver_key(intro):
                        hit = True
                elif "fixed" in ev and key >= _semver_key(str(ev["fixed"])):
                    hit = False
                elif "last_affected" in ev and key > _semver_key(str(ev["last_affected"])):
                    hit = False
            if hit:
                return True
    return False


def index_age(ecosystem: str) -> Optional[str]:
    index = load_index(ecosystem)
    return str(index.get("created")) if index else None


# ------------------------------------------------------------------ bundles
def export(path: Path, osv: List[str], log: Callable[[str], None], fetch: Optional[Callable[[str], bytes]] = None) -> None:
    """Write a bundle with the current data files and, for each ecosystem in `osv`, a freshly built index."""
    from .updater import FILES, data_bytes

    from . import feed

    members: Dict[str, bytes] = {f"data/{name}": data_bytes(name) for name in FILES}
    if feed.cached() is not None:  # signed, so the air-gapped machine checks it the same way
        members[f"data/{feed.FEED}"] = read_bounded_bytes(cache_dir() / "data" / feed.FEED, feed.MAX_FEED_BYTES)
    for eco in osv:
        if eco not in ECOSYSTEMS:
            raise BundleError(f"unknown ecosystem {eco!r} (use {', '.join(ECOSYSTEMS)})")
        log(f"downloading the OSV {eco} dump ...")
        dump = (fetch or _download)(OSV_DUMP.format(eco))
        data, counts = build_index(dump, eco)
        log(f"OSV {eco}: {counts['used']} of {counts['advisories']} advisories indexed "
            f"({counts['without_versions']} affected entries list no versions and are left out)")
        members[f"osv/{eco}.json.gz"] = data
    manifest = {"format": FORMAT, "vibeaudit": __version__, "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "files": {name: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for name, b in members.items()}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
        for name, b in members.items():
            z.writestr(name, b)
    if not write_atomic(path, buf.getvalue(), respect_umask=True):
        raise BundleError(f"cannot write {path}")
    log(f"wrote {path} ({len(buf.getvalue())} bytes, {len(members)} files)")


def _read_member(z: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes:
    """Read a zip entry up to `cap` bytes, rejecting oversized headers, forged sizes, and zip bombs."""
    if info.file_size > cap:
        raise BundleError(f"{info.filename} is larger than {cap} bytes")
    try:
        with z.open(info) as fh:
            data = fh.read(cap + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError) as e:
        raise BundleError(f"{info.filename} cannot be read: {e}") from None
    if len(data) > cap:
        raise BundleError(f"{info.filename} is larger than {cap} bytes")
    if len(data) >= RATIO_CHECK_MIN_BYTES:
        compressed = max(1, int(info.compress_size))
        if (len(data) / compressed) > MAX_COMPRESSION_RATIO:
            raise BundleError(
                f"{info.filename} exceeds the maximum compression ratio ({MAX_COMPRESSION_RATIO}:1)"
            )
    return data


def _verify_member_meta(name: str, data: bytes, meta: Any) -> None:
    expected_sha = meta.get("sha256") if isinstance(meta, dict) else None
    if not isinstance(expected_sha, str) or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha):
        raise BundleError(f"{name} does not match the SHA-256 in the manifest")
    if isinstance(meta, dict) and "size" in meta and meta["size"] != len(data):
        raise BundleError(f"{name} does not match the size in the manifest")


def import_bundle(path: Path, log: Callable[[str], None]) -> None:
    """Validate the whole bundle, then install it into the user cache."""
    from . import feed
    from .updater import FILES, forget_loaded_data

    allowed = {f"data/{n}" for n in FILES} | {f"data/{feed.FEED}"} | {f"osv/{e}.json.gz" for e in ECOSYSTEMS}
    try:
        z = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as e:
        raise BundleError(f"not a bundle: {e}") from None
    with z:
        infos = z.infolist()
        if len(infos) > MAX_BUNDLE_MEMBERS:
            raise BundleError(f"the bundle has too many entries ({len(infos)} > {MAX_BUNDLE_MEMBERS})")
        entry_names = [i.filename for i in infos]
        if len(entry_names) != len(set(entry_names)):
            raise BundleError("the bundle contains duplicate member names")
        declared_total = sum(max(0, int(i.file_size)) for i in infos)
        if declared_total > MAX_BUNDLE_UNCOMPRESSED:
            raise BundleError(f"the bundle uncompressed size exceeds {MAX_BUNDLE_UNCOMPRESSED} bytes")
        try:
            manifest_info = z.getinfo("manifest.json")
            manifest_bytes = _read_member(z, manifest_info, MAX_MANIFEST_BYTES)
            manifest = loads_json(manifest_bytes)
        except (KeyError, ValueError, zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError):
            raise BundleError("the bundle has no valid manifest.json") from None
        listed = manifest.get("files") if isinstance(manifest, dict) and manifest.get("format") == FORMAT else None
        if not isinstance(listed, dict):
            raise BundleError("the bundle's manifest has an unknown format")
        names = set(entry_names) - {"manifest.json"}
        if names != set(listed) or not names <= allowed:
            raise BundleError("the bundle's files do not match its manifest or are not vibeaudit data: "
                              + ", ".join(sorted((names ^ set(listed)) | (names - allowed))))
        contents: Dict[str, bytes] = {}
        total_actual = len(manifest_bytes)
        for info in infos:
            if info.filename == "manifest.json":
                continue
            cap = MAX_DATA if info.filename.startswith("data/") else MAX_INDEX
            data = _read_member(z, info, cap)
            total_actual += len(data)
            if total_actual > MAX_BUNDLE_UNCOMPRESSED:
                raise BundleError(f"the bundle uncompressed size exceeds {MAX_BUNDLE_UNCOMPRESSED} bytes")
            _verify_member_meta(info.filename, data, listed[info.filename])
            if info.filename == f"data/{feed.FEED}":
                try:
                    feed.validate_install(data)  # enforce signature, expiry and anti-rollback checks on import
                except feed.FeedError as e:
                    raise BundleError(f"{info.filename}: {e}") from None
            elif info.filename.startswith("data/"):
                if not FILES[info.filename[5:]](data):
                    raise BundleError(f"{info.filename} failed validation")
            else:
                _check_index(data, info.filename[4:-len(".json.gz")])
            contents[info.filename] = data
    for name, data in contents.items():
        target = cache_dir() / name
        if not write_atomic(target, data):
            raise BundleError(f"cannot write {target}")
        log(f"installed {name}")
    _LOADED.clear()
    forget_loaded_data()
    log(f"imported a bundle made by vibeaudit {manifest.get('vibeaudit', '?')} on {manifest.get('created', '?')}")


def _download(url: str) -> bytes:
    import urllib.request

    try:
        validate_http_url(url)
    except ValueError as e:
        raise BundleError(str(e)) from None
    with open_safe_https(urllib.request.Request(url, headers={"User-Agent": "vibeaudit-update"}), timeout=300) as resp:  # noqa: S310 - scheme and redirects validated
        data = resp.read(MAX_DUMP + 1)
    if len(data) > MAX_DUMP:
        raise BundleError("the OSV dump is larger than expected")
    return data
