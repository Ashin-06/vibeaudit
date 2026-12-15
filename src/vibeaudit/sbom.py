"""`vibeaudit sbom`: the dependency inventory as CycloneDX 1.6 or SPDX 2.3 JSON, and `vibeaudit sbom diff`.

Components come from the project's lockfiles (direct and transitive) and manifests (what no lockfile resolves). A version
no file records is marked unresolved and left out, never guessed, and the dependency graph lists only packages whose
lockfile records their dependencies. Nothing is sent anywhere unless `--osv` asks for known vulnerabilities, and an SBOM
made without it says that they were not looked up. The same project gives the same bytes.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__, lockfiles
from . import deps as D
from .files import Project, _git
from .store import loads_json

PURL_TYPE = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "Maven": "maven", "crates.io": "cargo", "NuGet": "nuget",
             "Packagist": "composer", "Pub": "pub", "RubyGems": "gem"}
CDX_HASH = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
# the SPDX ids lockfiles nearly always use; any other licence text is kept as a name, which both formats allow
SPDX_IDS = frozenset("""0BSD AFL-2.1 AFL-3.0 AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0 Artistic-1.0 Artistic-2.0
    BSD-2-Clause BSD-3-Clause BSD-4-Clause BSL-1.0 BlueOak-1.0.0 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-4.0 CC0-1.0 CDDL-1.0 CDDL-1.1 ECL-2.0
    EPL-1.0 EPL-2.0 EUPL-1.2 GPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0 GPL-3.0-only GPL-3.0-or-later ISC LGPL-2.0 LGPL-2.1
    LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0 LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0 MPL-1.1 MPL-2.0 MS-PL NCSA OFL-1.1 OpenSSL
    PHP-3.01 PostgreSQL PSF-2.0 Python-2.0 Ruby Unicode-3.0 Unicode-DFS-2016 Unlicense UPL-1.0 W3C WTFPL X11 ZPL-2.1 Zlib""".split())
LICENSE_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+-]+")
NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # uuid.NAMESPACE_URL
OSV_PAGE = "https://osv.dev/vulnerability/"


@dataclass
class Component:
    purl: str
    name: str
    ecosystem: str
    version: str = ""
    dev: bool = True  # until a runtime use is seen
    optional: bool = True
    direct: bool = False
    hashes: Set[lockfiles.Hash] = field(default_factory=set)
    license: str = ""
    url: str = ""
    source: str = "registry"
    places: Set[Tuple[str, int]] = field(default_factory=set)
    requested: Set[str] = field(default_factory=set)  # version ranges the manifests ask for
    deps: Optional[Set[str]] = None  # purls; None when no lockfile records them
    note: str = ""


@dataclass
class Inventory:
    name: str
    version: str
    components: Dict[str, Component]
    files: List[str]  # the manifests and lockfiles read
    timestamp: Optional[str]
    vulns: Optional[List[dict]] = None  # None: OSV was not queried


def location(url: str) -> str:
    """A download or repository URL fit to publish: no credentials, query or fragment; a git commit kept as @commit."""
    commit = re.search(r"#(?:commit=)?([0-9a-f]{7,64})$", url)
    url = re.sub(r"^(?:git\+)?(?:ssh://)?git@([\w.-]+)[:/]", r"git+ssh://\1/", url)
    url = re.sub(r"^(github|gitlab|bitbucket):(?!/)", lambda m: "git+https://" + {"bitbucket": "bitbucket.org"}.get(m.group(1), m.group(1) + ".com") + "/", url)
    clean = lockfiles.clean_url(url)
    return f"{clean}@{commit.group(1)}" if clean and commit else clean


def purl(ecosystem: str, name: str, version: str = "", source: str = "registry", url: str = "") -> str:
    def q(s: str) -> str:
        return urllib.parse.quote(s, safe=".-_~")

    if ecosystem == "PyPI":
        name = D.pep503(name)
    elif ecosystem in ("Packagist", "Pub", "Go"):
        name = name.lower()
    path = "/".join(q(p) for p in re.split(r"[/:]" if ecosystem == "Maven" else "/", name) if p)
    out = f"pkg:{PURL_TYPE[ecosystem]}/{path}" + (f"@{q(version)}" if version else "")
    where = location(url) if source in ("git", "url") else ""
    return out + (f"?{'vcs_url' if source == 'git' else 'download_url'}={urllib.parse.quote(where, safe='/:.-_~')}" if where else "")


def timestamp(root: Path) -> Optional[str]:
    """SOURCE_DATE_EPOCH, else the date of the commit checked out, else None: a clock would change every output."""
    raw = os.environ.get("SOURCE_DATE_EPOCH") or (_git(root, "log", "-1", "--format=%ct") or "").strip()
    try:
        return dt.datetime.fromtimestamp(int(raw), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None


# ------------------------------------------------------------------ inventory
def collect(project: Project) -> Inventory:
    locks = {rel: lk for rel in lockfiles.find(project) if (lk := lockfiles.load(project, rel)) is not None}
    by_folder: Dict[Tuple[str, str], lockfiles.Lock] = {(rel.rpartition("/")[0], lk.ecosystem): lk for rel, lk in locks.items()}
    decls = lockfiles.declared(project)
    roots: Dict[str, Dict[str, bool]] = {rel: {} for rel in locks}  # lockfile -> key -> needed at run time
    extras: Dict[Tuple[str, str], bool] = {}  # every declaration of it is optional
    loose: List[lockfiles.Decl] = []
    for d in decls:
        hit = resolve(by_folder, d)
        for rel, key in hit:
            roots[rel][key] = roots[rel].get(key, False) or not d.dev
            extras[rel, key] = extras.get((rel, key), True) and d.optional
        if not hit and d.source != "path":
            loose.append(d)

    out: Dict[str, Component] = {}
    for rel, lk in locks.items():
        dev_only = _dev_only(lk, roots[rel])
        ids = {k: purl(lk.ecosystem, p.name, p.version, p.source, p.resolved) for k, p in lk.pkgs.items() if not p.local}
        for key, p in lk.pkgs.items():
            if key not in ids:
                continue
            c = out.setdefault(ids[key], Component(ids[key], p.name, lk.ecosystem, p.version))
            c.dev = c.dev and (p.dev or key in dev_only)
            c.optional = c.optional and (p.optional or extras.get((rel, key), False))
            c.direct = c.direct or key in roots[rel]
            c.hashes.update(p.hashes)
            c.license = c.license or p.license
            c.url, c.source, c.note = c.url or location(p.resolved), p.source, c.note or p.note
            c.places.add((rel, p.line))
            if p.deps is not None:
                c.deps = (c.deps or set()) | {ids[k] for k in p.deps if k in ids}
    for d in loose:
        pid = purl(d.ecosystem, d.name, d.version)
        c = out.setdefault(pid, Component(pid, d.name, d.ecosystem, d.version, source=d.source))
        c.dev, c.direct, c.optional = c.dev and d.dev, True, c.optional and d.optional
        c.hashes.update(d.hashes)
        c.places.add((d.file, d.line))
        if d.spec and not d.version:
            c.requested.add(_spec(d.spec))
    name, version = _identity(project)
    files = sorted(set(locks) | {d.file for d in decls})
    return Inventory(name, version, dict(sorted(out.items())), files, timestamp(project.root))


def resolve(locks: Dict[Tuple[str, str], lockfiles.Lock], d: lockfiles.Decl) -> List[Tuple[str, str]]:
    """(lockfile, package key) a declaration resolves to, in the lockfile of its folder or of the workspace above it."""
    folder = d.file.rpartition("/")[0]
    at = folder
    while True:
        lk = locks.get((at, d.ecosystem))
        if lk is not None:
            keys = lk.find(d, folder[len(at):].strip("/"))
            if keys or at == folder:
                return [(lk.rel, k) for k in keys]
        if not at:
            return []
        at = at.rpartition("/")[0]


def _dev_only(lk: lockfiles.Lock, roots: Dict[str, bool]) -> Set[str]:
    """Packages only development dependencies pull in, for a format that has the graph but does not mark them."""
    if lk.records_dev or all(roots.values()):
        return set()

    def reach(todo: List[str]) -> Set[str]:
        seen = set(todo)
        while todo:
            for k in lk.pkgs[todo.pop()].deps or ():
                if k in lk.pkgs and k not in seen:
                    seen.add(k)
                    todo.append(k)
        return seen

    return reach([k for k, runtime in roots.items() if not runtime]) - reach([k for k, runtime in roots.items() if runtime])


def _spec(spec: str) -> str:
    """A version range as written; a URL in its place is cleaned of credentials."""
    return (location(spec) or "a URL") if "://" in spec or "@" in spec else spec[:100]


def _identity(project: Project) -> Tuple[str, str]:
    """The project's own name and version from a root manifest, else the folder's name."""
    for rel in ("package.json", "pyproject.toml", "Cargo.toml", "composer.json"):
        sf = project.get(rel)
        if sf is None or not sf.text:
            continue
        data = lockfiles._d(D._parsed_json(sf.text) if rel.endswith("json") else D._parsed_toml(sf.text))
        table = {"pyproject.toml": data.get("project") or lockfiles._d(data.get("tool")).get("poetry"), "Cargo.toml": data.get("package")}.get(rel, data)
        table = lockfiles._d(table)
        if lockfiles._s(table.get("name")):
            return table["name"], lockfiles._s(table.get("version"))
    return project.root.name or "project", ""


def add_vulnerabilities(inv: Inventory, project: Project) -> None:
    """Query OSV for every resolved registry package. Raises ConnectionError when OSV cannot be reached."""
    found: Dict[str, dict] = {}
    wanted = {c.purl: D.Dep(c.name, c.ecosystem, min(c.places)[0], min(c.places)[1], c.version)
              for c in inv.components.values() if c.version and c.source == "registry"}
    D.BREAKER.reset()
    try:
        hits = D.osv_lookup(list(wanted.values()))
    finally:
        D.save_caches()
    index = D.ImportIndex(project) if hits else None
    for pid, d in wanted.items():
        for v in hits.get((d.ecosystem, d.name, d.version or ""), ()):
            reach, why = index.reachability(d, [v], not inv.components[pid].direct) if index else ("unknown", "")
            entry = found.setdefault(str(v.get("id")), {"osv": v, "affects": {}})
            entry["affects"][pid] = {"version": d.version, "reach": reach, "why": why, "fixed": D._upgrade_target([v], d)}
    inv.vulns = [{"id": i, **found[i]} for i in sorted(found)]


# ------------------------------------------------------------------ CycloneDX
def prop(name: str, value: str) -> Dict[str, str]:
    return {"name": f"vibeaudit:{name}", "value": value}


def envelope(name: str, stamp: Optional[str], body: Dict[str, Any], version: str = "", props: Iterable[Dict[str, str]] = ()) -> str:
    """A CycloneDX 1.6 document around `body`, with a serial number taken from its content."""
    root: Dict[str, Any] = {"type": "application", "bom-ref": "root", "name": name}
    if version:
        root["version"] = version
    meta: Dict[str, Any] = {"timestamp": stamp} if stamp else {}
    meta.update(tools={"components": [{"type": "application", "name": "vibeaudit", "version": __version__}]}, component=root)
    if props:
        meta["properties"] = list(props)
    serial = uuid.uuid5(NAMESPACE, json.dumps([meta, body], sort_keys=True))
    return json.dumps({"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
                       "serialNumber": f"urn:uuid:{serial}", "version": 1, "metadata": meta, **body}, indent=2) + "\n"


def license_kind(text: str) -> str:
    """id | expression | name: how a licence string from a lockfile can be stated without inventing anything."""
    if text in SPDX_IDS:
        return "id"
    tokens = LICENSE_TOKEN.findall(text)
    ids = [t for t in tokens if t not in ("(", ")", "AND", "OR")]
    shape = " ".join("x" if t not in ("(", ")", "AND", "OR") else t for t in tokens).replace("AND", "OR")
    for _ in range(20):  # bounded: a deeper expression is kept as a name
        shorter = shape.replace("x OR x", "x").replace("( x )", "x")
        if shorter == shape:
            break
        shape = shorter
    return "expression" if ids and shape == "x" and all(t in SPDX_IDS for t in ids) and not LICENSE_TOKEN.sub("", text).strip() else "name"


def _artifacts(c: Component) -> Tuple[List[lockfiles.Hash], Dict[str, List[lockfiles.Hash]]]:
    """(hashes of the package itself, hashes per artifact): a Python release has one hash per wheel, none of which is
    "the" hash of the component."""
    per: Dict[str, List[lockfiles.Hash]] = {}
    for h in sorted(c.hashes):
        per.setdefault(h[2], []).append(h)
    if len(per) == 1:
        only = next(iter(per.values()))
        if len({h[0] for h in only}) == len(only):
            return only, {}
    return [], per


def cyclonedx(inv: Inventory) -> str:
    comps: List[Dict[str, Any]] = []
    for c in inv.components.values():
        e: Dict[str, Any] = {"type": "library", "bom-ref": c.purl}
        name = c.name
        if c.ecosystem == "npm" and name.startswith("@") and "/" in name or c.ecosystem == "Packagist" and "/" in name:
            e["group"], name = name.split("/", 1)
        elif c.ecosystem == "Maven" and ":" in name:
            e["group"], name = name.split(":", 1)
        e["name"] = name
        if c.version:
            e["version"] = c.version
        e["scope"] = "excluded" if c.dev else "optional" if c.optional else "required"
        own, per = _artifacts(c)
        if own:
            e["hashes"] = [{"alg": CDX_HASH[a], "content": digest} for a, digest, _w in own]
        if c.license:
            kind = license_kind(c.license)
            e["licenses"] = [{"expression": c.license}] if kind == "expression" else [{"license": {kind: c.license}}]
        e["purl"] = c.purl
        refs = [{"type": "vcs" if c.source == "git" else "distribution", "url": c.url}] if c.url else []
        refs += [{"type": "distribution", "url": (location(w) or urllib.parse.quote(w)) if w else c.purl,
                  "hashes": [{"alg": CDX_HASH[a], "content": digest} for a, digest, _w in hs]} for w, hs in per.items()]
        if refs:
            e["externalReferences"] = refs
        e["properties"] = [prop("direct", str(c.direct).lower()), prop("source", c.source)]
        if not c.version:
            e["properties"].append(prop("unresolved", "true"))
        e["properties"] += [prop("requested", r) for r in sorted(c.requested)]
        if c.note:
            e["properties"].append(prop("lockfile-checksum", c.note))
        e["evidence"] = {"occurrences": [{"location": f, "line": n} for f, n in sorted(c.places)]}
        comps.append(e)
    graph = [{"ref": "root", "dependsOn": [p for p, c in inv.components.items() if c.direct]}]
    graph += [{"ref": p, "dependsOn": sorted(c.deps)} for p, c in inv.components.items() if c.deps is not None]
    body: Dict[str, Any] = {"components": comps, "dependencies": graph}
    if inv.vulns is not None:
        body["vulnerabilities"] = [_cdx_vuln(v) for v in inv.vulns]
    props = [prop("osv-queried", "false" if inv.vulns is None else "true"),
             prop("unresolved", str(sum(not c.version for c in inv.components.values()))), *(prop("read", f) for f in inv.files)]
    return envelope(inv.name, inv.timestamp, body, inv.version, props)


def _cdx_vuln(v: dict) -> Dict[str, Any]:
    osv, affects = v["osv"], v["affects"]
    url = OSV_PAGE + urllib.parse.quote(v["id"])
    word = D.OSV_SEV.get(str(lockfiles._d(osv.get("database_specific")).get("severity", "")).upper(), "unknown")
    ratings: List[Dict[str, Any]] = [{"severity": word}]
    for s in lockfiles._l(osv.get("severity")):
        vector = lockfiles._s(lockfiles._d(s).get("score"))
        method = next((m for p, m in (("CVSS:4.0/", "CVSSv4"), ("CVSS:3.1/", "CVSSv31"), ("CVSS:3.0/", "CVSSv3")) if vector.startswith(p)), "")
        if method:
            ratings.append({"severity": word, "method": method, "vector": vector})
    out: Dict[str, Any] = {"bom-ref": f"vuln:{v['id']}", "id": v["id"], "source": {"name": "OSV", "url": url}, "ratings": ratings}
    if lockfiles._s(osv.get("summary")):
        out["description"] = osv["summary"]
    fixes = sorted({f"upgrade {inv_name(p)} to at least {a['fixed']}" for p, a in affects.items() if a["fixed"]})
    if fixes:
        out["recommendation"] = "; ".join(fixes)
    reach = "; ".join(sorted({f"{inv_name(p)} {a['reach']}" + (f" ({a['why']})" if a["why"] else "") for p, a in affects.items()}))
    # in_triage: a version match is not proof of exploitability, and the textual import check is no proof of its absence
    out["analysis"] = {"state": "in_triage", "detail": f"Imports: {reach}."}
    out["affects"] = [{"ref": p, "versions": [{"version": a["version"], "status": "affected"}]} for p, a in sorted(affects.items())]
    return out


def inv_name(p: str) -> str:
    return urllib.parse.unquote(key_of(p).split("/", 1)[-1])


# ------------------------------------------------------------------ SPDX
def spdx(inv: Inventory) -> str:
    def sid(p: str) -> str:
        return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]+", "-", p[4:])[:80].strip("-") + "-" + hashlib.sha256(p.encode()).hexdigest()[:8]

    extracted: Dict[str, str] = {}
    vulns: Dict[str, List[str]] = {}
    for v in inv.vulns or ():
        for p in v["affects"]:
            vulns.setdefault(p, []).append(v["id"])
    root: Dict[str, Any] = {"SPDXID": "SPDXRef-Root", "name": inv.name, "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION", **({"versionInfo": inv.version} if inv.version else {})}
    packages: List[Dict[str, Any]] = [root]
    rels = [("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Root")]
    for c in inv.components.values():
        me = sid(c.purl)
        lic = "NOASSERTION"
        if c.license:
            lic = c.license
            if license_kind(lic) == "name":
                lic = "LicenseRef-" + hashlib.sha256(c.license.encode()).hexdigest()[:12]
                extracted[lic] = c.license
        places = ", ".join(f"{f}:{n}" for f, n in sorted(c.places))
        pkg: Dict[str, Any] = {"SPDXID": me, "name": c.name, "downloadLocation": c.url or "NOASSERTION", "filesAnalyzed": False,
                               "licenseConcluded": "NOASSERTION", "licenseDeclared": lic, "copyrightText": "NOASSERTION",
                               "primaryPackagePurpose": "LIBRARY", "sourceInfo": f"recorded in {places}"}
        if c.version:
            pkg["versionInfo"] = c.version
        else:
            pkg["comment"] = "Version unresolved: no lockfile or exact pin records it" + (f"; requested {' and '.join(sorted(c.requested))}." if c.requested else ".")
        own, per = _artifacts(c)
        if own:
            pkg["checksums"] = [{"algorithm": a.upper(), "checksumValue": digest} for a, digest, _w in own]
        elif per:
            pkg["comment"] = f"The lockfile records {sum(map(len, per.values()))} artifact hashes; the CycloneDX output lists them."
        pkg["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl}]
        pkg["externalRefs"] += [{"referenceCategory": "SECURITY", "referenceType": "advisory", "referenceLocator": OSV_PAGE + urllib.parse.quote(i)}
                                for i in sorted(vulns.get(c.purl, ()))]
        packages.append(pkg)
        if c.direct:
            rels.append((me, "DEV_DEPENDENCY_OF", "SPDXRef-Root") if c.dev else ("SPDXRef-Root", "DEPENDS_ON", me))
        if c.deps:
            rels += [(me, "DEPENDS_ON", sid(p)) for p in sorted(c.deps)]
        else:  # SPDX tells "has none" from "not known"
            rels.append((me, "DEPENDS_ON", "NOASSERTION" if c.deps is None else "NONE"))
    doc: Dict[str, Any] = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": inv.name, "documentNamespace": "",
        "creationInfo": {"created": inv.timestamp or "1970-01-01T00:00:00Z", "creators": [f"Tool: vibeaudit-{__version__}"]},
        "comment": f"Read from {', '.join(inv.files) or 'no manifests'}. Known vulnerabilities (OSV): {'not queried' if inv.vulns is None else 'queried'}.",
        "packages": packages,
        "relationships": [{"spdxElementId": a, "relationshipType": t, "relatedSpdxElement": b} for a, t, b in rels],
    }
    if extracted:
        doc["hasExtractedLicensingInfos"] = [{"licenseId": k, "name": v[:200], "extractedText": v} for k, v in sorted(extracted.items())]
    digest = uuid.uuid5(NAMESPACE, json.dumps(doc, sort_keys=True))
    doc["documentNamespace"] = f"https://spdx.org/spdxdocs/{urllib.parse.quote(inv.name, safe='') or 'project'}-{digest}"
    return json.dumps(doc, indent=2) + "\n"


def text(inv: Inventory) -> str:
    rows = [(c.name, c.version or f"unresolved ({', '.join(sorted(c.requested)) or 'no version given'})", c.ecosystem,
             "direct" if c.direct else "transitive", "dev" if c.dev else "", c.license or "-") for c in inv.components.values()]
    head = ("NAME", "VERSION", "ECOSYSTEM", "USE", "DEV", "LICENCE")
    widths = [min(60, max(len(r[i]) for r in [head, *rows])) for i in range(len(head))]
    lines = ["  ".join(v.ljust(w) for v, w in zip(r, widths, strict=True)).rstrip() for r in [head, *rows]]
    for v in inv.vulns or ():
        lines.append(f"{v['id']}: {', '.join(inv_name(p) + ' ' + str(a['version']) for p, a in sorted(v['affects'].items()))}")
    return "\n".join([*lines, "", summary(inv)]) + "\n"


def summary(inv: Inventory) -> str:
    cs = list(inv.components.values())
    vulns = "known vulnerabilities not looked up (--osv)" if inv.vulns is None else f"{len(inv.vulns)} known vulnerabilities (OSV)"
    return (f"{len(cs)} components from {len(inv.files)} files: {sum(c.direct for c in cs)} direct, {sum(c.dev for c in cs)} development-only, "
            f"{sum(not c.version for c in cs)} with an unresolved version; {vulns}.")


# ------------------------------------------------------------------ diff
def key_of(p: str) -> str:
    """A purl without its version and qualifiers: the same package across versions."""
    p = p.split("?", 1)[0].split("#", 1)[0]
    head, at, tail = p.rpartition("@")
    return head if at and "/" not in tail else p


def load(path: str) -> Dict[str, Any]:
    """{packages: {key: {versions, licences}}, vulns: {(id, package)} or None} of a CycloneDX or SPDX JSON file, ours or
    another tool's. Raises ValueError for anything else."""
    data = loads_json(Path(path).read_text(encoding="utf-8-sig"))
    d, lst, s = lockfiles._d, lockfiles._l, lockfiles._s
    packages: Dict[str, Dict[str, Set[str]]] = {}
    vulns: Optional[Set[Tuple[str, str]]] = None

    def put(key: str, version: str, licences: Iterable[str]) -> None:
        e = packages.setdefault(key, {"versions": set(), "licences": set()})
        e["versions"].add(version or "unresolved")
        e["licences"].update(x for x in licences if x and x not in ("NOASSERTION", "NONE"))

    if d(data).get("bomFormat") == "CycloneDX":
        refs: Dict[str, str] = {}
        todo = lst(data.get("components"))[:]
        while todo:
            c = d(todo.pop())
            todo += lst(c.get("components"))
            key = key_of(s(c.get("purl"))) or "/".join(x for x in (s(c.get("type")), s(c.get("group")), s(c.get("name"))) if x)
            refs[s(c.get("bom-ref"))] = key
            put(key, s(c.get("version")), [s(d(x).get("expression")) or s(d(d(x).get("license")).get("id")) or s(d(d(x).get("license")).get("name"))
                                           for x in lst(c.get("licenses"))])
        props = [d(p) for p in lst(d(data.get("metadata")).get("properties"))]
        if "vulnerabilities" in data or any(p.get("name") == "vibeaudit:osv-queried" and p.get("value") == "true" for p in props):
            vulns = {(s(d(v).get("id")), refs.get(s(d(a).get("ref")), s(d(a).get("ref")))) for v in lst(data.get("vulnerabilities")) for a in lst(d(v).get("affects"))}
    elif s(d(data).get("spdxVersion")).startswith("SPDX-2"):
        names = {s(d(x).get("licenseId")): s(d(x).get("extractedText")) for x in lst(data.get("hasExtractedLicensingInfos"))}
        described = {s(d(r).get("relatedSpdxElement")) for r in lst(data.get("relationships")) if d(r).get("relationshipType") == "DESCRIBES"}
        found: Set[Tuple[str, str]] = set()
        for pkg in map(d, lst(data.get("packages"))):
            if s(pkg.get("SPDXID")) in described:
                continue  # the project itself
            ext = [d(x) for x in lst(pkg.get("externalRefs"))]
            key = next((key_of(s(x.get("referenceLocator"))) for x in ext if x.get("referenceType") == "purl"), "library/" + s(pkg.get("name")))
            lic = s(pkg.get("licenseDeclared"))
            put(key, s(pkg.get("versionInfo")), [names.get(lic, lic)])
            found |= {(s(x.get("referenceLocator")).rstrip("/").rpartition("/")[2], key) for x in ext if x.get("referenceType") == "advisory"}
        if found or s(data.get("comment")).endswith("(OSV): queried."):
            vulns = found
    else:
        raise ValueError(f"{path} is neither a CycloneDX nor an SPDX 2 JSON document")
    return {"packages": packages, "vulns": vulns}


def diff(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    a, b = old["packages"], new["packages"]

    def row(key: str, side: dict) -> Dict[str, Any]:
        return {"package": key, "versions": sorted(side[key]["versions"])}

    both = sorted(set(a) & set(b))
    compared = old["vulns"] is not None and new["vulns"] is not None
    return {
        "added": [row(k, b) for k in sorted(set(b) - set(a))],
        "removed": [row(k, a) for k in sorted(set(a) - set(b))],
        "changed": [{"package": k, "old": sorted(a[k]["versions"]), "new": sorted(b[k]["versions"])} for k in both if a[k]["versions"] != b[k]["versions"]],
        "licences": [{"package": k, "old": sorted(a[k]["licences"]), "new": sorted(b[k]["licences"])} for k in both if a[k]["licences"] != b[k]["licences"]],
        "vulnerabilities_compared": compared,
        "new_vulnerabilities": [{"id": i, "package": p} for i, p in sorted(new["vulns"] - old["vulns"])] if compared else [],
        "fixed_vulnerabilities": [{"id": i, "package": p} for i, p in sorted(old["vulns"] - new["vulns"])] if compared else [],
    }


GATES = {"added": "added", "removed": "removed", "changed": "changed", "licence": "licences", "vulnerability": "new_vulnerabilities"}


def diff_text(d: Dict[str, Any]) -> str:
    def vs(v: List[str]) -> str:
        return ", ".join(v) or "none"

    lines = [f"+ {r['package']} {vs(r['versions'])}" for r in d["added"]]
    lines += [f"- {r['package']} {vs(r['versions'])}" for r in d["removed"]]
    lines += [f"~ {r['package']} {vs(r['old'])} -> {vs(r['new'])}" for r in d["changed"]]
    lines += [f"licence: {r['package']} {vs(r['old'])} -> {vs(r['new'])}" for r in d["licences"]]
    lines += [f"new vulnerability: {r['id']} in {r['package']}" for r in d["new_vulnerabilities"]]
    lines += [f"no longer present: {r['id']} in {r['package']}" for r in d["fixed_vulnerabilities"]]
    lines.append(f"{len(d['added'])} added, {len(d['removed'])} removed, {len(d['changed'])} changed, {len(d['licences'])} licence changes, " + (
        f"{len(d['new_vulnerabilities'])} new vulnerabilities." if d["vulnerabilities_compared"] else
        "vulnerabilities not compared (both files need them: `vibeaudit sbom --osv`)."))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ command line
def open_project(path: str, config: Optional[str], excludes: List[str]) -> Project:
    from .config import project_options

    opts = project_options(path, config, offline=True, external="none")
    return Project(Path(path), opts.excludes + excludes, opts.max_file_bytes, ignore_file=not opts.no_config)


def write(out: str, body: str) -> None:
    if out == "-":
        sys.stdout.write(body)
    else:
        Path(out).write_bytes(body.encode("utf-8"))  # the same bytes on every OS


def cli(a: Any) -> int:
    if a.sbom_cmd == "diff":
        try:
            d = diff(load(a.old), load(a.new))
        except (OSError, ValueError) as e:
            print(f"vibeaudit: sbom diff: {e}", file=sys.stderr)
            return 2
        write(a.output, json.dumps(d, indent=2) + "\n" if a.format == "json" else diff_text(d))
        gates = a.fail_on or ["any"]
        if "vulnerability" in gates and not d["vulnerabilities_compared"]:
            print("vibeaudit: sbom diff: --fail-on vulnerability needs two SBOMs made with --osv; the check was not done", file=sys.stderr)
            return 2
        wanted = list(GATES.values()) if "any" in gates else [GATES[g] for g in gates if g != "none"]
        return 1 if any(d[k] for k in wanted) else 0
    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    project = open_project(a.path, a.config, a.exclude)
    inv = collect(project)
    code = 0
    if a.osv:
        try:
            add_vulnerabilities(inv, project)
        except ConnectionError as e:
            print(f"vibeaudit: sbom: {e}; the SBOM is written without vulnerabilities", file=sys.stderr)
            code = 2
    write(a.output, {"cyclonedx": cyclonedx, "spdx": spdx, "text": text}[a.format](inv))
    if a.format != "text":
        print(f"vibeaudit: {summary(inv)}", file=sys.stderr)
    return code
