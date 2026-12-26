"""Manifests and lockfiles read in full: every package with its hashes, licence, source and dependencies.

deps.py answers "which packages, at which version" for the vulnerability checks and leaves development dependencies and
unresolved versions out. The SBOM (sbom.py) and the supply-chain checks (supplychain.py) need all of it, so this module
parses each format once more, into `Lock` and `Decl`. Nothing is guessed: what a file does not say stays empty.
Files are untrusted: every level is checked for its type, and no parser recurses on the input's nesting.
"""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from . import deps as D
from .files import Project, SourceFile, file_signature
from .store import read_bounded_bytes

HASH_HEX = {"md5": 32, "sha1": 40, "sha256": 64, "sha384": 96, "sha512": 128}
EXACT = re.compile(r"v?\d[\w.+-]*")
SEMVER = re.compile(r"v?\d{1,20}\.\d{1,20}\.\d{1,20}(?:[-+][\w.+-]+)?")
Hash = Tuple[str, str, str]  # (algorithm, hex digest, artifact file name or URL, or "")


@dataclass
class Pkg:
    """One locked package."""
    key: str
    name: str
    version: str = ""
    line: int = 1
    dev: bool = False
    optional: bool = False
    hashes: List[Hash] = field(default_factory=list)
    license: str = ""
    resolved: str = ""  # where the lockfile says it is downloaded from, as written (may hold credentials: see clean_url)
    source: str = "registry"  # registry | git | url | path
    local: bool = False  # a package of this repository (workspace member, path dependency)
    deps: Optional[List[str]] = None  # keys of its dependencies; None when the format does not record them
    note: str = ""  # a checksum the format defines itself (go.sum h1:, yarn berry), which is not a file hash
    replaces: List[str] = field(default_factory=list)  # Composer: names this package stands in for


@dataclass
class Lock:
    ecosystem: str
    rel: str
    pkgs: Dict[str, Pkg] = field(default_factory=dict)
    by_spec: Dict[str, str] = field(default_factory=dict)  # "name@spec" or "folder|name" -> key
    specs: Dict[str, str] = field(default_factory=dict)  # "folder|name" -> the manifest spec the lockfile was made from
    records_dev: bool = False  # the format marks development packages itself
    has_hashes: bool = True  # the format holds integrity hashes
    _names: Dict[str, List[str]] = field(default_factory=dict)

    def add(self, pkg: Pkg) -> Pkg:
        return self.pkgs.setdefault(pkg.key, pkg)

    def named(self, name: str) -> List[str]:
        if not self._names:
            for p in self.pkgs.values():
                self._names.setdefault(norm(p.name, self.ecosystem), []).append(p.key)
        return self._names.get(norm(name, self.ecosystem), [])

    def find(self, d: "Decl", folder: str) -> List[str]:
        """The locked package(s) a declaration resolves to: exact where the format records it, else by name. A name
        locked at several versions gives the versions this repository's own packages ask for, or all of them."""
        for k in (f"{folder}|{d.alias}", f"{d.alias}@{d.spec}", f"{d.alias}@npm:{d.spec}"):
            if k in self.by_spec:
                return [self.by_spec[k]]
        keys = self.named(d.name)
        if len(keys) > 1:
            wanted = {k for p in self.pkgs.values() if p.local for k in p.deps or ()}
            keys = [k for k in keys if k in wanted] or keys
        return keys


@dataclass
class Decl:
    """One dependency as a manifest declares it."""
    name: str
    ecosystem: str
    file: str
    line: int
    spec: str = ""
    version: str = ""  # only when the manifest pins one exact version
    dev: bool = False
    alias: str = ""  # the name it is installed under, when renamed
    source: str = "registry"
    hashes: List[Hash] = field(default_factory=list)
    optional: bool = False  # npm optionalDependencies, a Python extra

    def __post_init__(self) -> None:
        self.alias = self.alias or self.name


def norm(name: str, ecosystem: str) -> str:
    if ecosystem == "PyPI":
        return D.pep503(name)
    return name.lower() if ecosystem in ("Packagist", "NuGet", "RubyGems", "Pub") else name


def on_host(url: str, domain: str) -> bool:
    """The URL's host is `domain` or under it; `https://pypi.org.example.com` and `https://example.com/pypi.org` are not."""
    try:
        host = (urllib.parse.urlsplit(url.strip()).hostname or "").rstrip(".")
    except ValueError:
        return False
    return host == domain or host.endswith("." + domain)


def clean_url(url: str) -> str:
    """A URL without credentials, query or fragment: lockfiles and manifests can hold `https://user:token@host`."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return ""
    if not re.fullmatch(r"(?:(?:git|hg|svn)\+)?(?:https?|ssh|file)|git", parts.scheme) or not re.fullmatch(r"[\w.:-]*", host, re.A):
        return ""
    if ":" in host:
        host = f"[{host}]"
    return urllib.parse.urlunsplit((parts.scheme, host + port, urllib.parse.quote(parts.path, safe="/%:@+~.-_"), "", ""))


def sri(value: Any, where: str = "") -> List[Hash]:
    """Hashes in any of the lockfile spellings: `sha512-<base64>` (several, space separated), `sha256:<hex>`."""
    out: List[Hash] = []
    for part in value.split()[:8] if isinstance(value, str) else []:
        m = re.fullmatch(r"(md5|sha1|sha256|sha384|sha512)([-:=])([A-Za-z0-9+/=]{20,200})", part)
        if not m:
            continue
        digest = m.group(3).lower()
        if m.group(2) == "-":
            try:
                digest = base64.b64decode(m.group(3), validate=True).hex()
            except (binascii.Error, ValueError):
                continue
        if re.fullmatch(r"[0-9a-f]{%d}" % HASH_HEX[m.group(1)], digest):
            out.append((m.group(1), digest, where))
    return out


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v: Any) -> list:
    return v if isinstance(v, list) else []


def _s(v: Any) -> str:
    return v if isinstance(v, str) else ""


# ------------------------------------------------------------------ a YAML subset
class Map(dict):
    """A mapping with the line it starts on."""
    line = 1


def _scalar(v: str) -> Any:
    if v[:1] in ("'", '"') and len(v) > 1:
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else v[1:]
    if v.startswith("{") and v.endswith("}"):
        out = Map()
        for part in v[1:-1].split(","):
            k, sep, val = part.partition(":")
            if sep:
                out[k.strip().strip("'\"")] = val.strip().strip("'\"")
        return out
    return v.split(" #", 1)[0].strip()


def mini_yaml(text: str) -> Map:
    """The nested block mappings of a machine-written YAML file (pnpm-lock.yaml, yarn berry, pubspec). Lists and block
    scalars are skipped. An indent stack instead of recursion, so hostile nesting only costs memory."""
    root = Map()
    stack: List[Tuple[int, Map]] = [(-1, root)]
    flow = 0
    for n, raw in enumerate(text.splitlines(), 1):
        body = raw.strip()
        if not body or body[0] in "#-%" or raw[0] == "\t":
            continue
        if body == "{":
            flow += 1
            continue
        if body in ("}", "},"):
            flow = max(0, flow - 1)
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if body[0] in "'\"":
            end = body.find(body[0], 1)
            if end < 0 or body[end + 1:end + 2] != ":":
                continue
            key, rest = body[1:end], body[end + 2:]
        else:
            at = body.find(": ")
            if at < 0:
                if not body.endswith(":"):
                    continue
                at = len(body) - 1
            key, rest = body[:at], body[at + 1:]
        while stack[-1][0] >= indent:
            stack.pop()
        rest = rest.strip()
        if rest == "{":
            child = Map()
            child.line = n
            stack[-1][1][key] = child
            stack.append((indent, child))
            flow += 1
            continue
        if flow:
            if rest.endswith("}"):
                rest = rest[:-1].rstrip()
                flow = max(0, flow - 1)
            if rest.endswith(","):
                rest = rest[:-1].rstrip()
        if rest and not rest.startswith("#"):
            stack[-1][1][key] = _scalar(rest)
        else:
            child = Map()
            child.line = n
            stack[-1][1][key] = child
            stack.append((indent, child))
    return root


# ------------------------------------------------------------------ lockfiles
def _liner(text: str, rx: str = "") -> Tuple[Callable[[int], int], Dict[str, int]]:
    """(offset -> line, the first offset of each group(1) of rx)."""
    newlines = [m.start() for m in re.finditer("\n", text)]
    where: Dict[str, int] = {}
    for m in re.finditer(rx, text) if rx else ():
        where.setdefault(m.group(1), m.start(1))
    return (lambda off: D._line_at(newlines, off)), where


JSON_KEY = r'(?m)^[ \t]*"([^"\n]+)":[ \t]*[{\[]'


def _npm(lock: Lock, text: str) -> None:
    data = _d(D._parsed_json(text))
    line, where = _liner(text, JSON_KEY)
    entries: Dict[str, dict] = {k: v for k, v in _d(data.get("packages")).items() if isinstance(v, dict)}
    v1 = not entries
    if v1:  # nested `dependencies`, with each package's own list in `requires`
        todo: List[Tuple[str, dict]] = [("", _d(data.get("dependencies")))]
        while todo and len(entries) < 200_000:
            base, level = todo.pop()
            for name, v in level.items():
                if isinstance(v, dict):
                    path = f"{base}node_modules/{name}"
                    entries[path] = {**v, "dependencies": _d(v.get("requires"))}
                    where.setdefault(path, where.get(name, 0))
                    if len(path) < 2000:
                        todo.append((path + "/", _d(v.get("dependencies"))))
    lock.records_dev = True

    def resolve(base: str, name: str) -> Optional[str]:
        for _ in range(100):
            path = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
            if path in entries:
                e = entries[path]
                return _s(e.get("resolved")) if e.get("link") else path
            if not base:
                return None
            base = (base.rsplit("/node_modules/", 1)[0] if "/node_modules/" in base
                    else "" if base.startswith("node_modules/") else base.rpartition("/")[0])
        return None

    for path, e in entries.items():
        if e.get("link"):
            continue
        local = "node_modules/" not in path
        names = {**_d(e.get("dependencies")), **_d(e.get("optionalDependencies")), **_d(e.get("peerDependencies")),
                 **(_d(e.get("devDependencies")) if local else {})}
        keys = [r for r in (resolve(path, str(n)) for n in names) if r is not None]
        resolved, version, lic = _s(e.get("resolved")), _s(e.get("version")), e.get("license")
        name = _s(e.get("name")) or path.rsplit("node_modules/", 1)[-1]
        if version.startswith("npm:"):  # version 1 writes an alias as npm:real@1.2.3
            name, _, version = version[4:].rpartition("@")
        if not EXACT.fullmatch(version):  # lockfile version 1 writes a git or tarball source here
            resolved, version = resolved or version, ""
        lock.add(Pkg(path, name, version, line(where.get(path, 0)),
                     bool(e.get("dev")), bool(e.get("optional") or e.get("devOptional")), sri(e.get("integrity")),
                     _s(lic) or _s(_d(lic).get("type")), resolved, source_kind(resolved), local, keys,
                     "bundled" if e.get("inBundle") or e.get("bundled") else ""))
        if v1 and path.count("node_modules/") == 1:
            lock.by_spec["|" + path[len("node_modules/"):]] = path
        for section in ("dependencies", "devDependencies", "optionalDependencies") if local else ():
            for n, spec in _d(e.get(section)).items():
                lock.specs[f"{path}|{n}"] = str(spec)
                target = resolve(path, str(n))
                if target is not None:
                    lock.by_spec[f"{path}|{n}"] = target


PNPM_ID = re.compile(r"^/?((?:@[^/@\s]+/)?[^/@\s(]+)[/@]([^\s(]+)")


def _pnpm(lock: Lock, text: str) -> None:
    data = mini_yaml(text)
    v5 = str(data.get("lockfileVersion")).startswith("5")
    packages, snapshots = _d(data.get("packages")), _d(data.get("snapshots"))

    def ident(raw: str) -> Tuple[str, str]:
        m = PNPM_ID.match(raw)
        if not m:
            return raw.split("(", 1)[0], ""
        return m.group(1), m.group(2).split("_", 1)[0] if v5 else m.group(2)

    ids: Set[str] = {"@".join(ident(raw)) for raw in packages}

    def ref(name: str, version: str) -> Optional[str]:
        version = version.split("(", 1)[0]
        if v5 and not version.startswith("/"):
            version = version.split("_", 1)[0]
        return next((k for k in (f"{name}@{version}", "@".join(ident(version))) if k in ids), None)

    for raw, v in packages.items():
        e = _d(v)
        name, version = ident(raw)
        res = _d(e.get("resolution"))
        url = _s(res.get("tarball")) or _s(res.get("repo"))
        if not EXACT.fullmatch(version):  # a git or tarball dependency is keyed by its URL
            url, name, version = url or version, _s(e.get("name")) or name, _s(e.get("version"))
        lock.add(Pkg("@".join(ident(raw)), name, version, getattr(v, "line", 1), e.get("dev") == "true", e.get("optional") == "true",
                     sri(res.get("integrity")), "", url, "git" if res.get("repo") else source_kind(url), False, []))
    lock.records_dev = any(p.dev for p in lock.pkgs.values())
    for raw, v in [*packages.items(), *snapshots.items()]:
        pkg = lock.pkgs.get("@".join(ident(raw)))
        for n, ver in {**_d(_d(v).get("dependencies")), **_d(_d(v).get("optionalDependencies"))}.items():
            k = ref(n, str(ver))
            if pkg and k and pkg.deps is not None and k not in pkg.deps:
                pkg.deps.append(k)
    for folder, imp in (_d(data.get("importers")) or {".": data}).items():
        folder = "" if folder == "." else folder.strip("/")
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for n, v in _d(_d(imp).get(section)).items():
                inline = isinstance(v, dict)
                spec = v.get("specifier") if inline else _d(_d(imp).get("specifiers")).get(n)
                if isinstance(spec, str):
                    lock.specs[f"{folder}|{n}"] = spec
                k = ref(n, _s(v.get("version")) if inline else str(v))
                if k:
                    lock.by_spec[f"{folder}|{n}"] = k


YARN_HEAD = re.compile(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@')


def _yarn_v1(text: str) -> Map:
    """yarn.lock version 1 is YAML-like, with a space instead of the colon."""
    data, block = Map(), Map()
    sub: Optional[Map] = None
    for n, raw in enumerate(text.splitlines(), 1):
        body = raw.strip()
        if not body or body.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            block, sub = Map(), None
            block.line = n
            data[body.rstrip(":")] = block
        elif indent == 2 and body.endswith(":"):
            sub = block[body[:-1]] = Map()
        else:
            m = re.match(r'("[^"]+"|\S+)\s+(\S.*)$', body)
            if m:
                (sub if indent >= 4 and sub is not None else block)[m.group(1).strip('"')] = m.group(2).strip('"')
    return data


def _yarn(lock: Lock, text: str) -> None:
    berry = bool(re.search(r"(?m)^__metadata:", text))
    lock.has_hashes = not berry  # its checksums are of yarn's own archives, and left out for optional platforms
    blocks: List[Tuple[Pkg, dict]] = []
    for head, e in (mini_yaml(text) if berry else _yarn_v1(text)).items():
        m = YARN_HEAD.match(head)
        if not m or not isinstance(e, dict):
            continue
        specs = [s.strip().strip('"') for s in head.split(",")]
        name, version, url, hashes = m.group(1), _s(e.get("version")), _s(e.get("resolved")), sri(e.get("integrity"))
        resolution = _s(e.get("resolution"))
        local = "@workspace:" in resolution
        alias = next((s.split("@npm:", 1)[1] + "@" for s in specs if re.search(r"@npm:[@A-Za-z]", s)), "")  # version 1: "a@npm:real@^1"
        real = YARN_HEAD.match(resolution or alias)
        if real and (resolution or not urllib.parse.urlsplit(url).path.startswith(f"/{name}/-/")):  # an entry can hold the plain name and an alias
            name = real.group(1)
        if resolution and not local and "@npm:" not in resolution:
            url = resolution[len(name) + 1:]
        kind = source_kind(url)
        if not berry and kind == "registry":
            url, _, frag = url.partition("#")
            hashes = hashes or sri("sha1:" + frag)
        pkg = lock.add(Pkg(f"{name}@{version}", name, version, getattr(e, "line", 1), hashes=hashes, resolved=url,
                           source=kind, local=local, deps=[], note=_s(e.get("checksum"))))
        blocks.append((pkg, e))
        for s in specs:
            lock.by_spec.setdefault(s, pkg.key)
    for pkg, e in blocks:
        for n, spec in {**_d(e.get("dependencies")), **_d(e.get("optionalDependencies"))}.items():
            k = lock.by_spec.get(f"{n}@{spec}") or lock.by_spec.get(f"{n}@npm:{spec}")
            if k and pkg.deps is not None and k not in pkg.deps:
                pkg.deps.append(k)


def _bun(lock: Lock, text: str) -> None:
    # JSON with trailing commas; a string is matched whole, so a comma inside one is left alone
    data = _d(D._parsed_json(re.sub(r'("(?:[^"\\\n]|\\.)*")|,(?=\s{0,200}[}\]])', lambda m: m.group(1) or "", text)))
    line, where = _liner(text, JSON_KEY)
    packages = {k: v for k, v in _d(data.get("packages")).items() if isinstance(v, list) and v and isinstance(v[0], str)}

    def resolve(base: str, name: str) -> Optional[str]:
        for _ in range(100):
            path = f"{base}/{name}" if base else name
            if path in packages or not base:
                return path if path in packages else None
            base = base.rpartition("/")[0]
        return None

    for key, v in packages.items():
        m = re.match(r"((?:@[^@/]+/)?[^@]+)@(.*)$", v[0])
        if not m:
            continue
        ident = m.group(2)
        registry = bool(EXACT.fullmatch(ident))
        info = next((x for x in v[1:] if isinstance(x, dict)), {})
        url = (_s(v[1]) if len(v) > 1 else "") if registry else ident
        names = {**_d(info.get("dependencies")), **_d(info.get("optionalDependencies"))}
        lock.add(Pkg(key, m.group(1), ident if registry else "", line(where.get(key, 0)), hashes=sri(v[-1]), resolved=url,
                     source=source_kind(url), local=ident.startswith(("workspace:", "link:", "file:")),
                     deps=[r for r in (resolve(key, n) for n in names) if r]))
    for folder, ws in _d(data.get("workspaces")).items():
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for n, spec in _d(_d(ws).get(section)).items():
                lock.specs[f"{folder}|{n}"] = str(spec)
                k = resolve("", n)
                if k:
                    lock.by_spec[f"{folder}|{n}"] = k


def _toml_packages(text: str) -> List[Tuple[dict, int]]:
    line, _ = _liner(text)
    starts = [m.start() for m in re.finditer(r"(?m)^\[\[package\]\]", text)]
    return [(p, line(starts[i]) if i < len(starts) else 1) for i, p in enumerate(_l(_d(D._parsed_toml(text)).get("package")))
            if isinstance(p, dict) and _s(p.get("name"))]


def _python_source(src: dict, p: dict, uv: bool) -> Tuple[str, str]:
    """(kind, url) of a poetry.lock, uv.lock or pdm.lock package."""
    if src.get("git") or src.get("type") == "git" or p.get("git"):
        return "git", _s(src.get("git")) or _s(src.get("url")) or _s(p.get("git"))
    if any(k in src for k in ("path", "editable", "virtual", "directory")) or p.get("path") or src.get("type") in ("file", "directory"):
        return "path", ""
    if src.get("type") == "url" or uv and src.get("url") or p.get("url"):
        return "url", _s(src.get("url")) or _s(p.get("url"))
    return "registry", _s(src.get("registry")) or _s(src.get("url"))  # a private index, when poetry names one


def _python(lock: Lock, text: str) -> None:
    """poetry.lock, uv.lock and pdm.lock."""
    uv = lock.rel.endswith("uv.lock")
    rows = _toml_packages(text)
    old_files = _d(_d(_d(D._parsed_toml(text)).get("metadata")).get("files"))
    for p, line in rows:
        name, version = p["name"], _s(p.get("version"))
        kind, url = _python_source(_d(p.get("source")), p, uv)
        files = _l(p.get("files")) or _l(old_files.get(name)) or [p.get("sdist"), *_l(p.get("wheels"))]
        groups = p.get("groups")
        dev = p.get("category") == "dev" or (isinstance(groups, list) and bool(groups) and not {"main", "default"} & {str(g) for g in groups})
        lock.records_dev = lock.records_dev or "category" in p or isinstance(groups, list)
        lock.add(Pkg(f"{D.pep503(name)}@{version}", name, version, line, dev, p.get("optional") is True,
                     [h for f in files for h in sri(_d(f).get("hash"), _s(_d(f).get("url")) or _s(_d(f).get("file")))],
                     "", url, kind, uv and kind == "path", []))
    for p, _line in rows:
        pkg = lock.pkgs[f"{D.pep503(p['name'])}@{_s(p.get('version'))}"]
        groups_ = [p.get("dependencies")]
        if uv:
            # not its dev-dependencies: those belong to the project itself, whose manifest declares them
            groups_ += _d(p.get("optional-dependencies")).values()
        for item in [x for g in groups_ for x in (g if isinstance(g, list) else _d(g))]:
            m = D.REQ_LINE.match(item) if isinstance(item, str) else None
            name, version = (m.group(1), "") if m else (_s(_d(item).get("name")), _s(_d(item).get("version")))
            for k in lock.named(name) if name else []:
                if pkg.deps is not None and k not in pkg.deps and (not version or k.endswith("@" + version)):
                    pkg.deps.append(k)


def _pipfile(lock: Lock, text: str) -> None:
    data = _d(D._parsed_json(text))
    lock.records_dev = True
    sources = {_s(_d(s).get("name")): _s(_d(s).get("url")) for s in _l(_d(data.get("_meta")).get("sources"))}
    line, where = _liner(text, JSON_KEY)
    for section in ("default", "develop"):
        for name, v in _d(data.get(section)).items():
            e = _d(v)
            version = _s(e.get("version")).lstrip("=")
            kind = "git" if e.get("git") else "url" if e.get("file") else "path" if e.get("path") else "registry"
            lock.add(Pkg(f"{D.pep503(name)}@{version}", name, version, line(where.get(name, 0)), section == "develop",
                         hashes=[h for x in _l(e.get("hashes")) for h in sri(x)],
                         resolved=_s(e.get("git")) or _s(e.get("file")) or sources.get(_s(e.get("index")), ""),
                         source=kind, local=kind == "path"))


def _cargo(lock: Lock, text: str) -> None:
    rows = _toml_packages(text)
    old = _d(_d(D._parsed_toml(text)).get("metadata"))
    for p, line in rows:
        name, version, src = p["name"], _s(p.get("version")), _s(p.get("source"))
        digest = _s(p.get("checksum")) or _s(old.get(f"checksum {name} {version} ({src})"))
        lock.add(Pkg(f"{name}@{version}", name, version, line, hashes=sri("sha256:" + digest),
                     resolved=re.sub(r"^(?:registry|sparse|git)\+", "", src), source="git" if src.startswith("git+") else "registry",
                     local=not src, deps=[]))
    for p, _line in rows:
        pkg = lock.pkgs[f"{p['name']}@{_s(p.get('version'))}"]
        for item in _l(p.get("dependencies")):
            parts = str(item).split(" ")
            for k in lock.named(parts[0]):
                if pkg.deps is not None and k not in pkg.deps and (len(parts) < 2 or k == f"{parts[0]}@{parts[1]}"):
                    pkg.deps.append(k)


def _composer(lock: Lock, text: str) -> None:
    data = _d(D._parsed_json(text))
    line, where = _liner(text, r'(?m)^[ \t]{4,12}"name":[ \t]*"([^"\n]+)"')
    lock.records_dev = True
    lock.has_hashes = False  # dist.shasum is empty for GitHub archives, by design
    rows = [(p, sec == "packages-dev") for sec in ("packages", "packages-dev") for p in _l(data.get(sec))
            if isinstance(p, dict) and _s(p.get("name"))]
    keys = {p["name"].lower() for p, _dev in rows}
    for p, dev in rows:
        dist, src, lic = _d(p.get("dist")), _d(p.get("source")), p.get("license")
        lics = [x for x in (lic if isinstance(lic, list) else [lic]) if isinstance(x, str)]
        path = dist.get("type") == "path"
        lock.add(Pkg(p["name"].lower(), p["name"], re.sub(r"^v(?=\d)", "", _s(p.get("version"))), line(where.get(p["name"], 0)), dev,
                     hashes=sri("sha1:" + _s(dist.get("shasum"))), license=" OR ".join(lics),
                     resolved=_s(dist.get("url")) or _s(src.get("url")), source="path" if path else "registry", local=path,
                     deps=[r.lower() for r in _d(p.get("require")) if r.lower() in keys],
                     replaces=[r.lower() for r in (*_d(p.get("replace")), *_d(p.get("provide")))]))


def _pubspec(lock: Lock, text: str) -> None:
    lock.records_dev = True
    lock.has_hashes = "sha256:" in text  # recorded since Dart 2.19
    for name, v in _d(mini_yaml(text).get("packages")).items():
        e, desc = _d(v), _d(_d(v).get("description"))
        src = _s(e.get("source"))
        if src == "sdk":
            continue
        lock.add(Pkg(name, name, _s(e.get("version")), getattr(v, "line", 1), "direct dev" in _s(e.get("dependency")),
                     hashes=sri("sha256:" + _s(desc.get("sha256"))), resolved=_s(desc.get("url")),
                     source={"hosted": "registry", "git": "git", "path": "path"}.get(src, "url"), local=src == "path"))


GEM_SPEC = re.compile(r"^( {2,6})([A-Za-z0-9_.-]{1,120})(?: \(([^)\n]{0,120})\))?!?(?: sha256=([0-9a-f]{64}))?\s*$")


def _gemfile(lock: Lock, text: str) -> None:
    section = remote = ""
    lock.has_hashes = bool(re.search(r"(?m)^CHECKSUMS", text))
    current: Optional[Pkg] = None
    wanted: List[Tuple[Pkg, str]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = GEM_SPEC.match(raw)
        if raw and not raw[0].isspace():
            section, remote, current = raw.strip(), "", None
        elif raw.startswith("  remote: "):
            remote = raw[10:].strip()
        elif not m:
            continue
        elif section in ("GEM", "GIT", "PATH") and len(m.group(1)) == 4:
            version = re.match(r"\d[^-\s]*", m.group(3) or "")
            current = lock.add(Pkg(m.group(2).lower(), m.group(2), version.group(0) if version else "", n, resolved=remote,
                                   source={"GIT": "git", "PATH": "path"}.get(section, "registry"), local=section == "PATH", deps=[]))
        elif section in ("GEM", "GIT", "PATH") and len(m.group(1)) == 6 and current:
            wanted.append((current, m.group(2).lower()))
        elif section == "CHECKSUMS" and m.group(4) and m.group(2).lower() in lock.pkgs:
            lock.pkgs[m.group(2).lower()].hashes.append(("sha256", m.group(4), ""))
    for pkg, name in wanted:
        if name in lock.pkgs and pkg.deps is not None and name not in pkg.deps:
            pkg.deps.append(name)


def _gomod(lock: Lock, text: str) -> None:
    lock.has_hashes = False  # go.sum holds them, in Go's own h1: format
    for mod, version, line, _indirect in D.go_requires(text):
        lock.add(Pkg(mod, mod, version, line))


def gosum(text: str) -> Dict[Tuple[str, str], str]:
    """(module, version) -> its h1: checksum, or "" when go.sum has only the checksum of the module's go.mod."""
    out: Dict[Tuple[str, str], str] = {}
    for m in re.finditer(r"(?m)^([^\s]{1,300}) (v[^\s/]{1,100})(/go\.mod)? (h1:[A-Za-z0-9+/=]{44})[ \t]*$", text):
        if m.group(3):
            out.setdefault((m.group(1), m.group(2)), "")
        else:
            out[(m.group(1), m.group(2))] = m.group(4)
    return out


def _nuget(lock: Lock, text: str) -> None:
    line, where = _liner(text, JSON_KEY)
    for group in _d(_d(D._parsed_json(text)).get("dependencies")).values():
        rows = {k.lower(): (k, _d(v)) for k, v in _d(group).items()}
        for low, (name, e) in rows.items():
            version = _s(e.get("resolved"))
            pkg = lock.add(Pkg(f"{low}@{version}", name, version, line(where.get(name, 0)), hashes=sri("sha512-" + _s(e.get("contentHash"))),
                               local=e.get("type") == "Project", deps=[]))
            for dep in _d(e.get("dependencies")):
                hit = rows.get(dep.lower())
                k = f"{dep.lower()}@{_s(hit[1].get('resolved'))}" if hit else ""
                if k and pkg.deps is not None and k not in pkg.deps:
                    pkg.deps.append(k)


def _gradle(lock: Lock, text: str) -> None:
    lock.has_hashes = False  # they live in gradle/verification-metadata.xml
    lock.records_dev = True
    for n, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"([\w.-]+:[\w.-]+):([\w.+-]+)=(.*)$", raw)
        if m:
            lock.add(Pkg(m.group(1), m.group(1), m.group(2), n, all("test" in c for c in m.group(3).lower().split(","))))


# in each ecosystem, the order a folder with several lockfiles is read in
PARSERS: Dict[str, Tuple[str, Callable[[Lock, str], None]]] = {
    "package-lock.json": ("npm", _npm), "npm-shrinkwrap.json": ("npm", _npm), "pnpm-lock.yaml": ("npm", _pnpm), "yarn.lock": ("npm", _yarn),
    "bun.lock": ("npm", _bun), "poetry.lock": ("PyPI", _python), "uv.lock": ("PyPI", _python), "pdm.lock": ("PyPI", _python),
    "Pipfile.lock": ("PyPI", _pipfile), "Cargo.lock": ("crates.io", _cargo), "composer.lock": ("Packagist", _composer),
    "pubspec.lock": ("Pub", _pubspec), "Gemfile.lock": ("RubyGems", _gemfile), "go.mod": ("Go", _gomod),
    "packages.lock.json": ("NuGet", _nuget), "gradle.lockfile": ("Maven", _gradle),
}


def source_kind(url: str) -> str:
    """registry (a package archive, or nothing recorded) | git | url | path, from where a lockfile or manifest points."""
    low = url.lower()
    if low.startswith(("git+", "git:", "git@", "ssh:", "github:", "gitlab:", "bitbucket:")) or re.search(r"\.git(?:[#@?]|$)", low) \
            or on_host(low, "codeload.github.com") or re.match(r"[\w.-]+/[\w.-]+(?:#|$)", low):
        return "git"
    if low.startswith(("file:", "link:", "portal:", "workspace:", ".", "/")):
        return "path"
    return "registry"


def read(path: Path) -> str:
    try:
        if not file_signature(path):
            return ""
        return read_bounded_bytes(path, D.MAX_LOCK_BYTES).decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    except (OSError, ValueError):
        return ""


def load(project: Project, rel: str) -> Optional[Lock]:
    """The parsed lockfile at `rel`, or None when it is missing, too large or of no known format."""
    name = rel.rsplit("/", 1)[-1]
    text = read(project.root / rel)
    if not text.strip() or name not in PARSERS:
        return None
    ecosystem, parse = PARSERS[name]
    out = Lock(ecosystem, rel)
    parse(out, text)
    if name == "go.mod":
        sums = gosum(read(project.root / (rel[:-len("go.mod")] + "go.sum")))
        for p in out.pkgs.values():
            p.note = sums.get((p.name, p.version), "")
    return out


def find(project: Project) -> List[str]:
    """The project's lockfiles, without those of its tests' sample projects: one per folder and ecosystem."""
    order = list(PARSERS)
    best: Dict[Tuple[str, str], int] = {}
    for f in project.files:
        folder, _, name = f.rel.rpartition("/")
        if name in PARSERS and not f.is_test:
            key = (folder, PARSERS[name][0])
            best[key] = min(best.get(key, len(order)), order.index(name))
    return sorted(f"{folder}/{order[i]}" if folder else order[i] for (folder, _eco), i in best.items())


def resolve(locks: Dict[Tuple[str, str], Lock], d: Decl) -> List[Tuple[str, str]]:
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


# ------------------------------------------------------------------ manifests
def declared(project: Project) -> List[Decl]:
    """Every dependency the project's manifests declare, development ones and unpinned ones included."""
    out: List[Decl] = []
    for f in project.files:
        name = f.rel.rsplit("/", 1)[-1]
        if f.is_test or not _is_manifest(f.rel, name) or not f.text:
            continue
        out += _declared(f, name)
    return out


MANIFESTS = {"package.json", "pyproject.toml", "Pipfile", "go.mod", "Cargo.toml", "composer.json", "pom.xml", "build.gradle",
             "build.gradle.kts", "Directory.Packages.props", "packages.config", "pubspec.yaml", "Gemfile"}
REQUIREMENTS = re.compile(r"(?:^|/)(?:requirements[\w.-]*|requirements/[^/]+)\.(?:txt|in)$")


def _is_manifest(rel: str, name: str) -> bool:
    return name in MANIFESTS or D.is_gradle_catalog(name) or name.endswith((".csproj", ".fsproj", ".vbproj")) or bool(REQUIREMENTS.search(rel))


def _declared(f: SourceFile, name: str) -> Iterator[Decl]:
    text = f.text or ""
    if name == "package.json":
        data = _d(D._parsed_json(text))
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for dep, v in _d(data.get(section)).items():
                spec = rng = str(v)
                real, kind = dep, source_kind(spec)
                if spec.startswith("npm:"):
                    real, kind = spec[4:], "registry"
                    if "@" in real[1:]:
                        real, _, rng = real.rpartition("@")
                elif re.match(r"https?:", spec) and kind == "registry":
                    kind = "url"
                yield Decl(real, "npm", f.rel, D._line_of(f, f'"{dep}"'), spec, rng if SEMVER.fullmatch(rng) else "",
                           section == "devDependencies", dep, kind, optional=section == "optionalDependencies")
    elif name == "pyproject.toml":
        yield from _pyproject(f, text)
    elif name == "Pipfile":
        data = _d(D._parsed_toml(text))
        for section in ("packages", "dev-packages"):
            for dep, v in _d(data.get(section)).items():
                yield _py_table(f, dep, v, section == "dev-packages")
    elif REQUIREMENTS.search(f.rel):
        yield from _requirements(f)
    elif name == "go.mod":
        for mod, version, line, indirect in D.go_requires(text):
            if not indirect:
                yield Decl(mod, "Go", f.rel, line, version, version)
    elif name == "Cargo.toml":
        data = _d(D._parsed_toml(text))
        for table in [data, *(_d(t) for t in _d(data.get("target")).values()), _d(data.get("workspace"))]:
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                for dep, v in _d(table.get(section)).items():
                    e = _d(v)
                    if e.get("workspace") is True:
                        continue  # declared once, in the workspace's own table
                    spec = _s(v) or _s(e.get("version"))
                    yield Decl(_s(e.get("package")) or dep, "crates.io", f.rel, D._line_of(f, dep), spec, spec[1:].strip() if spec.startswith("=") else "",
                               section != "dependencies", dep, "git" if e.get("git") else "path" if e.get("path") else "registry")
    elif name == "composer.json":
        data = _d(D._parsed_json(text))
        for section in ("require", "require-dev"):
            for dep, v in _d(data.get(section)).items():
                if "/" in dep:  # not php, ext-json
                    yield Decl(dep, "Packagist", f.rel, D._line_of(f, f'"{dep}"'), str(v),
                               str(v).lstrip("v") if SEMVER.fullmatch(str(v)) else "", section == "require-dev")
    elif name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        for mod, version, line, dev in D.maven_declared(name, text):
            yield Decl(mod, "Maven", f.rel, line, version, version if re.fullmatch(r"\d[\w.-]*", version) else "", dev)
    elif D.is_gradle_catalog(name):
        for mod, spec, exact, line in D.gradle_catalog_declared(text):
            yield Decl(mod, "Maven", f.rel, line, spec, exact)
    elif name == "pubspec.yaml":
        data = mini_yaml(text)
        for section in ("dependencies", "dev_dependencies"):
            for dep, v in _d(data.get(section)).items():
                e = _d(v)
                if "sdk" in e:
                    continue
                spec = _s(v) or _s(e.get("version"))
                yield Decl(dep, "Pub", f.rel, D._line_of(f, dep), spec, spec if SEMVER.fullmatch(spec) else "",
                           section == "dev_dependencies", "", "git" if "git" in e else "path" if "path" in e else "registry")
    elif name == "Gemfile":
        yield from _gems(f, text)
    else:
        for pkg, version, line in D.nuget_declared(text):
            yield Decl(pkg, "NuGet", f.rel, line, version, version.strip("[]") if re.fullmatch(r"\[?\d[\w.\-+]{0,50}\]?", version) else "")


def _gems(f: SourceFile, text: str) -> Iterator[Decl]:
    runtime = {n for _g, _v, n in D.gemfile_dependencies(text)}
    for n, raw in enumerate(text.splitlines(), 1):
        m = D._GEM_LINE.match(raw.split("#", 1)[0])
        if not m:
            continue
        rest = m.group(2)
        kind = ("path" if re.search(r"\bpath\s*(?::|=>)", rest) else
                "git" if re.search(r"\b(?:git|github|gist|bitbucket)\s*(?::|=>)", rest) else "registry")
        spec = ", ".join(re.findall(r"""(?:^|,)\s*['"]([^'"]{1,60})['"]""", rest))
        exact = re.fullmatch(r"=?\s*(\d+(?:\.\w+)+)", spec)
        yield Decl(m.group(1), "RubyGems", f.rel, n, spec, exact.group(1) if exact else "", kind == "registry" and n not in runtime, "", kind,
                   optional=bool(re.search(r"\bplatforms?\s*(?::|=>)", rest)))  # Bundler locks it only for those platforms


def _py_decl(f: SourceFile, name: str, spec: str, dev: bool = False, source: str = "registry", line: int = 0) -> Decl:
    pin = re.fullmatch(r"===?\s*([A-Za-z0-9.+!_-]+)", spec.strip())
    return Decl(name, "PyPI", f.rel, line or D._line_of(f, name), spec.strip(), pin.group(1) if pin else "", dev, "", source)


def _py_table(f: SourceFile, name: str, v: Any, dev: bool) -> Decl:
    """A Pipfile or poetry dependency: a version string or a table."""
    e = _d(v)
    kind = "git" if e.get("git") else "path" if e.get("path") else "url" if e.get("url") or e.get("file") else "registry"
    return _py_decl(f, name, _s(v) or _s(e.get("version")), dev, kind)


def _pep508(f: SourceFile, spec: str, dev: bool = False, line: int = 0) -> Optional[Decl]:
    m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", spec.split(";", 1)[0].strip())
    if not m:
        return None
    rest = m.group(2).strip()
    if rest.startswith("@"):
        return _py_decl(f, m.group(1), "", dev, "git" if "git+" in rest else "path" if "file:" in rest else "url", line)
    if rest and rest[0] not in "=<>~!(":
        return None  # not a requirement: a path, a URL, prose
    return _py_decl(f, m.group(1), rest, dev, "registry", line)


DEV_GROUP = re.compile(r"(?i)(?:dev|develop|development|tests?|testing|lint|docs?|typing)")


def _pyproject(f: SourceFile, text: str) -> Iterator[Decl]:
    data = _d(D._parsed_toml(text))
    table, tool = _d(data.get("project")), _d(data.get("tool"))
    poetry, uv = _d(tool.get("poetry")), _d(tool.get("uv"))
    sources = {D.pep503(str(k)): _d(v) for k, v in _d(uv.get("sources")).items()}
    rows = [(s, False, False) for s in _l(table.get("dependencies"))]
    rows += [(s, bool(DEV_GROUP.fullmatch(n)), True) for n, g in _d(table.get("optional-dependencies")).items() for s in _l(g)]
    for groups in (_d(data.get("dependency-groups")), {"": uv.get("dev-dependencies")}, _d(_d(tool.get("pdm")).get("dev-dependencies"))):
        rows += [(s, True, False) for g in groups.values() for s in _l(g)]
    own = D.pep503(_s(table.get("name")) or _s(poetry.get("name")))
    for spec, dev, extra in rows:
        d = _pep508(f, spec, dev) if isinstance(spec, str) else None
        if d is None or D.pep503(d.name) == own:
            continue
        src = sources.get(D.pep503(d.name), {})
        d.source = "git" if src.get("git") else "path" if src.get("path") or src.get("workspace") else "url" if src.get("url") else d.source
        d.optional = extra
        yield d
    tables = [(_d(poetry.get("dependencies")), False), (_d(poetry.get("dev-dependencies")), True)]
    tables += [(_d(_d(g).get("dependencies")), n != "main") for n, g in _d(poetry.get("group")).items()]
    for deps, dev in tables:
        for name, v in deps.items():
            if name.lower() != "python":
                yield _py_table(f, name, v, dev)


def _requirements(f: SourceFile) -> Iterator[Decl]:
    dev = bool(re.search(r"(?i)(?:dev|test|lint|docs?)[\w.-]*\.(?:txt|in)$", f.rel.rsplit("/", 1)[-1]))
    logical: List[str] = []
    start = 1
    for n, raw in enumerate(f.lines, 1):
        if not logical:
            start = n
        logical.append(re.sub(r"(?:^|\s)#.*$", "", raw).rstrip("\\"))
        if raw.endswith("\\"):
            continue
        line = " ".join(logical).strip()
        logical = []
        egg = re.search(r"#egg=([A-Za-z0-9._-]+)", line)
        if egg:
            yield _py_decl(f, egg.group(1), "", dev, "git" if "git+" in line else "url", start)
            continue
        hashes = [h for m in re.finditer(r"--hash[= ](\S+)", line) for h in sri(m.group(1))]
        line = line.split(" --", 1)[0].strip()
        d = None if not line or line.startswith("-") else _pep508(f, line, dev, start)
        if d:
            d.hashes = hashes
            yield d
