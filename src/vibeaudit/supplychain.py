"""Supply-chain checks over lockfiles, package manager settings, install scripts and workflow pins (all experimental).

DEP010 a lockfile holds packages without an integrity hash, or go.sum is not committed
DEP011 a lockfile and its manifest do not agree, so an install resolves something nobody reviewed
DEP012 a locked package comes from an unexpected registry, a git or plain-HTTP URL, or another package's archive
DEP013 dependency confusion: an internal package name, or package sources, that let a public package win
DEP014 an install script fetches and runs code, hides what it runs, or reads credentials (read, never run)
DEP015 a workflow uses a container image by tag, or one action version pinned to different commits
DEP016 risk signals, not vulnerabilities: a new publisher, or provenance missing (`scan --risk-signals` only)

Everything but DEP016 and two online additions (private-looking names, moved action tags) works offline from the files.
Already covered elsewhere and left there: DEP005 (no lockfile), DEP006 (curl | sh in a script), DEP008 (extra pip index),
CFG010 (actions by tag or branch).
"""
from __future__ import annotations

import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from . import deps as D
from . import lockfiles as L
from .files import Project, SourceFile

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

# which manifests a lockfile is made from; a requirements.txt beside a poetry.lock is its own thing
MANIFEST_OF = {"package.json": "npm", "pyproject.toml": "PyPI", "Pipfile": "PyPI", "Cargo.toml": "crates.io", "composer.json": "Packagist",
               "pubspec.yaml": "Pub", "Gemfile": "RubyGems"}
HOSTS = {"npm": {"registry.npmjs.org", "registry.yarnpkg.com"}, "PyPI": {"pypi.org", "files.pythonhosted.org"},
         "crates.io": {"github.com", "index.crates.io"}, "Pub": {"pub.dev", "pub.dartlang.org"}, "RubyGems": {"rubygems.org"}}
CONFIGS = re.compile(r"(?:^|/)(?:\.npmrc|\.yarnrc(?:\.yml)?|bunfig\.toml|pnpm-workspace\.yaml|pyproject\.toml|uv\.toml|pip\.(?:conf|ini)|Pipfile"
                     r"|requirements[\w.-]*\.(?:txt|in)|\.cargo/config(?:\.toml)?|Gemfile|nuget\.config|pubspec\.yaml)$", re.I)
FORCED = re.compile(r"""(?m)["']?(@?[\w./-]{1,200})["']?[ \t]*:[ \t]*["']?(?:github:|git[+@:]|https?://)""")
PRIVATE_LOOKING = re.compile(r"(?i)(?:^|[-_.])(?:internal|private|intranet|inhouse|corp)(?:$|[-_.])")


def _some(names: List[str], n: int = 5) -> str:
    return ", ".join(f"`{x}`" for x in names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


class SupplyChain:
    def __init__(self, project: Project, add: Add):
        self.p = project
        self.add = add

    def run(self) -> None:
        self.locks: Dict[str, L.Lock] = {rel: lk for rel in L.find(self.p) if (lk := L.load(self.p, rel)) is not None}
        self.decls = L.declared(self.p) if self.locks or any(f.rel.endswith("package.json") for f in self.p.files) else []
        for lk in self.locks.values():
            self.hashes(lk)
            self.sources(lk)
        self.in_step()
        self.confusion()
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            if f.is_test or name not in ("package.json", "composer.json", "setup.py") or f.text is None:
                continue
            if name in ("package.json", "composer.json"):
                self.scripts(f)
            else:
                why = suspicious(f.text)
                if why:
                    self.add(f, why[1], "DEP014", f"setup.py runs at install time and {why[0]}.")
        self.actions()

    # ---------------------------------------------------------- lockfiles
    def hashes(self, lk: L.Lock) -> None:
        if lk.rel.endswith("go.mod"):
            replaced = go_replaced(self._text(lk.rel))
            need = [p for p in lk.pkgs.values() if p.name not in replaced]
            if need and not L.read(self.p.root / (lk.rel[:-len("go.mod")] + "go.sum")):
                self.add(lk.rel, need[0].line, "DEP010", "go.sum is not committed, so module downloads are not checked against known hashes.")
            return
        if not lk.has_hashes:
            return
        npm_lock = lk.rel.endswith(("package-lock.json", "npm-shrinkwrap.json"))
        pkgs = [p for p in lk.pkgs.values() if not p.local and p.source == "registry" and p.version
                and (not npm_lock or p.resolved)]
        bare = [p for p in pkgs if not p.hashes and not p.note and not p.resolved.startswith("runtime:")]  # pnpm's Node.js: a hash per platform
        if bare:
            self.add(lk.rel, min(p.line for p in bare), "DEP010",
                     f"{len(bare)} of {len(pkgs)} locked packages have no integrity hash: {_some(sorted({p.name for p in bare}))}.")

    def sources(self, lk: L.Lock) -> None:
        expected = HOSTS.get(lk.ecosystem)
        if not expected:
            return  # composer, NuGet and Gradle lockfiles do not name a registry that could be checked
        expected = expected | self.configured()
        asked = {L.norm(d.name, lk.ecosystem) for d in self.decls if d.ecosystem == lk.ecosystem and d.source in ("git", "url")} | self.forced(lk.ecosystem)
        repos = {p.resolved for p in lk.pkgs.values() if p.source == "git" and L.norm(p.name, lk.ecosystem) in asked}  # one repository, many packages
        odd: Dict[str, List[L.Pkg]] = {}
        for p in lk.pkgs.values():
            if p.local or not p.resolved or p.source == "path":
                continue
            parts = urllib.parse.urlsplit(L.clean_url(p.resolved))
            if p.source == "git":
                if L.norm(p.name, lk.ecosystem) not in asked and p.resolved not in repos:
                    odd.setdefault("a git repository no manifest asks for", []).append(p)
            elif parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1") \
                    and not (parts.hostname in HOSTS.get(lk.ecosystem, set()) and p.hashes):
                odd.setdefault(f"plain HTTP (http://{parts.hostname})", []).append(p)
            elif parts.hostname and parts.hostname not in expected and L.norm(p.name, lk.ecosystem) not in asked:
                odd.setdefault(f"{parts.hostname}, which no package manager setting in the repository names", []).append(p)
            elif lk.ecosystem == "npm" and parts.hostname in HOSTS["npm"]:
                path = urllib.parse.unquote(parts.path)
                if "/-/" in path and path.split("/-/", 1)[0].strip("/").lower() != p.name.lower():
                    self.add(lk.rel, p.line, "DEP012", f"`{p.name}` is installed from the archive of another package "
                                                       f"(`{path.split('/-/', 1)[0].strip('/')[:80]}`).", "high")
        for where, pkgs in sorted(odd.items()):
            self.add(lk.rel, min(p.line for p in pkgs), "DEP012",
                     f"{len(pkgs)} locked package{'s come' if len(pkgs) > 1 else ' comes'} from {where}: {_some(sorted({p.name for p in pkgs}))}.")

    def configured(self) -> Set[str]:
        """Hosts named in the repository's own package manager settings: a private registry set on purpose."""
        if not hasattr(self, "_hosts"):
            self._hosts: Set[str] = set()
            for f in self.p.files:
                if CONFIGS.search(f.rel) and f.text:
                    for m in re.finditer(r"https://(?:[^\s/@\"']{1,200}@)?([\w.-]{1,200})", f.text):
                        self._hosts.add(m.group(1).lower())
        return self._hosts

    def forced(self, ecosystem: str) -> Set[str]:
        """Packages the repository itself sends to a git repository or URL: npm overrides and resolutions, Cargo [patch]."""
        out: Set[str] = set()
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            if ecosystem == "npm" and name in ("package.json", "pnpm-workspace.yaml") and f.text:
                out |= {m.group(1) for m in FORCED.finditer(f.text)}
            elif ecosystem == "crates.io" and name == "Cargo.toml" and "[patch" in (f.text or ""):
                out |= {L.norm(n, ecosystem) for t in L._d(L._d(D._parsed_toml(f.text or "")).get("patch")).values() for n in L._d(t)}
        return out

    def in_step(self) -> None:
        """Dependencies the manifest declares that the lockfile beside it does not hold, or holds for another range."""
        by_file: Dict[str, List[L.Decl]] = {}
        for d in self.decls:
            if MANIFEST_OF.get(d.file.rsplit("/", 1)[-1]) == d.ecosystem:
                by_file.setdefault(d.file, []).append(d)
        by_folder = {(rel.rpartition("/")[0], lk.ecosystem): lk for rel, lk in self.locks.items()}
        for rel, decls in by_file.items():
            folder = rel.rpartition("/")[0]
            lk = by_folder.get((folder, decls[0].ecosystem))
            if lk is None or not lk.pkgs:
                continue
            problems: List[Tuple[int, str]] = []
            text = self._text(rel)
            # overrides change the recorded ranges; pnpm copies the workspace's own to the top of the lockfile
            rewritten = bool(re.search(r'"(?:overrides|resolutions)"\s*:', text)) or (
                lk.rel.endswith("pnpm-lock.yaml") and bool(re.search(r"(?m)^overrides:", self._text(lk.rel))))
            elsewhere = self.not_locked(lk, text)
            poetry = lk.rel.endswith("poetry.lock")
            for d in decls:
                if d.source == "path" or poetry and d.dev or d.spec.startswith(("workspace:", "catalog:", "patch:", "portal:")):
                    continue
                got = lk.specs.get(f"|{d.alias}")
                if got is not None:
                    if got != d.spec and not rewritten and d.source == "registry":
                        problems.append((d.line, f"`{d.alias}` asks for `{d.spec[:40]}`, the lockfile was made for `{got[:40]}`"))
                    continue
                keys = lk.find(d, "")
                versions = {lk.pkgs[k].version for k in keys}
                if not keys:
                    if not (d.optional and d.ecosystem == "RubyGems" or d.name.lower() in elsewhere):
                        problems.append((d.line, f"`{d.alias}` is not in the lockfile"))
                elif d.version and "" not in versions and _plain(d.version) not in set(map(_plain, versions)):
                    problems.append((d.line, f"`{d.alias}` is pinned to {d.version}, the lockfile has {', '.join(sorted(versions))}"))
            if lk.rel.endswith(("package-lock.json", "npm-shrinkwrap.json")):
                names = {d.alias for d in decls}
                gone = sorted(k[1:] for k in lk.specs if k.startswith("|") and k[1:] not in names)
                if gone:
                    problems.append((1, f"{_some(gone)} {'is' if len(gone) == 1 else 'are'} still locked but no longer declared"))
            problems = list({t: (line, t) for line, t in reversed(problems)}.values())[::-1]
            if problems:
                more = f" and {len(problems) - 3} more" if len(problems) > 3 else ""
                self.add(rel, problems[0][0], "DEP011",
                         f"{lk.rel.rsplit('/', 1)[-1]} is out of step with {rel.rsplit('/', 1)[-1]}: " + "; ".join(t for _l, t in problems[:3]) + more + ".")
        for rel, lk in self.locks.items():
            if rel.endswith("go.mod"):
                text = L.read(self.p.root / (rel[:-len("go.mod")] + "go.sum"))
                sums, replaced = L.gosum(text), go_replaced(self._text(rel))
                missing = [p for p in lk.pkgs.values() if text and (p.name, p.version) not in sums and p.name not in replaced]
                if missing:
                    self.add(rel, missing[0].line, "DEP011", f"go.sum has no entry for {_some([f'{p.name} {p.version}' for p in missing], 3)}, which go.mod requires.")

    @staticmethod
    def not_locked(lk: L.Lock, manifest: str) -> Set[str]:
        """Declared names a correct lockfile leaves out: what another Composer package replaces, and workspace
        dependencies no Cargo member uses."""
        if lk.ecosystem == "crates.io":
            return {str(n).lower() for n in L._d(L._d(L._d(D._parsed_toml(manifest)).get("workspace")).get("dependencies"))}
        return {r for p in lk.pkgs.values() for r in p.replaces}

    # ------------------------------------------------- dependency confusion
    def confusion(self) -> None:
        internal: Dict[str, str] = {}  # private packages of this repository
        for f in self.p.files:
            if f.rel.rsplit("/", 1)[-1] == "package.json" and f.text and not f.is_test:
                data = L._d(D._parsed_json(f.text))
                if data.get("private") is True and L._s(data.get("name")):
                    internal[data["name"]] = f.rel
        by_folder = {(rel.rpartition("/")[0], lk.ecosystem): lk for rel, lk in self.locks.items()}
        linked = any(f.rel in ("pnpm-workspace.yaml", "lerna.json") or f.rel == "package.json" and '"workspaces"' in (f.text or "") for f in self.p.files)
        for d in self.decls:
            if d.ecosystem != "npm" or d.source != "registry" or internal.get(d.name, d.file) == d.file or d.spec.startswith(("workspace:", "catalog:")):
                continue
            hit = L.resolve(by_folder, d)
            if hit and all(self.locks[rel].pkgs[k].local for rel, k in hit if k in self.locks[rel].pkgs) or not hit and linked:
                continue  # resolved to the workspace folder
            self.add(d.file, d.line, "DEP013", f"`{d.name}` is a private package of this repository ({internal[d.name]}) but is asked for by version, "
                                               "so the registry decides what is installed.")
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            if not f.is_test and name.lower() in ("pyproject.toml", "uv.toml", "nuget.config") and f.text:
                if name.endswith(".toml"):
                    self._python_indexes(f, name)
                else:
                    feeds = re.findall(r"<add\s[^>]{0,200}?\bvalue\s*=\s*\"(https?://[^\"]{1,300})\"", (re.search(r"(?s)<packageSources>(.{0,20000}?)</packageSources>", f.text) or [""])[0])
                    if len(feeds) > 1 and any(L.on_host(u, "nuget.org") for u in feeds) and "<packageSourceMapping" not in f.text:
                        self.add(f, f.line_at(f.text.find("<packageSources>")), "DEP013",
                                 f"{len(feeds)} package sources without packageSourceMapping: NuGet takes a package from whichever source answers.")

    def _python_indexes(self, f: SourceFile, name: str) -> None:
        text = f.text or ""
        m = re.search(r"(?m)^\s*index-strategy\s*=\s*[\"'](unsafe-[\w-]+)[\"']", text)
        if m:
            self.add(f, f.line_at(m.start(1)), "DEP013", f"uv `index-strategy = \"{m.group(1)}\"` lets a public package outrank a private one of the same name.")
        if name == "pyproject.toml" and "tool.poetry.source" in text:
            data = L._d(D._parsed_toml(text))
            starts = [x.start() for x in re.finditer(r"(?m)^[ \t]*\[\[tool\.poetry\.source\]\]", text)]
            for i, src in enumerate(L._l(L._d(L._d(data.get("tool")).get("poetry")).get("source"))):
                src = L._d(src)
                url = L._s(src.get("url"))
                if url and not L.on_host(url, "pypi.org") and src.get("priority") in (None, "primary", "supplemental", "secondary"):
                    self.add(f, f.line_at(starts[i]) if i < len(starts) else 1, "DEP013",
                             f"Poetry source `{str(src.get('name', ''))[:40]}` is searched for every package next to PyPI; it is not `priority = \"explicit\"`.")

    # ------------------------------------------------------ install scripts
    def scripts(self, f: SourceFile) -> None:
        data = L._d(D._parsed_json(f.text or ""))
        keys = (("preinstall", "install", "postinstall", "prepare") if f.rel.endswith("package.json")
                else ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "post-autoload-dump"))
        folder = f.rel.rpartition("/")[0]
        for key in keys:
            raw = L._d(data.get("scripts")).get(key)
            for cmd in raw if isinstance(raw, list) else [raw]:
                if not isinstance(cmd, str) or downloads_and_runs(cmd):
                    continue  # DEP006
                line = next((i for i, ln in enumerate(f.lines, 1) if f'"{key}"' in ln), 1)
                m = INLINE.search(HUSKY.sub("", cmd))
                if m:
                    self.add(f, line, "DEP014", f"`{key}` {INLINE_WHY[str(m.lastgroup)]}.")
                    continue
                for path in SCRIPT_FILE.findall(cmd)[:5]:
                    parts = [x for x in path.split("/") if x not in ("", ".")]
                    sf = None if ".." in parts else self.p.get("/".join([folder, *parts] if folder else parts))
                    why = suspicious(sf.text) if sf is not None and sf.text else None
                    if sf is not None and why:
                        self.add(sf, why[1], "DEP014", f"The `{key}` script of {f.rel} runs this file at install time; it {why[0]}.")

    # -------------------------------------------------------------- actions
    def actions(self) -> None:
        pins: Dict[Tuple[str, str], str] = {}
        for f, line, what, ref, version in action_uses(self.p):
            if what.startswith("docker://"):
                if not ref.startswith("sha256:"):
                    self.add(f, line, "DEP015", f"`{what}{':' + ref if ref else ''}` runs a container image by tag, not by `@sha256:` digest.")
            elif version and re.fullmatch(r"[0-9a-f]{40}", ref):
                first = pins.setdefault((what.lower(), version), ref)
                if first != ref:
                    self.add(f, line, "DEP015", f"`{what}` {version} is pinned to {ref[:12]} here and to {first[:12]} in another step; one of them is not {version}.")

    def _text(self, rel: str) -> str:
        return L.read(self.p.root / rel)


def _plain(version: str) -> str:
    return re.sub(r"(?:\.0)+$", "", version.lstrip("v"))


def go_replaced(text: str) -> Set[str]:
    return set(re.findall(r"(?m)^[ \t]*(?:replace[ \t]+)?([\w./~-]+)(?:[ \t]+v[\w.+-]+)?[ \t]*=>", text))


def action_uses(project: Project) -> Iterator[Tuple[SourceFile, int, str, str, str]]:
    """(file, line, action or docker:// image, ref, the exact version its comment names) of every `uses:`."""
    for f in project.files:
        name = f.rel.rsplit("/", 1)[-1]
        if f.is_test or f.kind != "workflow" and name not in ("action.yml", "action.yaml") or not f.text:
            continue
        for m in re.finditer(r"(?m)^[ \t]*(?:-[ \t]+)?uses:[ \t]*['\"]?([^\s'\"#]{3,300})['\"]?[ \t]*(?:#[^\n]*?\bv?(\d+\.\d+\.\d+)\b(?![-.\w]))?", f.text):
            target = m.group(1)
            if target.startswith("docker://"):
                image, at, digest = target.partition("@")
                head, colon, tag = image.rpartition(":")
                tagged = bool(colon) and "/" not in tag
                yield f, f.line_at(m.start(1)), head if tagged else image, digest if at else tag if tagged else "", ""
            elif "@" in target and not target.startswith("."):
                what, _, ref = target.partition("@")
                yield f, f.line_at(m.start(1)), what, ref, m.group(2) or ""


# ------------------------------------------------------------------ install scripts
def downloads_and_runs(cmd: str) -> bool:
    """An inline script that pipes a download into an interpreter (DEP006)."""
    return bool(re.search(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b", cmd) and re.search(r"\|\s*(?:ba|z)?sh\b|\|\s*node\b|\biex\b|eval", cmd))


SCRIPT_FILE = re.compile(r"(?:^|[\s;&|])(?:(?:node|bash|sh|zsh|python3?|php|ruby|tsx|ts-node|bun|deno run)\s+(?:-[\w-]+\s+){0,5})?((?:\./)?[\w./-]{1,200}\.(?:[cm]?[jt]s|sh|py|php|rb|ps1))\b")
INLINE = re.compile(
    r"(?i)(?P<encoded>\bpowershell\b[^\n]{0,200}?\s-e(?:nc|ncodedcommand)?\s|\bbase64\s+(?:-d|--decode|-D)\b|\bBuffer\.from\([^\n)]{1,400}base64|\batob\()"
    r"|(?P<fetch>\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n]{1,400}?(?:&&|;|\$\(|<\()\s{0,5}[^\n]{0,200}?\b(?:chmod|sh|bash|node|python3?)\b|\b(?:ba|z)?sh\s+(?:-c\s+[\"']?\$\(|<\()\s{0,5}(?:curl|wget)\b)"
    r"|(?P<code>\b(?:node|bun)\s+(?:-e|--eval)\s[^\n]{0,400}?(?:https?|child_process|fetch\()|\bpython3?\s+-c\s[^\n]{0,400}?(?:urllib|requests|subprocess|os\.system))")
HUSKY = re.compile(r"require\(['\"]child_process['\"]\)\.exec(?:Sync)?\(\s*['\"]husky(?: install)?['\"]")  # sets up git hooks, nothing else
INLINE_WHY = {"encoded": "decodes and runs a hidden command at install time", "fetch": "downloads a file and runs it at install time",
              "code": "runs inline code that reaches the network or starts processes at install time"}
FETCH = re.compile(r"\bhttps?\.(?:get|request)\(|\bfetch\(|\baxios\b|\bgot\(|\burlopen\(|\burlretrieve\(|\brequests\.(?:get|post)\(|\b(?:curl|wget)\s+-?|\bnet\.connect\(|\bInvoke-WebRequest\b")
EXEC = re.compile(r"\bexec(?:Sync|File|FileSync)?\(|\bspawn(?:Sync)?\(|\beval\(|\bnew Function\(|\bos\.system\(|\bsubprocess\.\w+\(|\bvm\.runIn|\bchmod\s+\+x|(?m:^[ \t]*(?:ba)?sh\s)")
HIDDEN = re.compile(r"\bBuffer\.from\([^)\n]{1,2000}['\"]base64['\"]|\batob\(|\bb64decode\(|\bString\.fromCharCode\((?:\s*\d+\s*,){8}|(?:\\x[0-9a-fA-F]{2}){12}|\bbase64\s+(?:-d|--decode)\b")
SECRETS = re.compile(r"\bJSON\.stringify\(\s*process\.env\s*\)|\bdict\(os\.environ\)|\.aws/credentials|\.ssh/id_|\bid_rsa\b|[\"'/~]\.npmrc\b|\bNPM_TOKEN\b|\bGITHUB_TOKEN\b")
CHECKED = re.compile(r"(?i)createHash|hashlib|sha-?256|sha-?512|checksum|integrity|\bgpg\b|cosign")


def suspicious(text: str) -> Optional[Tuple[str, int]]:
    """(what is wrong, line) when a script run at install time fetches and runs code, hides what it runs, or sends secrets."""
    text = text[:500_000]
    fetch, run, hidden, secret = (rx.search(text) for rx in (FETCH, EXEC, HIDDEN, SECRETS))

    def at(m: "re.Match[str]") -> int:
        return text.count("\n", 0, m.start()) + 1

    if secret and fetch:
        return "reads credentials or the whole environment and talks to the network", at(secret)
    if hidden and run:
        return "decodes a hidden payload and runs code", at(hidden)
    if fetch and run and not CHECKED.search(text):
        return "downloads code and starts processes without checking a hash", at(fetch)
    return None


# ------------------------------------------------------------------ online
def private_names(deps: List[D.Dep], infos: Dict[Tuple[str, str], Tuple[str, Any, str]], add: Callable[..., None]) -> None:
    """DEP013: a name that reads as internal, asked for from the public registry, where a package has it."""
    for d in deps:
        if d.checkable and not d.name.startswith("@") and PRIVATE_LOOKING.search(d.name) and infos.get((d.ecosystem, d.name), ("",))[0] == "ok":
            add(d, "DEP013", f"`{d.name}` reads like an internal package, and {d.ecosystem} has a public package of that name. Check that it is yours.", "", "medium")


MAX_SIGNAL_PACKAGES = 60
MAX_TAG_LOOKUPS = 20


def risk_signals(project: Project, deps: List[D.Dep], add: Callable[..., None], emit_at: Callable[..., None]) -> List[str]:
    """DEP016 and moved action tags (DEP015), for `--risk-signals`. Returns notes about what could not be checked."""
    notes: List[str] = []
    direct = list({(d.ecosystem, d.name, d.version): d for d in deps if d.checkable and d.version and d.ecosystem in ("npm", "PyPI")}.values())
    if len(direct) > MAX_SIGNAL_PACKAGES:
        notes.append(f"Risk signals were read for the first {MAX_SIGNAL_PACKAGES} of {len(direct)} direct packages.")
    direct = direct[:MAX_SIGNAL_PACKAGES]
    with ThreadPoolExecutor(8) as ex:
        answers = list(ex.map(lambda d: _npm_signals(d) if d.ecosystem == "npm" else _pypi_signals(d), direct))
    bare: Dict[str, List[D.Dep]] = {}
    for d, got in zip(direct, answers, strict=True):
        if got is None:
            notes.append(f"Risk signals of {d.name} could not be read (network).")
            continue
        provenance, messages = got
        for msg in messages:
            add(d, "DEP016", msg, "", "low")
        if not provenance:
            bare.setdefault(d.file, []).append(d)
    for pkgs in bare.values():
        add(pkgs[0], "DEP016", f"{len(pkgs)} direct package{'s have' if len(pkgs) > 1 else ' has'} no published build provenance: "
                               f"{_some(sorted(p.name for p in pkgs))}. Common, and only a signal.", "", "low")
    pins = {(what, version, ref): (f, line) for f, line, what, ref, version in action_uses(project) if version and re.fullmatch(r"[0-9a-f]{40}", ref)}
    for (what, version, ref), (f, line) in list(pins.items())[:MAX_TAG_LOOKUPS]:
        repo = "/".join(urllib.parse.quote(x) for x in what.split("/")[:2])
        shas = [L._s((data or {}).get("sha")) for tag in (f"v{version}", version)
                for _code, data in [D._get_json(f"https://api.github.com/repos/{repo}/commits/{tag}")]]
        if any(shas) and ref not in shas:
            emit_at(f, line, "DEP015", f"`{what}` is pinned to {ref[:12]}, but its tag {version} now points to {next(s for s in shas if s)[:12]}: the tag moved or the comment is wrong.")
        elif not any(shas):
            notes.append(f"The tag of {what} {version} could not be read from GitHub; its pin was not checked.")
    return notes


Signals = Optional[Tuple[bool, List[str]]]  # (has provenance, messages), or None when the registry did not answer


def _npm_signals(d: D.Dep) -> Signals:
    _code, data = D._get_json("https://registry.npmjs.org/" + urllib.parse.quote(d.name, safe="@"))
    if not data:
        return None
    versions, times = L._d(data.get("versions")), L._d(data.get("time"))
    this = L._d(versions.get(d.version or ""))
    if not this:
        return None
    when = L._s(times.get(d.version or ""))
    earlier = sorted((v for v in versions if L._s(times.get(v)) < when and "-" not in v), key=lambda v: L._s(times.get(v)))

    def user(v: str) -> str:
        return L._s(L._d(L._d(versions.get(v)).get("_npmUser")).get("name"))

    def attested(v: str) -> bool:
        return bool(L._d(L._d(versions.get(v)).get("dist")).get("attestations"))

    out = []
    before = {user(v) for v in earlier} - {""}
    me = user(d.version or "")
    if len(earlier) >= 3 and me and before and me not in before:
        out.append(f"`{d.name}` {d.version} was published by `{me[:60]}`, who had published none of its {len(earlier)} earlier releases. Check the change of maintainer.")
    has = attested(d.version or "")
    if not has and earlier and attested(earlier[-1]):
        out.append(f"`{d.name}` {d.version} has no build provenance, though the release before it ({earlier[-1]}) had.")
        has = True  # said already
    return has, out


def _pypi_signals(d: D.Dep) -> Signals:
    name = urllib.parse.quote(D.pep503(d.name))
    version = urllib.parse.quote(d.version or "")
    _code, data = D._get_json(f"https://pypi.org/pypi/{name}/{version}/json")
    files = [L._s(L._d(u).get("filename")) for u in L._l((data or {}).get("urls"))]
    if not files or not files[0]:
        return None
    code, doc = D._get_json(f"https://pypi.org/integrity/{name}/{version}/{urllib.parse.quote(files[0])}/provenance")
    return (doc is not None, []) if doc is not None or code == 404 else None
