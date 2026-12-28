"""Find the files to scan and give the checks cheap, cached access to them."""
from __future__ import annotations

import ast
import bisect
import fnmatch
import os
import re
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from .store import loads_json, read_confined_bytes, run_git

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "vendor",
    "venv", ".venv", "virtualenv", "__pycache__", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "site-packages", "dist", "build", "out", ".next", ".nuxt",
    ".output", ".svelte-kit", ".vercel", ".netlify", ".turbo", ".parcel-cache", ".cache",
    "coverage", "htmlcov", ".idea", "target", ".gradle", "Pods", ".expo",  # .vscode is read: mcp.json, agent settings
    ".terraform", ".serverless", "storybook-static", ".docusaurus", ".angular",
}
BUNDLE_DIRS = {"dist", "build", "out"}
# skipped folders that hold no code anyone would expect in a scan: not worth a line in the coverage summary
TOOL_DIRS = {".git", ".hg", ".svn", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
             ".cache", ".idea", ".turbo", ".parcel-cache", ".gradle"}
BUNDLE_EXTS = {".js", ".mjs", ".cjs", ".html", ".htm"}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif", ".heic",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".whl",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class", ".o", ".a", ".wasm",
    ".db", ".sqlite", ".sqlite3", ".mmdb", ".parquet", ".pkl", ".pickle", ".pt", ".pth", ".onnx",
    ".safetensors", ".h5", ".npy", ".npz", ".psd", ".sketch", ".fig", ".mo", ".lockb",
}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock",
    "pubspec.lock", "go.sum", "pdm.lock",
}
JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro"}
HTML_EXTS = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".hbs", ".ejs"}
DEFAULT_MAX_BYTES = 1_000_000

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|__mocks__|spec|specs|e2e|cypress|playwright|fixtures?|testdata|mocks?)/"
    r"|(^|/)[\w.\-]+\.(?:Tests?|UnitTests|IntegrationTests|Specs?)/"  # .NET test projects (Todo.Api.Tests/)
    r"|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)(conftest|tests?)\.py$|_test\.go$|(^|/)tests?\.rs$|_tests?\.rs$|(^|/)\w+_tests/"
    r"|\.(test|spec|stories|story|cy)\.[cm]?[jt]sx?$",
    re.I,
)
# demo code shipped beside a library (flask/examples, express/examples): not the deployed application
# not a Java package: Spring Initializr puts every new app in com.example.demo
EXAMPLE_PATH_RE = re.compile(r"(^|(?<!com)(?<!org)(?<!net)(?<!io)/)_?examples?/|\.examples?\.[a-z0-9]+$", re.I)
# documentation, tutorials, benchmarks and sample folders: deployment context metadata (never downgrades severity)
NON_PROD_PATH_RE = re.compile(r"(^|/)(?:docs?|docs_src|tutorials?|benchmarks?|samples?|demos?)/", re.I)
DOCS_PATH_RE = re.compile(r"(^|/)(?:docs?|docs_src|tutorials?)/", re.I)
SAMPLE_PATH_RE = re.compile(r"(^|/)(?:samples?|demos?|benchmarks?)/", re.I)
# one-off jobs run by a developer (migrations, management commands, seed and setup scripts): a query per loop
# iteration or an f-string of constant identifiers there is not a request-time N+1 or an injection
ONE_OFF_PATH_RE = re.compile(
    r"(^|/)(migrations|alembic|management/commands|scripts?|seeds?|seeders|bin)/"
    r"|(^|/)(seed|seeds|create[-_]tables?|setup[-_]db|db[-_]reset|reset[-_]db|migrate[\w-]*|(?:placeholder|sample|seed|mock|dummy)[-_]?data)"
    r"\.(?:py|[cm]?[jt]s)$", re.I)
# well-known libraries copied into the project unminified (static/jquery/jquery.js, bootstrap.css)
VENDORED_NAME_RE = re.compile(
    r"(^|/)(?:jquery|bootstrap|materialize|popper|lodash|underscore|moment|angular|d3|chart|fontawesome|font-awesome"
    r"|select2|datatables|tinymce|codemirror|highlight|prism|swagger-ui|vue|js\.cookie|hope-ui|html5shiv|respond)[\w.-]*\.(?:js|css)$"
    # a folder of third-party code copied in (linkstack's assets/external-dependencies/)
    r"|(^|/)(?:external[-_]dependencies|third[-_]?party)/[^\n]*\.(?:js|css)$", re.I)
# a vendored copy of a built library kept readable: "// Original source: .../dist/x-min.js"
VENDORED_HEADER_RE = re.compile(r"(?im)^[ \t]*(?://|/\*|\*)[^\n]*(?:original source:|\bdist/[\w.-]+\.js\b|\w[.-]min\.js\b)")
ENV_FILE_RE = re.compile(r"(^|/)\.env(\.[\w.-]+)?$")
ENV_EXAMPLE_RE = re.compile(
    r"\.(?:example|sample|template|dist|defaults?|tmpl|tpl|demo|tests?|testing|unit-tests?|e2e|ci)(?:[._-][\w.-]+)?$",
    re.I,
)


def not_relative(s: str) -> bool:
    """True unless `s` is a plain project-relative path on every OS: absolute, drive (`C:`), UNC, NUL and `..`
    paths are refused alike, so a Windows path from a hostile finding or cache is not a relative name on POSIX."""
    posix = s.replace("\\", "/")
    return "\x00" in s or posix.startswith("/") or bool(PureWindowsPath(s).drive) or ".." in PurePosixPath(posix).parts


def kind_of(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if ENV_FILE_RE.search(rel):
        return "env"
    if ext == ".py":
        return "py"
    if ext in JS_EXTS:
        return "js"
    if ext == ".go":
        return "go"
    if ext in HTML_EXTS:
        return "html"
    if ext == ".sql":
        return "sql"
    if low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) or low.endswith((".dockerfile", ".containerfile")):
        return "docker"
    if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel):
        return "workflow"
    if re.match(r"(docker-)?compose[\w.-]*\.ya?ml$", low):
        return "compose"
    if low.endswith(".rules") or low == "database.rules.json":
        return "rules"
    if ext in (".yml", ".yaml"):
        return "yaml"
    if ext == ".json":
        return "json"
    return "other"


# While a replayable scan step runs (guard.StepMemo), every file it reads is recorded here, so the step can be
# skipped on the next scan of the same Project when none of those files changed.
READS: Optional[Dict[Any, Any]] = None


def _read(sf: "SourceFile") -> None:
    if READS is not None:
        READS[sf.rel] = sf


# Value dependencies: a replayable step that needs one fact about another file (or the disk) rather than the
# whole file records ("kind", args...) -> value in READS; before a replay, VALUES[kind](project, *args) must
# give the same value again.
VALUES: Dict[str, Callable[..., object]] = {}


def untracked(fn: Callable[..., object], *args: object) -> object:
    """fn(*args) without recording the files it reads (for computing a value dependency)."""
    global READS
    saved, READS = READS, None
    try:
        return fn(*args)
    finally:
        READS = saved


# Every value dependency of the scan that is running (Project.disk): what it learnt from the disk beyond the files
# it lists (an excluded lockfile, an ignored .env). The scan cache and Project.refresh() check them again.
DISK: Optional[Dict[tuple, Any]] = None


def depend(key: tuple, value: object) -> None:
    if READS is not None:
        READS[key] = value
    if DISK is not None:
        DISK[key] = value


def _disk(path: Path, what: str) -> bool:
    # os.path answers False where Path raises for a folder it may not look into
    return os.path.isfile(path) if what == "file" else os.path.isdir(path) if what == "dir" else os.path.exists(path)


def probe(path: Path, what: str) -> bool:
    """path.is_file() / is_dir() / exists() for a path that may be outside the scanned files (excluded or
    generated). A replayable step records the answer, and is replayed only while the answer is the same."""
    got = _disk(path, what)
    depend(("disk", str(path), what), got)
    return got


VALUES["disk"] = lambda project, path, what: _disk(Path(path), what)


def file_signature(path: Path) -> Optional[Tuple[int, int]]:
    """(mtime_ns, size) of a file read straight from disk (lockfiles), recorded as a value dependency."""
    try:
        st = path.stat()
    except OSError:
        sig = None
    else:
        sig = (st.st_mtime_ns, st.st_size) if stat.S_ISREG(st.st_mode) else None
    depend(("file", str(path)), sig)
    return sig


VALUES["file"] = lambda project, path: _signature_of(Path(path))


def _signature_of(path: Path) -> Optional[Tuple[int, int]]:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size) if stat.S_ISREG(st.st_mode) else None


def still_valid(project: "Project", reads: Dict[Any, Any]) -> bool:
    """Every file (or value) a cached result was computed from is unchanged."""
    return all(VALUES[k[0]](project, *k[1:]) == v if isinstance(k, tuple) else project._by_rel.get(k) is v
               for k, v in reads.items())


def has(sf: "SourceFile", rx: "re.Pattern[str]", text: Optional[str] = None) -> bool:
    """rx.search() on the file's text (or on `text`, a view of it), remembered in sf.cache: a long-lived
    Project (vibeaudit watch, lsp) then searches only changed files for project-wide evidence."""
    key = ("has", rx.pattern, rx.flags, text is not None)
    hit = sf.cache.get(key)
    _read(sf)
    if hit is None:
        hit = sf.cache[key] = bool(rx.search(sf.text or "" if text is None else text))
    return bool(hit)



def py_tree(sf: "SourceFile") -> ast.Module:
    """The file's Python AST, parsed once and shared by every analyzer (read-only: never mutate it). Raises what
    ast.parse raises; a file that is not valid Python is remembered as unparsed (coverage.unknown_surface)."""
    tree = sf.cache.get("ast")
    if isinstance(tree, ast.Module):
        return tree
    try:
        tree = ast.parse(sf.text or "", filename=sf.rel)
    except (SyntaxError, ValueError):
        sf.cache["unparsed"] = True
        raise
    sf.cache["ast"] = tree
    return tree


def walk(node: ast.AST) -> Iterable[ast.AST]:
    """ast.walk, with the nodes of a whole module listed once and reused (each analyzer walks every module)."""
    if not isinstance(node, ast.Module):
        return ast.walk(node)
    nodes = node.__dict__.get("_va_nodes")
    if nodes is None:
        nodes = node._va_nodes = list(ast.walk(node))  # type: ignore[attr-defined]
    return iter(nodes)


@lru_cache(maxsize=8)
def _source_lines(text: str) -> Tuple[str, ...]:
    return tuple(ast._splitlines_no_ff(text))  # type: ignore[attr-defined]


def source_segment(text: str, node: ast.AST) -> Optional[str]:
    """ast.get_source_segment without splitting the whole file again for every node."""
    end_lineno, end_col = getattr(node, "end_lineno", None), getattr(node, "end_col_offset", None)
    if end_lineno is None or end_col is None or not hasattr(node, "lineno"):
        return None
    lines, first = _source_lines(text), node.lineno - 1
    col = node.col_offset  # type: ignore[attr-defined]
    if end_lineno - 1 == first:
        return lines[first].encode()[col:end_col].decode()
    return "".join([lines[first].encode()[col:].decode(), *lines[first + 1:end_lineno - 1],
                    lines[end_lineno - 1].encode()[:end_col].decode()])

DEV_SETTINGS_RE = re.compile(r"(?:^|/)(?:settings/(?:dev|development|local|test|testing)|settings_(?:dev|local|test))\.py$")


def production_overrides(project: "Project", rel: str, name: str) -> bool:
    """Django-style split settings: a value in base.py or dev.py that production.py (prod.py) sets again, or a
    development-only settings file. Such a DEBUG = True or SECRET_KEY literal never reaches production."""
    if DEV_SETTINGS_RE.search(rel):
        return True
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    assign = re.compile(r"(?m)^[ \t]*%s\s*=" % re.escape(name))
    return any(f.rel != rel and f.kind == "py" and (f.rel.rsplit("/", 1)[0] if "/" in f.rel else "") == folder
               and re.search(r"(?:^|/)(?:production|prod|live)\.py$", f.rel) and assign.search(f.text or "")
               for f in project.files)


def _generated(text: str, kind: str) -> bool:
    """Minified (long lines on average and some very long ones) or a vendored build kept readable. HTML pages
    keep the stricter test: an inline SVG or data URI makes long lines in a hand-written page."""
    lines = text.split("\n")
    average = len(text) / len(lines)
    if kind == "html":
        return average > 500
    if average > 200 and max(map(len, lines)) > 500:
        return True
    return bool(VENDORED_HEADER_RE.search(text[:1000]))


class SourceFile:
    def __init__(self, root: Path, rel: str, max_bytes: int = DEFAULT_MAX_BYTES):
        self.root = root
        self.rel = rel
        self.path = root / rel
        self.kind = kind_of(rel)
        self.is_test = bool(TEST_PATH_RE.search(rel))
        self.is_example = bool(EXAMPLE_PATH_RE.search(rel))
        self.is_non_prod = bool(NON_PROD_PATH_RE.search(rel))
        self.is_one_off = bool(ONE_OFF_PATH_RE.search(rel))
        self.is_vendored = bool(VENDORED_NAME_RE.search(rel))
        self.context = (
            "test" if self.is_test
            else "documentation" if DOCS_PATH_RE.search(rel)
            else "example" if (self.is_example or SAMPLE_PATH_RE.search(rel))
            else "generated" if self.is_vendored
            else "production"
        )
        self.is_lockfile = rel.rsplit("/", 1)[-1] in LOCKFILES
        self.max_bytes = max_bytes
        self.skip_reason: Optional[str] = None
        self._text: Optional[str] = None
        self._raw: Optional[str] = None  # content of a generated bundle: secrets are checked, code rules are not
        self.secrets_only = False  # committed build output (dist/, build/, out/)
        self._loaded = False
        self._line_starts: Optional[List[int]] = None
        self._lines: Optional[List[str]] = None
        self.is_client = False  # set by the JS scanner
        self.cache: Dict[Any, Any] = {}  # per-file scratch space for scanners
        self.signature: Optional[tuple] = None  # (mtime_ns, size, inode) when discovered; see Project.refresh
        self.changed = False  # edited, replaced or deleted between discovery and the moment it was read
        self.overlay: Optional[bytes] = None  # unsaved editor content used instead of the file (language server)

    @classmethod
    def from_text(cls, root: Path, rel: str, text: str) -> "SourceFile":
        """A file whose content is given (staged content from git) rather than read from disk."""
        sf = cls(root, rel)
        sf._loaded = True
        sf._text = text.replace("\r\n", "\n").replace("\r", "\n")
        return sf

    @property
    def text(self) -> Optional[str]:
        _read(self)
        if not self._loaded:
            self._loaded = True
            try:
                if self.overlay is not None:
                    data = self.overlay
                else:
                    with open(self.path, "rb") as fh:
                        fstat = os.fstat(fh.fileno())
                        if not stat.S_ISREG(fstat.st_mode):
                            self.skip_reason = "read_error"
                            return None
                        sig = _stat_signature(fstat)
                        if sig != self.signature:
                            self.changed = self.signature is not None and sig[:2] != self.signature[:2]
                            # another file than the one discovered: a link put in its place (or in place of one of
                            # its folders) must not lead out of the project
                            if not _inside(self.path, self.root.resolve()):
                                self.skip_reason = "symlink_escape"
                                return None
                        if sig[1] > self.max_bytes:
                            self.skip_reason = "size_limit"
                            return None
                        data = fh.read(self.max_bytes + 1)
            except (OSError, ValueError) as e:
                self.changed = isinstance(e, FileNotFoundError)
                self.skip_reason = "read_error"
                return None
            if len(data) > self.max_bytes:
                self.skip_reason = "size_limit"
                return None
            if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                try:
                    data = data.decode("utf-16").encode("utf-8")
                except UnicodeDecodeError:
                    self.skip_reason = "binary"
                    return None
            if b"\x00" in data[:8192]:
                self.skip_reason = "binary"
                return None
            text = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            # Minified bundles and committed build output are generated code: code findings there are noise,
            # but a key baked into a bundle is still a leak, so the text stays available as `raw_text`.
            if self.secrets_only or (self.kind in ("js", "html") and len(text) > 5000 and (self.is_vendored or _generated(text, self.kind))):
                self._raw = text
                self.skip_reason = "generated_bundle"
                return None
            self._text = text
        return self._text

    @property
    def raw_text(self) -> Optional[str]:
        """The file's text, also for generated bundles whose `text` is None (used by the secret scanner)."""
        text = self.text
        return text if text is not None else self._raw

    @property
    def lines(self) -> List[str]:
        if self._lines is None:
            self._lines = (self.raw_text or "").split("\n")
        return self._lines

    def line_at(self, offset: int) -> int:
        if self._line_starts is None:
            t = self.raw_text or ""
            self._line_starts = [0] + [m.end() for m in re.finditer("\n", t)]
        return bisect.bisect_right(self._line_starts, offset)

    def line(self, n: int) -> str:
        if 1 <= n <= len(self.lines):
            return self.lines[n - 1]
        return ""


def _git(root: Path, *args: str) -> Optional[str]:
    try:
        out = run_git(args, repo=root, timeout=60, quote_path=True)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    # a file name that is not valid UTF-8 keeps its bytes (as os.fsdecode does), so the file can still be opened
    return out.stdout.decode("utf-8", "surrogateescape")


def _matches(rel: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        p = pat.strip().lstrip("/").rstrip("/")
        if not p:
            continue
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") or rel.startswith(p + "/"):
            return True
        if "/" not in p and any(fnmatch.fnmatch(part, p) for part in rel.split("/")):
            return True
    return False


def _stat_signature(st: os.stat_result) -> Tuple[int, int, int]:
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except (ValueError, OSError, RuntimeError):
        return False


def read_ignore_file(path: Path, root: Optional[Path] = None) -> List[str]:
    base = root if root is not None else path.parent
    try:
        rel = path.relative_to(base)
        lines = read_confined_bytes(base, rel, 1 * 1024 * 1024).decode("utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def gitignore_covers(root: Path, rel: str) -> bool:
    """Rough .gitignore check used when the folder is not a git checkout.

    Like git, every .gitignore between the root and the file applies, with patterns relative to the
    directory that holds it; a deeper file can re-include with `!`.
    """
    parts = rel.split("/")
    ignored = False
    for depth in range(len(parts)):
        base = "/".join(parts[:depth])
        sub = "/".join(parts[depth:])
        for pat in read_ignore_file(root / base / ".gitignore" if base else root / ".gitignore", root):
            if pat.startswith("!"):
                if _matches(sub, [pat[1:]]):
                    ignored = False
            elif _matches(sub, [pat]):
                ignored = True
    return ignored


def _display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


class Project:
    def __init__(self, root: Path, excludes: Iterable[str] = (), max_bytes: int = DEFAULT_MAX_BYTES,
                 outer: Optional[Tuple[str, List[str]]] = None, single_file: Optional[Path] = None,
                 prediscovered: Optional[Dict[str, Any]] = None, ignore_file: bool = True,
                 ignore_lines: Optional[List[str]] = None):
        """`outer`: (this folder's path in an enclosing repository + "/", that repository's exclude patterns),
        for one package of a monorepo scanned on its own (see monorepo.py).
        `single_file`: when set, discover only that regular file inside `root`.
        `prediscovered`: pre-computed discovery snapshot reused by parallel worker processes.
        `ignore_file`: read the repository's .vibeauditignore (False under --no-config).
        `ignore_lines`: explicit ignore lines (for example from a base git revision), overriding disk .vibeauditignore."""
        self.root = root.resolve()
        self._base_excludes = list(excludes)
        self._outer = outer
        self.single_file: Optional[str] = single_file.name if single_file is not None else None
        self._prediscovered = prediscovered
        self.ignore_file = ignore_file
        self.ignore_lines = list(ignore_lines) if ignore_lines is not None else None
        self.max_bytes = max_bytes
        self.is_git = False
        self.tracked: Set[str] = set()
        self.binary: Set[str] = set()  # images, fonts and other binary files: listed, never read
        self.untracked: Set[str] = set()
        self.files: List[SourceFile] = []
        self._by_rel: Dict[str, SourceFile] = {}
        self.skipped_files: List[Dict[str, str]] = []
        self.step_memo: Any = None  # a guard.StepMemo when a long-lived caller (vibeaudit watch) wants steps replayed
        self.disk: Dict[tuple, Any] = {}  # value dependencies of the scans of this project (see DISK)
        self.overlays: Dict[str, bytes] = {}  # rel -> unsaved editor content, applied on the next refresh()
        self._pkg_cache: Dict[str, Optional[dict]] = {}
        self._venv_cache: Dict[str, bool] = {}
        self._discover()

    def preload(self, workers: int = 8) -> None:
        """Read every file's text on a few threads before the analyzers start. Opening a file costs milliseconds
        on Windows (antivirus hooks) and file reads release the GIL; the text is cached on the SourceFile."""
        if len(self.files) < 64:
            return
        with ThreadPoolExecutor(workers) as pool:
            for _ in pool.map(lambda sf: sf.text, self.files):
                pass

    def refresh(self) -> Set[str]:
        """Look at the files again and keep every file whose size and modification time are unchanged, with
        what scanners cached for it (text, parse trees, lexer views). Returns the paths that were added,
        changed or removed. Used by long-lived callers such as `vibeaudit watch`."""
        old, tracked, binary = self._by_rel, self.tracked, self.binary
        self._discover(old)
        changed = {rel for rel, sf in self._by_rel.items() if old.get(rel) is not sf} | (set(old) - set(self._by_rel))
        changed |= binary ^ self.binary  # an image or a binary lockfile came or went
        # `git add` and `git rm --cached` change no file, but a tracked .env is another finding than a local one
        changed |= {rel for rel in tracked ^ self.tracked if rel in self._by_rel}
        for key, value in self.disk.items():  # what the last scan read outside the listed files
            now = VALUES[key[0]](self, *key[1:])
            if now != value:
                self.disk[key] = now
                changed.add(_display(Path(key[1]), self.root))
        if changed:
            self.__dict__.pop("_py_ir", None)
        if set(old) != set(self._by_rel):
            self.__dict__.pop("_deps", None)  # deps.collect() looks for manifests among the files
        if self.step_memo is not None and (set(old) != set(self._by_rel) or any(
                kind_of(rel) not in ("py", "js", "html") for rel in changed)):
            # a file added or removed, or a manifest or config file changed: settings read outside the replayable
            # steps (the file list, git status, deployment config) may have changed, so nothing is replayed
            self.step_memo.clear()
        return changed

    def _discover(self, previous: Optional[Dict[str, "SourceFile"]] = None) -> None:
        disk_ignore = (
            self.ignore_lines if self.ignore_lines is not None
            else (read_ignore_file(self.root / ".vibeauditignore", self.root) if self.ignore_file else [])
        )
        self.excludes = self._base_excludes + disk_ignore + ["vibeaudit-report*"]
        self.tracked, self.untracked, self.binary = set(), set(), set()
        self.files, self._by_rel = [], {}
        self.skipped_files = []
        self.excluded_count = 0  # files the exclude patterns and .vibeauditignore left out
        self.excluded_dirs: Set[str] = set()  # dependency, vendored and build folders left out by name
        safe_dirs: Dict[str, bool] = {}
        self._pkg_cache, self._venv_cache = {}, {}
        self.is_git = False
        if self._prediscovered is not None:
            pre = self._prediscovered
            self.is_git = bool(pre.get("is_git", False))
            self.tracked = set(pre.get("tracked", ()))
            self.untracked = set(pre.get("untracked", ()))
            self.binary = set(pre.get("binary", ()))
            self.skipped_files = list(pre.get("skipped_files", ()))
            for rel, bundle, sig in pre.get("files", ()):
                pre_sf = SourceFile(self.root, rel, self.max_bytes)
                pre_sf.signature = sig
                pre_sf.secrets_only = bundle
                self.files.append(pre_sf)
                self._by_rel[rel] = pre_sf
            return
        if self.single_file is not None:
            rel = self.single_file
            path = self.root / rel
            try:
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    if not _inside(path, self.root):
                        self.skipped_files.append({"file": rel, "reason": "symlink_escape"})
                        return
                    st = os.stat(path)
            except OSError:
                return
            if not stat.S_ISREG(st.st_mode):
                return
            if os.path.splitext(rel)[1].lower() in BINARY_EXTS:
                self.binary.add(rel)
                return
            overlay = self.overlays.get(rel)
            sig = _stat_signature(st) if overlay is None else ("overlay", len(overlay), hash(overlay))
            sf = previous.get(rel) if previous else None
            if sf is None or sf.signature != sig:
                sf = SourceFile(self.root, rel, self.max_bytes)
                sf.signature = sig
                sf.overlay = overlay
            self.files.append(sf)
            self._by_rel[rel] = sf
            return
        rels: List[str] = []
        # one git call (a re-scan in `vibeaudit watch` pays for every process): -t tags untracked files "?";
        # outside a repository it fails and the folder is walked instead
        listed = _git(self.root, "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard")
        if listed is not None:
            self.is_git = True
            for entry in listed.split("\0"):
                if len(entry) > 2:
                    (self.untracked if entry[0] == "?" else self.tracked).add(entry[2:])
            rels = sorted(self.tracked | self.untracked)
        if not self.is_git:
            def unreadable(e: OSError) -> None:  # os.walk leaves the folder out without a word
                self.skipped_files.append({"file": _display(Path(e.filename or self.root), self.root), "reason": "read_error"})

            for dirpath, dirnames, filenames in os.walk(self.root, onerror=unreadable):
                base = Path(dirpath).relative_to(self.root).as_posix()
                kept = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
                        and not os.path.exists(os.path.join(dirpath, d, "pyvenv.cfg"))]  # False when not allowed to look
                self.excluded_dirs |= {d if base == "." else f"{base}/{d}" for d in set(dirnames) - set(kept) - TOOL_DIRS}
                dirnames[:] = kept
                for fn in filenames:
                    rels.append(fn if base == "." else base + "/" + fn)
            rels.sort()
        for rel in rels:
            parts = rel.split("/")
            skipped = {p for p in parts[:-1] if p in SKIP_DIRS}
            # committed build output is still checked for secrets (a key inlined into a deployed bundle leaks)
            bundle = bool(skipped) and skipped <= BUNDLE_DIRS and self.is_git and rel in self.tracked \
                and os.path.splitext(rel)[1].lower() in BUNDLE_EXTS
            if (skipped and not bundle) or self._in_venv(parts):
                top = next((i for i, p in enumerate(parts[:-1]) if p in SKIP_DIRS), None)
                if top is not None and parts[top] not in TOOL_DIRS:
                    self.excluded_dirs.add("/".join(parts[:top + 1]))
                continue
            if _matches(rel, self.excludes) or (self._outer is not None and _matches(self._outer[0] + rel, self._outer[1])):
                self.excluded_count += 1
                continue
            if os.path.splitext(rel)[1].lower() in BINARY_EXTS:
                self.binary.add(rel)  # not read, but checks on asset links need to know it exists
                continue
            if not self.is_git and ENV_FILE_RE.search(rel) and gitignore_covers(self.root, rel):
                continue  # a local, ignored .env is how secrets are supposed to live
            path = self.root / rel
            folder = rel.rpartition("/")[0]
            if folder not in safe_dirs:  # git still lists the files of a folder that a link has replaced
                safe_dirs[folder] = not folder or _inside(path.parent, self.root)
            if not safe_dirs[folder]:
                self.skipped_files.append({"file": rel, "reason": "symlink_escape"})
                continue
            try:
                st = os.lstat(path)  # one system call per file; a second one only for links
                if stat.S_ISLNK(st.st_mode):
                    if not _inside(path, self.root):
                        self.skipped_files.append({"file": rel, "reason": "symlink_escape"})
                        continue  # a link out of the repository (for example to ~/.ssh) is not part of the project
                    st = os.stat(path)
            except (FileNotFoundError, NotADirectoryError):
                continue  # deleted but still in the git index, or a link to nothing
            except OSError:
                self.skipped_files.append({"file": rel, "reason": "read_error"})
                continue
            if not stat.S_ISREG(st.st_mode):
                if stat.S_ISDIR(st.st_mode) and self.is_git:
                    self.excluded_dirs.add(rel.rstrip("/"))  # a submodule or a nested repository: scan it on its own
                continue
            overlay = self.overlays.get(rel)
            sig = _stat_signature(st) if overlay is None else ("overlay", len(overlay), hash(overlay))
            sf = previous.get(rel) if previous else None
            if sf is None or sf.signature != sig or sf.secrets_only != bundle:
                sf = SourceFile(self.root, rel, self.max_bytes)
                sf.signature = sig
                sf.overlay = overlay
            sf.secrets_only = bundle
            if bundle:
                sf.context = "generated"
            self.files.append(sf)
            self._by_rel[rel] = sf
        # unsaved content for a file that does not exist yet (an agent about to write it): same rules as above
        for rel in sorted(set(self.overlays) - set(self._by_rel)):
            if self._skip_overlay_rel(rel):
                continue  # on disk, unsafe path, or left out by the rules above
            overlay = self.overlays[rel]
            sig = ("overlay", len(overlay), hash(overlay))
            sf = previous.get(rel) if previous else None
            if sf is None or sf.signature != sig:
                sf = SourceFile(self.root, rel, self.max_bytes)
                sf.signature, sf.overlay = sig, overlay
            self.files.append(sf)
            self._by_rel[rel] = sf

    def _skip_overlay_rel(self, rel: str) -> bool:
        parts = rel.split("/")
        return (
            not_relative(rel)
            or (self.root / rel).exists()
            or any(p in SKIP_DIRS for p in parts[:-1])
            or self._in_venv(parts)
            or _matches(rel, self.excludes)
            or os.path.splitext(rel)[1].lower() in BINARY_EXTS
        )

    def _in_venv(self, parts: List[str]) -> bool:
        """True when a parent folder is a Python virtual environment (it has pyvenv.cfg)."""
        for depth in range(1, len(parts)):
            d = "/".join(parts[:depth])
            if d not in self._venv_cache:
                self._venv_cache[d] = os.path.isfile(self.root / d / "pyvenv.cfg")
            if self._venv_cache[d]:
                return True
        return False

    def get(self, rel: str) -> Optional[SourceFile]:
        sf = self._by_rel.get(rel)
        if sf is not None:
            _read(sf)
        return sf

    def of_kind(self, *kinds: str) -> List[SourceFile]:
        return [f for f in self.files if f.kind in kinds]

    def package_json(self, rel_dir: str) -> Optional[dict]:
        self.get((rel_dir + "/" if rel_dir else "") + "package.json")  # records the read, also when cached below
        if rel_dir not in self._pkg_cache:
            sf = self.get((rel_dir + "/" if rel_dir else "") + "package.json")
            data = None
            if sf and sf.text:
                try:
                    data = loads_json(sf.text)
                except ValueError:
                    data = None
            self._pkg_cache[rel_dir] = data if isinstance(data, dict) else None
        return self._pkg_cache[rel_dir]

    def nearest_package_json(self, rel: str) -> Optional[dict]:
        parts = rel.split("/")[:-1]
        while True:
            pkg = self.package_json("/".join(parts))
            if pkg is not None:
                return pkg
            if not parts:
                return None
            parts.pop()

    def js_deps(self, rel: str) -> Set[str]:
        pkg = self.nearest_package_json(rel) or {}
        deps: Set[str] = set()
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            v = pkg.get(key)
            if isinstance(v, dict):
                deps.update(v)
        return deps

    def all_js_deps(self) -> Set[str]:
        deps: Set[str] = set()
        for f in self.files:
            if f.rel.rsplit("/", 1)[-1] == "package.json":
                d = f.rel.rsplit("/", 1)[0] if "/" in f.rel else ""
                pkg = self.package_json(d) or {}
                for key in ("dependencies", "devDependencies", "peerDependencies"):
                    v = pkg.get(key)
                    if isinstance(v, dict):
                        deps.update(v)
        return deps

    def anchor(self) -> str:
        """A file to attach project-wide findings to (SARIF needs a location)."""
        for name in ("package.json", "pyproject.toml", "requirements.txt", "README.md", "readme.md"):
            if self.get(name):
                return name
        for f in self.files:
            if f.kind in ("py", "js"):
                return f.rel
        return self.files[0].rel if self.files else "."
