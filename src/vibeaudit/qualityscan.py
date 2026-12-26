"""Code completeness: unfinished stubs, imports of files or names that do not exist, and packages that are
imported but never declared (they work on the author's machine and crash on deploy)."""
from __future__ import annotations

import ast
import fnmatch
import os
import posixpath
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .deps import collect, pep503
from .files import VALUES, Project, SourceFile, depend, probe, untracked, py_tree, walk
from .guard import GUARD, finditer
from .model import Finding
from .stdlib import NODE_BUILTINS, PYTHON_STDLIB
from .store import loads_json, loads_toml

Emit = Callable[[Finding], None]

# import name -> distribution names that provide it (only where the two differ by more than - and _)
IMPORT_TO_DIST: Dict[str, Tuple[str, ...]] = {
    "yaml": ("pyyaml",), "PIL": ("pillow",), "cv2": ("opencv-python", "opencv-python-headless", "opencv-contrib-python"),
    "sklearn": ("scikit-learn",), "skimage": ("scikit-image",), "bs4": ("beautifulsoup4",), "dotenv": ("python-dotenv",),
    "jwt": ("pyjwt",), "jose": ("python-jose",), "attr": ("attrs",), "dateutil": ("python-dateutil",),
    "magic": ("python-magic",), "docx": ("python-docx",), "pptx": ("python-pptx",), "multipart": ("python-multipart",),
    "socketio": ("python-socketio",), "engineio": ("python-engineio",), "telegram": ("python-telegram-bot",),
    "discord": ("discord.py", "py-cord"), "Crypto": ("pycryptodome", "pycrypto"), "Cryptodome": ("pycryptodomex",),
    "OpenSSL": ("pyopenssl",), "git": ("gitpython",), "serial": ("pyserial",), "usb": ("pyusb",), "fitz": ("pymupdf",),
    "psycopg2": ("psycopg2-binary", "psycopg2"), "psycopg": ("psycopg", "psycopg-binary"), "MySQLdb": ("mysqlclient",),
    "faiss": ("faiss-cpu", "faiss-gpu"), "sentencepiece": ("sentencepiece",), "google": ("google-*", "protobuf"),
    "googleapiclient": ("google-api-python-client",), "grpc": ("grpcio",), "pkg_resources": ("setuptools",),
    "setuptools": ("setuptools",), "markdown": ("markdown",), "ldap": ("python-ldap",), "zmq": ("pyzmq",),
    "win32api": ("pywin32",), "win32com": ("pywin32",), "lxml": ("lxml",), "Levenshtein": ("python-levenshtein", "levenshtein"),
    "slugify": ("python-slugify",), "jinja2": ("jinja2",), "speech_recognition": ("speechrecognition",),
    "tiktoken": ("tiktoken",), "llama_index": ("llama-index", "llama-index-core"), "ruamel": ("ruamel.yaml",),
    "azure": ("azure-*",), "mpl_toolkits": ("matplotlib",), "pydantic_core": ("pydantic",),
    "sentry_sdk": ("sentry-sdk",), "flask_sqlalchemy": ("flask-sqlalchemy",), "rest_framework": ("djangorestframework",),
    "corsheaders": ("django-cors-headers",), "environ": ("django-environ", "environs"), "storages": ("django-storages",),
    "debug_toolbar": ("django-debug-toolbar",), "crispy_forms": ("django-crispy-forms",), "allauth": ("django-allauth",),
    "celery": ("celery",), "kombu": ("kombu", "celery"), "starlette": ("starlette", "fastapi"), "pydantic": ("pydantic", "fastapi", "sqlmodel"),
    "anyio": ("anyio", "fastapi", "httpx", "starlette"), "httpcore": ("httpx",), "h11": ("httpx", "uvicorn"), "click": ("click", "flask", "typer"),
    "werkzeug": ("werkzeug", "flask"), "itsdangerous": ("itsdangerous", "flask"), "markupsafe": ("markupsafe", "jinja2", "flask"),
    "langchain_core": ("langchain-core", "langchain"), "langchain_community": ("langchain-community", "langchain"),
    "langchain_text_splitters": ("langchain-text-splitters", "langchain"), "sqlalchemy": ("sqlalchemy", "sqlmodel", "flask-sqlalchemy"),
    "urllib3": ("urllib3", "requests"), "certifi": ("certifi", "requests", "httpx"), "idna": ("idna", "requests", "httpx"),
    "charset_normalizer": ("charset-normalizer", "requests"), "dns": ("dnspython",), "nacl": ("pynacl",), "jwcrypto": ("jwcrypto",),
    "playhouse": ("peewee",), "botocore": ("botocore", "boto3"), "s3transfer": ("s3transfer", "boto3"),
    "psycopg_pool": ("psycopg-pool", "psycopg"), "langsmith": ("langsmith", "langchain", "langchain-core"),
    "typing_extensions": ("typing-extensions", "pydantic", "fastapi", "sqlalchemy", "anyio"), "google_auth_oauthlib": ("google-auth-oauthlib",),
    "django_filters": ("django-filter",), "rest_framework_jwt": ("drf-jwt", "djangorestframework-jwt"),
    "rest_framework_simplejwt": ("djangorestframework-simplejwt",), "knox": ("django-rest-knox",),
    "djmoney": ("django-money",), "bson": ("pymongo", "bson"), "gridfs": ("pymongo",),  # bson and gridfs ship with pymongo
}
JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro", ".json", ".d.ts")
ASSET_EXT = re.compile(r"\.(css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp3|mp4|webm|wav|txt|md|mdx|html|wasm|graphql|gql|yaml|yml|toml|csv)$", re.I)
# Statements start at a line start or after `;` / `}`; only horizontal space may follow (a `\s*` there would
# rescan runs of blank lines from every line start), and the import clause is bounded.
JS_IMPORT = re.compile(
    r"""(?:^|[;}])[ \t]*import[ \t]+(type[ \t]+)?(?:([\w$*{}\s,]{1,2000}?)\s+from[ \t]*)?['"]([^'"\n]+)['"]"""
    r"""|(?:^|[;}])[ \t]*export[ \t]+(?:type[ \t]+)?(?:\*|\{[^}]{0,2000}\})(?:\s+as\s+[\w$]+)?\s+from[ \t]*['"]([^'"\n]+)['"]"""
    r"""|\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)"""
    r"""|\bimport\s*\(\s*['"]([^'"\n]+)['"]\s*\)""",
    re.M,
)
# example and documentation code runs with whatever the reader installs, not with the project's dependencies
NOT_DEPLOYED = re.compile(r"(?i)(?:^|/)(?:examples?|docs?|samples?|demos?)/")
NOT_IMPLEMENTED_JS = re.compile(r"""\bthrow\s+new\s+Error\s*\(\s*['"`](?:not\s+(?:yet\s+)?implemented|unimplemented|implement\s+me|todo\b)[^'"`]*['"`]\s*\)""", re.I)


def _strip_jsonc(text: str) -> str:
    """tsconfig.json allows comments and trailing commas. The JS lexer removes comments without touching
    strings such as "@/*" (a naive regex treats that as the start of a block comment)."""
    from .lexer import js_views

    v = js_views(text)
    code = list(v.code)
    for m in re.finditer(r",(\s*[}\]])", v.bare):
        code[m.start()] = " "
    return "".join(code)


def _module_names(tree: ast.Module) -> Optional[Set[str]]:
    """Names a module defines at module level (also inside module-level if/try/with/for), names declared
    `global` inside functions, and names listed in __all__. Parameters and locals are not module names.
    None when a star import makes the set unknowable."""
    names: Set[str] = set()

    def targets(node: ast.AST) -> None:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                names.add(n.id)

    def block(stmts) -> bool:
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(st.name)
                if not isinstance(st, ast.ClassDef):
                    for n in ast.walk(st):
                        if isinstance(n, ast.Global):
                            names.update(n.names)
            elif isinstance(st, (ast.Import, ast.ImportFrom)):
                for a in st.names:
                    if a.name == "*":
                        return False
                    names.add((a.asname or a.name).split(".")[0])
            elif isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for t in (st.targets if isinstance(st, ast.Assign) else [st.target]):
                    targets(t)
                    if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(st.value, (ast.List, ast.Tuple)):
                        names.update(e.value for e in st.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                targets(st.target)
                if not (block(st.body) and block(st.orelse)):
                    return False
            elif isinstance(st, (ast.If, ast.While)):
                if not (block(st.body) and block(st.orelse)):
                    return False
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    if item.optional_vars is not None:
                        targets(item.optional_vars)
                if not block(st.body):
                    return False
            elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
                for h in st.handlers:
                    if h.name:
                        names.add(h.name)
                    if not block(h.body):
                        return False
                if not (block(st.body) and block(st.orelse) and block(st.finalbody)):
                    return False
            elif isinstance(st, ast.Expr):
                for n in ast.walk(st):
                    if isinstance(n, ast.NamedExpr):
                        targets(n.target)
        return True

    return names if block(tree.body) else None


def _exports_of(project: Project, rel: str) -> object:
    """What _check_js_names needs from an imported module (see files.VALUES): its exported names."""
    tf = project._by_rel.get(rel)
    if tf is None or not tf.text or rel.endswith((".vue", ".svelte", ".astro", ".json")):
        return "skipped"
    names = QualityScanner._js_exports(tf)
    return None if names is None else frozenset(names)


VALUES["js exports"] = _exports_of


def _dynamic_import_has_catch(bare: str, m: re.Match[str]) -> bool:
    if not m.group(6):
        return False
    close_imp = bare.find(")", m.start(6))
    return close_imp >= 0 and bool(re.match(r"\s*\.\s*catch\s*\(", bare[close_imp + 1:close_imp + 40]))


def _skip_import_match(match: re.Match[str], v: Any, code: str, kw_idx: int) -> bool:
    if v is not None and not v.bare[kw_idx:min(len(v.bare), kw_idx + 4)].strip():
        return True  # import/require inside a string literal or template string
    return bool(match.group(5) and re.search(r"[.#$]\s*$", code[max(0, kw_idx - 10):kw_idx]))


def _collect_json_outputs(obj: Any, base_dir: str, out_paths: Set[str], out_names: Set[str], depth: int = 0) -> None:
    if depth > 10:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "output" and isinstance(v, str) and v.lower().endswith((".ts", ".tsx", ".js", ".jsx")):
                norm = posixpath.normpath(posixpath.join(base_dir, v.replace("\\", "/"))) if base_dir else posixpath.normpath(v.replace("\\", "/"))
                norm = norm.lstrip("./")
                out_paths.add(norm)
                out_names.add(posixpath.basename(norm))
            else:
                _collect_json_outputs(v, base_dir, out_paths, out_names, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:200]:
            _collect_json_outputs(item, base_dir, out_paths, out_names, depth + 1)


def _match_ts_exclude(rel: str, pat: str) -> bool:
    if fnmatch.fnmatchcase(rel, pat):
        return True
    if pat.endswith(("/**", "/*")):
        prefix = pat.rsplit("/*", 1)[0].rstrip("/")
        return bool(prefix) and rel.startswith(prefix + "/")
    if not any(ch in pat for ch in "*?["):
        return rel == pat or rel.startswith(pat.rstrip("/") + "/")
    return False


class QualityScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        self.declared_py: Set[str] = set()
        self.py_manifest = False
        self.dynamic_version = False
        self.generated_py_files: Set[str] = set()
        self.ts_excludes: List[str] = []
        self.ts_exact_aliases: Dict[str, Set[str]] = {}
        self.generated_js_files: Set[str] = set()
        self.generated_js_basenames: Set[str] = set()
        self.reported_py: Set[str] = set()
        self.reported_js: Dict[str, Set[str]] = {}
        self._bases: Optional[Set[str]] = None

    def add(self, sf: SourceFile, rule: str, line: int, msg: str, sev: str = "") -> None:
        self.emit(Finding(rule, sf.rel, line, msg, sev, sf.line(line).strip()[:200]))

    def run(self) -> None:
        GUARD.run("<project>", "dependency declarations", self._load_declared)
        self.local_py = self._local_python_names()
        self.ts_configs = self._ts_configs()
        self._generated_js_outputs()
        # QA007 is reported once per package.json: the JavaScript step publishes every candidate (so it can be
        # replayed) and the first one per package and folder is reported after the loop, in file order
        self.missing_js: List[Tuple[str, str, str, int]] = []
        GUARD.sink("missing js packages", self.missing_js)
        for sf in self.p.files:
            if sf.text is None or sf.is_test:
                continue
            if sf.kind == "py":
                GUARD.run(sf.rel, "completeness checks", self._python, sf)
            elif sf.kind == "js":
                GUARD.run(sf.rel, "JavaScript completeness checks", self._javascript, sf)
        for package_dir, pkg, rel, line in self.missing_js:
            reported = self.reported_js.setdefault(package_dir, set())
            sf_opt = self.p.get(rel)
            if pkg not in reported and sf_opt is not None:
                reported.add(pkg)
                self.add(sf_opt, "QA007", line, f"`{pkg}` is imported but not listed in package.json.")

    # ----------------------------------------------------------- declared
    def _load_declared(self) -> None:
        for d in collect(self.p):
            if d.ecosystem == "PyPI":
                self.declared_py.add(pep503(d.name))
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)|pyproject\.toml|Pipfile|setup\.py|setup\.cfg", name) \
                    or re.search(r"(?:^|/)requirements/[^/]+\.(?:txt|in)$", f.rel):
                self.py_manifest = True
                # PEP 508 direct references (`django-push @ git+https://...`) are declared too, just not on PyPI
                for m in re.finditer(r"""(?m)^[ \t]*['"]?([A-Za-z0-9][\w.-]*)(?:[ \t]*\[[^\]\n]*\])?[ \t]+@[ \t]+\S""", f.text or ""):
                    self.declared_py.add(pep503(m.group(1)))
                if name in ("setup.py", "setup.cfg", "Pipfile") and f.text:
                    # install_requires / Pipfile entries: take every quoted or bare requirement-looking name
                    for m in re.finditer(r"""['"]?([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[<>=!~;\[]|['"]\s*[,\]])""", f.text):
                        self.declared_py.add(pep503(m.group(1)))
                    if name == "setup.py" and "install_requires" not in f.text:
                        self.py_manifest = False  # dependencies are computed elsewhere; do not guess
                if name == "pyproject.toml" and f.text:
                    self._check_dynamic_version(f.text)
                elif name == "setup.cfg" and f.text and re.search(r"setuptools[_-]scm|versioneer", f.text, re.I):
                    self.dynamic_version = True

    def _check_dynamic_version(self, toml_text: str) -> None:
        """Detect dynamic/VCS version generators (hatch-vcs, setuptools-scm, versioningit, pdm) so
        build-time version modules like `_version.py` are not flagged as missing by QA006."""
        try:
            data = loads_toml(toml_text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        proj = data.get("project")
        if isinstance(proj, dict):
            dyn = proj.get("dynamic")
            if isinstance(dyn, list) and "version" in dyn:
                self.dynamic_version = True
        bs = data.get("build-system")
        if isinstance(bs, dict):
            reqs = bs.get("requires")
            if isinstance(reqs, list) and any(
                re.search(r"(?i)hatch-vcs|setuptools[-_]scm|versioningit|pdm-backend|poetry-dynamic-versioning|dunamai", str(r))
                for r in reqs
            ):
                self.dynamic_version = True
        tool = data.get("tool")
        if isinstance(tool, dict):
            for key in ("setuptools_scm", "setuptools-scm", "versioningit", "poetry-dynamic-versioning", "versioneer"):
                if key in tool:
                    self.dynamic_version = True
            for cfg_key in ("setuptools_scm", "setuptools-scm"):
                sub = tool.get(cfg_key)
                if isinstance(sub, dict):
                    for field in ("write_to", "version_file"):
                        if isinstance(sub.get(field), str):
                            self.generated_py_files.add(sub[field].lstrip("./"))
            hatch = tool.get("hatch")
            if isinstance(hatch, dict):
                ver = hatch.get("version")
                if isinstance(ver, dict) and ver.get("source") == "vcs":
                    self.dynamic_version = True
                hooks = hatch.get("build", {}).get("hooks", {}) if isinstance(hatch.get("build"), dict) else {}
                vcs_hook = hooks.get("vcs") if isinstance(hooks, dict) else None
                if isinstance(vcs_hook, dict):
                    self.dynamic_version = True
                    vf = vcs_hook.get("version-file") or vcs_hook.get("version_file")
                    if isinstance(vf, str):
                        self.generated_py_files.add(vf.lstrip("./"))
            ver_it = tool.get("versioningit")
            if isinstance(ver_it, dict) and isinstance(ver_it.get("write"), dict):
                vf = ver_it["write"].get("file")
                if isinstance(vf, str):
                    self.generated_py_files.add(vf.lstrip("./"))
            pdm = tool.get("pdm")
            if isinstance(pdm, dict) and isinstance(pdm.get("version"), dict) and pdm["version"].get("source") == "scm":
                self.dynamic_version = True

    def _local_python_names(self) -> Set[str]:
        names: Set[str] = set()
        for f in self.p.files:
            parts = f.rel.split("/")
            for i, part in enumerate(parts):
                stem = part[:-3] if part.endswith(".py") else part
                if i == len(parts) - 1 and not part.endswith((".py", ".pyi", ".so", ".pyd", ".pyx")):
                    continue
                names.add(stem.split(".")[0])
        return names

    def _py_declared(self, top: str) -> bool:
        options = {pep503(top), pep503(top.replace("_", "-")), pep503("python-" + top), pep503(top + "-python"), pep503("py" + top)}
        for dist in IMPORT_TO_DIST.get(top, ()):
            if dist.endswith("*"):
                if any(d.startswith(pep503(dist[:-1])) for d in self.declared_py):
                    return True
            options.add(pep503(dist))
        name = pep503(top)
        # `structlog` from django-structlog, `oauthlib` from google-auth-oauthlib: a declared distribution whose
        # name contains the import name as a segment is taken to provide it
        return bool(options & self.declared_py) or any(d.startswith(name + "-") or name in d.split("-") for d in self.declared_py)

    # ------------------------------------------------------------- python
    def _python(self, sf: SourceFile) -> None:
        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError, RecursionError):
            return
        if not isinstance(tree, ast.Module):
            return
        guarded = self._optional_import_nodes(tree)
        reported = self.reported_py  # one finding per undeclared package per project, not one per file
        for node in walk(tree):
            GUARD.tick()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._maybe_python_stub(sf, node, tree)
            if id(node) in guarded:
                continue
            if isinstance(node, ast.ImportFrom) and node.level:
                self._relative_import(sf, node)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self._absolute_import(sf, node, node.module, reported)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self._absolute_import(sf, node, alias.name, reported)

    @staticmethod
    def _optional_import_nodes(tree: ast.AST) -> Set[int]:
        """Imports inside `try: ... except ImportError`, `if TYPE_CHECKING:` or a Python version or platform
        check (`if sys.version_info >= (3, 15):`, `if sys.platform == "win32":`) are optional by design."""
        out: Set[int] = set()
        for node in walk(tree):
            if isinstance(node, ast.Try) and any(
                    h.type is None or re.search(r"ImportError|ModuleNotFoundError|Exception", ast.unparse(h.type)) for h in node.handlers):
                out.update(id(n) for st in node.body for n in ast.walk(st))
            elif isinstance(node, ast.If) and re.search(r"TYPE_CHECKING|version_info|\bplatform\b|os\.name", ast.unparse(node.test)):
                out.update(id(n) for st in node.body + node.orelse for n in ast.walk(st))
        return out

    def _absolute_import(self, sf: SourceFile, node: ast.AST, module: str, reported: Set[str]) -> None:
        top = module.split(".")[0]
        if not top or top in PYTHON_STDLIB or top == "__main__" or self._py_declared(top):
            return
        if top in self.local_py:
            if isinstance(node, ast.ImportFrom):
                self._local_absolute(sf, node, module)
            return
        if NOT_DEPLOYED.search(sf.rel):
            return  # examples and docs are not deployed with the project's dependencies
        if top in ("setuptools", "distutils") and sf.rel.rsplit("/", 1)[-1] == "setup.py":
            return  # setup.py imports the build tool itself
        if self.py_manifest and top not in reported and not self._py_declared(top):
            reported.add(top)
            self.add(sf, "QA007", node.lineno, f"`{top}` is imported but not declared in the project's Python dependencies.")  # type: ignore[attr-defined]

    def _module_file(self, base: str, dotted: str) -> Tuple[Optional[str], bool]:
        """(path of the module's file or __init__.py, whether the module exists at all)."""
        path = posixpath.normpath(posixpath.join(base, *dotted.split("."))) if dotted else base
        path = "" if path == "." else path
        for candidate in (path + ".py", path + ".pyi", posixpath.join(path, "__init__.py"), posixpath.join(path, "__init__.pyi")):
            if self.p.get(candidate.lstrip("/")):
                return candidate.lstrip("/"), True
        disk = self.p.root / path if path else self.p.root
        if probe(disk, "dir") or any(probe(self.p.root / (path + ext), "exists") for ext in (".so", ".pyd", ".pyx", ".py")):
            return None, True  # namespace package, compiled or excluded module
        return None, False

    def _relative_import(self, sf: SourceFile, node: ast.ImportFrom) -> None:
        base = posixpath.dirname(sf.rel)
        for _ in range(node.level - 1):
            base = posixpath.dirname(base)
        self._check_from(sf, node, base, node.module or "")

    def _local_absolute(self, sf: SourceFile, node: ast.ImportFrom, module: str) -> None:
        """`from app.utils import x` where `app` is a package in this repository."""
        top = module.split(".")[0]
        marker = top + "/__init__.py"
        roots = {f.rel[: -len(marker)].rstrip("/") for f in self.p.files if ("/" + f.rel).endswith("/" + marker)}
        if len(roots) != 1:
            return  # no package, several packages with that name, or a plain module: do not guess
        self._check_from(sf, node, next(iter(roots)), module)

    def _check_from(self, sf: SourceFile, node: ast.ImportFrom, base: str, module: str) -> None:
        file, exists = self._module_file(base, module)
        label = "." * node.level + module
        if not exists:
            leaf = module.rsplit(".", 1)[-1]
            cand_py = posixpath.normpath(posixpath.join(base, *module.split("."))).lstrip("./") + ".py"
            if (self.dynamic_version and leaf in ("_version", "__version__", "version", "_scm_version")) \
                    or cand_py in self.generated_py_files:
                return
            self.add(sf, "QA006", node.lineno, f"`from {label} import ...`: module `{label}` does not exist in the project.")
            return
        if file is None:
            return
        names = self._defined_names(file)
        if names is None:
            return
        pkg_dir = posixpath.dirname(file) if file.endswith(("__init__.py", "__init__.pyi")) else None
        for alias in node.names:
            if alias.name == "*" or alias.name in names:
                continue
            if pkg_dir is not None and self._module_file(pkg_dir, alias.name)[1]:
                continue  # a submodule of the package
            self.add(sf, "QA006", node.lineno, f"`{alias.name}` is imported from `{label}` but is not defined there.")

    def _defined_names(self, rel: str) -> Optional[Set[str]]:
        sf = self.p.get(rel)
        if sf is None or sf.text is None:
            return None
        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError, RecursionError):
            return None
        if not isinstance(tree, ast.Module):
            return None
        names = _module_names(tree)
        if names is None or "__getattr__" in names or re.search(r"globals\(\)\s*\[", sf.text or ""):
            return None
        return names

    def _subclassed(self) -> Set[str]:
        """Names of every class used as a base class somewhere in the project's Python code."""
        if self._bases is None:
            self._bases = set()
            for f in self.p.files:
                if f.kind != "py" or f.text is None or "class " not in f.text:
                    continue
                try:  # parse here when no earlier step has: a parallel worker has not parsed the other files
                    tree = py_tree(f)
                except (SyntaxError, ValueError):
                    continue  # no base classes to learn from a file that does not parse
                for node in walk(tree):
                    if isinstance(node, ast.ClassDef):
                        self._bases.update(ast.unparse(b).split(".")[-1].split("[")[0] for b in node.bases)
        return self._bases

    def _maybe_python_stub(self, sf: SourceFile, fn: ast.AST, tree: ast.Module) -> None:
        if sf.is_example or NOT_DEPLOYED.search(sf.rel):
            return
        self._python_stub(sf, fn, tree)

    def _is_private_unsupported_method(self, fn: ast.AST, owner: Optional[ast.ClassDef], st: ast.stmt, is_route: bool) -> bool:
        return (
            owner is not None
            and not is_route
            and getattr(fn, "name", "").startswith("_")
            and isinstance(st, ast.Raise)
            and isinstance(st.exc, ast.Call)
            and bool(st.exc.args)
        )

    def _report_python_stub(
        self, sf: SourceFile, fn: ast.AST, owner: Optional[ast.ClassDef], st: ast.stmt, is_route: bool
    ) -> None:
        if not self._is_private_unsupported_method(fn, owner, st, is_route):
            self.add(sf, "QA005", fn.lineno, f"`{fn.name}()` raises NotImplementedError.")  # type: ignore[attr-defined]

    def _python_stub(self, sf: SourceFile, fn: ast.AST, tree: ast.Module) -> None:
        body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))]  # type: ignore[attr-defined]
        if len(body) != 1:
            return
        st = body[0]
        not_impl = isinstance(st, ast.Raise) and st.exc is not None and "NotImplementedError" in ast.unparse(st.exc)
        empty = isinstance(st, ast.Pass) or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis)
        if not (not_impl or empty):
            return
        decorators = " ".join(ast.unparse(d) for d in fn.decorator_list)  # type: ignore[attr-defined]
        if re.search(r"abstract|overload|override|setter|deleter|property|staticmethod\b.*abstract", decorators):
            return
        if re.fullmatch(r"__\w+__", fn.name):  # type: ignore[attr-defined]
            return  # __setitem__ raising NotImplementedError is a deliberately read-only container
        owner = next((c for c in walk(tree) if isinstance(c, ast.ClassDef) and fn in c.body), None)
        if owner is not None:
            bases = " ".join(ast.unparse(b) for b in owner.bases) + " " + " ".join(ast.unparse(k.value) for k in owner.keywords)
            if re.search(r"ABC|Protocol|Interface|Base|Mixin|Abstract|metaclass", bases + " " + owner.name) or empty:
                return  # interface methods and no-op hooks in classes are normal
            if owner.name in self._subclassed():
                return  # a class the project subclasses: NotImplementedError means "override me"
        is_route = bool(re.search(r"\.(?:route|get|post|put|patch|delete|api_route)\(|api_view", decorators))
        if is_route:
            self.add(sf, "QA005", fn.lineno, f"Route handler `{fn.name}()` is an unfinished stub.")  # type: ignore[attr-defined]
        elif not_impl and (fn in tree.body or (owner is not None and not owner.bases)):
            self._report_python_stub(sf, fn, owner, st, is_route)


    # --------------------------------------------------------- javascript
    def _record_ts_excludes(self, data: Any, folder: str) -> None:
        if not isinstance(data, dict) or not isinstance(data.get("exclude"), list):
            return
        for pat in data["exclude"]:
            if not isinstance(pat, str):
                continue
            raw = pat.strip().replace("\\", "/")
            if not raw or raw in ("*", "**", "**/*", "./*", "./**", "./**/*"):
                continue
            norm = posixpath.normpath(posixpath.join(folder, raw)) if folder else posixpath.normpath(raw)
            norm = norm.lstrip("./")
            if norm and norm not in ("*", "**", "**/*"):
                self.ts_excludes.append(norm)

    def _ts_excluded(self, rel: str) -> bool:
        return any(_match_ts_exclude(rel, pat) for pat in self.ts_excludes)

    def _report_missing_js(self, sf: SourceFile, line: int, spec: str, generated: bool, in_try: bool) -> None:
        if not generated and not in_try and not self._ts_excluded(sf.rel):
            self.add(sf, "QA006", line, f"Import `{spec}` does not resolve to a file in the project.")

    def _check_js_names_if_included(self, sf: SourceFile, line: int, spec: str, target: str, clause: str, generated: bool) -> None:
        if not generated and not self._ts_excluded(sf.rel):
            self._check_js_names(sf, line, spec, target, clause)

    def _generated_js_outputs(self) -> None:
        for f in self.p.files:
            low = f.rel.lower()
            if not (low.endswith(".nswag") or low == "nswag.json" or low.endswith("/nswag.json")) or not f.text:
                continue
            try:
                data = loads_json(f.text)
            except ValueError:
                continue
            _collect_json_outputs(data, posixpath.dirname(f.rel), self.generated_js_files, self.generated_js_basenames)

    def _is_generated_js(self, candidates: List[str]) -> bool:
        if not self.generated_js_files:
            return False
        return any(c in self.generated_js_files or posixpath.basename(c) in self.generated_js_basenames for c in candidates)

    def _ts_configs(self) -> Dict[str, Tuple[List[Tuple[str, str]], Optional[str]]]:
        """Per tsconfig/jsconfig directory: (`paths` aliases as (prefix, target dir) pairs, baseUrl dir or None)."""
        out: Dict[str, Tuple[List[Tuple[str, str]], Optional[str]]] = {}
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            if not re.fullmatch(r"(?:ts|js)config(?:\.[\w-]+)?\.json", name) or not f.text:
                continue
            try:
                data = loads_json(_strip_jsonc(f.text))
            except ValueError:
                continue
            folder = posixpath.dirname(f.rel)
            self._record_ts_excludes(data, folder)
            opts = data.get("compilerOptions") if isinstance(data, dict) else None
            if not isinstance(opts, dict):
                continue
            base = posixpath.normpath(posixpath.join(folder, str(opts.get("baseUrl", "."))))
            base = "" if base == "." else base
            aliases: List[Tuple[str, str]] = []
            for key, targets in (opts.get("paths") or {}).items() if isinstance(opts.get("paths"), dict) else []:
                if isinstance(targets, list) and targets and isinstance(targets[0], str):
                    if key.endswith("*") and targets[0].endswith("*"):
                        tgt = posixpath.normpath(posixpath.join(base or ".", targets[0][:-1]))
                        aliases.append((key[:-1], "" if tgt == "." else tgt + "/"))
                    elif "*" not in key and "*" not in targets[0]:
                        self.ts_exact_aliases.setdefault(folder, set()).add(key)
            previous = out.get(folder)
            if previous is None or name.startswith("tsconfig.json"):
                out[folder] = (sorted(aliases, key=lambda p: -len(p[0])), base if "baseUrl" in opts else None)
        return out

    def _ts_config_for(self, rel: str) -> Tuple[List[Tuple[str, str]], Optional[str]]:
        parts = rel.split("/")[:-1]
        while True:
            key = "/".join(parts)
            if key in self.ts_configs:
                return self.ts_configs[key]
            if not parts:
                return [], None
            parts.pop()

    def _resolve_js(self, sf: SourceFile, spec: str) -> Tuple[Optional[str], bool]:
        """(resolved file, whether it exists). Unresolvable aliases return (None, True): do not guess."""
        aliases, base_url = self._ts_config_for(sf.rel)
        if spec.startswith("."):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(sf.rel), spec))
        else:
            alias = next(((p, t) for p, t in aliases if spec.startswith(p)), None)
            if alias is None and base_url is not None:
                alias = ("", base_url + "/" if base_url else "")
            if alias is None:
                if spec.startswith(("@/", "~/")) and probe(self.p.root / "src", "dir"):
                    alias = (spec[:2], "src/")
                else:
                    return None, True
            base = posixpath.normpath(alias[1] + spec[len(alias[0]):])
        if ASSET_EXT.search(base):
            return None, True  # styles, images and other assets: the bundler's territory
        candidates = [base]
        stem, ext = os.path.splitext(base)
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            candidates += [stem + e for e in (".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts")]  # ESM TypeScript: './a.js' is a.ts or a.d.ts
        candidates += [base + e for e in JS_EXTS] + [posixpath.join(base, "index" + e) for e in JS_EXTS]
        for c in candidates:
            if c in self.p._by_rel:  # existence only (an added or removed file resets the step memo)
                return c, True
            if probe(self.p.root / c, "file"):
                return None, True  # exists but excluded from the scan (generated code, too large)
        if self._is_generated_js(candidates):
            return None, True
        return None, False

    def _is_exact_ts_alias(self, rel: str, spec: str) -> bool:
        parts = rel.split("/")[:-1]
        while True:
            key = "/".join(parts)
            if spec in self.ts_exact_aliases.get(key, ()):
                return True
            if not parts:
                return False
            parts.pop()

    def _javascript(self, sf: SourceFile) -> None:
        v = sf.cache.get("views")
        code = v.code if v is not None else (sf.text or "")
        rel = sf.rel
        if rel.endswith(".d.ts") or sf.is_vendored:
            return
        # @ts-nocheck counts only before the first statement (after any header comments); report its own line
        generated = re.search(r"\.gen(?:erated)?\.|(?:^|/)(?:generated|__generated__)/", rel) or re.search(
            r"(?i)auto-?generated|do not (?:edit|modify)|@generated|generated by", (sf.text or "")[:1000])
        nocheck = re.match(r"(?:\s|//[^\n]*\n|/\*(?:[^*]|\*(?!/)){0,5000}\*/)*?//[ \t]*@ts-nocheck\b", sf.text or "") \
            if rel.endswith((".ts", ".tsx")) and not generated else None  # generated code may skip type checks
        if nocheck:
            self.add(sf, "QA008", sf.line_at(nocheck.end() - 1), "TypeScript type checking is disabled for this whole file.")
        for m in finditer(NOT_IMPLEMENTED_JS, code):
            self.add(sf, "QA005", sf.line_at(m.start()), "Code throws a 'not implemented' error; this path is unfinished.")
        deno = "/supabase/functions/" in "/" + rel or self._near(rel, ("deno.json", "deno.jsonc", "import_map.json"))
        declared = None if deno else self._js_declared(rel)
        package_dir = self._package_dir(rel)
        published: Set[str] = set()  # once per file here; once per package.json after the loop in run()
        for m in finditer(JS_IMPORT, code):
            spec = m.group(3) or m.group(4) or m.group(5) or m.group(6)
            if not spec or "?" in spec or "!" in spec or "*" in spec or ":" in spec.split("/")[0] or spec.startswith("/"):
                continue
            # the match may start at the previous statement's `;` or `}`: report the line of the keyword itself
            kw_idx = m.start() + re.search(r"[A-Za-z]", m.group(0)).start()  # type: ignore[union-attr]
            if _skip_import_match(m, v, code, kw_idx):
                continue  # inside a literal or private/method call (`this.#require`, `obj.require`)
            line = sf.line_at(kw_idx)
            aliases, base_url = self._ts_config_for(rel)
            first = spec.split("/")[0]
            via_base_url = base_url is not None and not spec.startswith("@") and (
                probe(self.p.root / (base_url or ".") / first, "exists")
                or any(probe(self.p.root / (base_url or ".") / (first + e), "exists") for e in JS_EXTS))
            # a catch-all `"*"` path mapping is tried first and falls back to node_modules: a bare import is a
            # project file only when the mapped location exists
            via_catch_all = any(not p and (probe(self.p.root / (t or ".") / first, "exists")
                                           or any(probe(self.p.root / (t or ".") / (first + e), "exists") for e in JS_EXTS))
                                for p, t in aliases)
            if spec.startswith(".") or any(p and spec.startswith(p) for p, _t in aliases) or spec.startswith(("@/", "~/")) \
                    or via_base_url or via_catch_all:
                target, exists = self._resolve_js(sf, spec)
                if not exists:
                    in_try = False
                    if (m.group(5) or m.group(6)) and v is not None:
                        bare = v.bare
                        # Optional runtime require()/import() guarded inside a `try { ... }` block
                        depth_b = 0
                        pos_b = kw_idx - 1
                        while pos_b >= 0:
                            if bare[pos_b] == "}":
                                depth_b += 1
                            elif bare[pos_b] == "{":
                                if depth_b == 0:
                                    if re.search(r"\btry\s*$", bare[max(0, pos_b - 20):pos_b]):
                                        in_try = True
                                    break
                                depth_b -= 1
                            pos_b -= 1
                        in_try = in_try or _dynamic_import_has_catch(bare, m)
                    self._report_missing_js(sf, line, spec, bool(generated), in_try)
                elif target and m.group(2) and not m.group(1):
                    self._check_js_names_if_included(sf, line, spec, target, m.group(2), bool(generated))
                continue
            if declared is None or spec.startswith(("#", "$", "virtual:", "~")) or self._is_exact_ts_alias(rel, spec) or self._ts_excluded(rel):
                continue
            pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
            if pkg in NODE_BUILTINS or pkg.startswith("node:") or pkg in declared or pkg in published or m.group(1) or NOT_DEPLOYED.search(rel):
                continue
            if pkg.startswith("@types/") or ("@types/" + pkg) in declared:
                continue
            if pkg.startswith("@") and any(d.startswith(pkg.split("/")[0] + "/") for d in declared):
                continue  # a sibling of a declared package from the same scope (installed together)
            published.add(pkg)
            GUARD.publish("missing js packages", self.missing_js, (package_dir, pkg, rel, line))

    def _package_dir(self, rel: str) -> str:
        """Folder of the nearest package.json above `rel` ("" when there is none)."""
        parts = rel.split("/")[:-1]
        while parts and self.p.package_json("/".join(parts)) is None:
            parts.pop()
        return "/".join(parts)

    def _near(self, rel: str, names: Tuple[str, ...]) -> bool:
        parts = rel.split("/")[:-1]
        while True:
            for n in names:
                if self.p.get("/".join(parts + [n]).lstrip("/")):
                    return True
            if not parts:
                return False
            parts.pop()

    def _js_declared(self, rel: str) -> Optional[Set[str]]:
        found = False
        out: Set[str] = set()
        parts = rel.split("/")[:-1]
        while True:
            pkg = self.p.package_json("/".join(parts))
            if pkg is not None:
                found = True
                for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    if isinstance(pkg.get(key), dict):
                        out.update(pkg[key])
                if isinstance(pkg.get("name"), str):
                    out.add(pkg["name"])
                if isinstance(pkg.get("engines"), dict) and "vscode" in pkg["engines"]:
                    out.add("vscode")  # an editor extension: the `vscode` module is provided by the editor
                if pkg.get("workspaces"):
                    out.update(self._workspace_names())
            if not parts:
                break
            parts.pop()
        imp = self.p.get("config/importmap.rb")
        if imp is not None and imp.text:
            found = True
            for m in re.finditer(r"""^\s*pin\s+['"]([^'"]+)['"]""", imp.text, re.M):
                out.add(m.group(1))
            for m in re.finditer(r"""^\s*pin_all_from\s+[^,\n]+,\s*under:\s*['"]([^'"]+)['"]""", imp.text, re.M):
                out.add(m.group(1))
        return out if found else None

    def _workspace_names(self) -> Set[str]:
        names = set()
        for f in self.p.files:
            if f.rel.endswith("package.json"):
                d = f.rel.rsplit("/", 1)[0] if "/" in f.rel else ""
                pkg = self.p.package_json(d) or {}
                if isinstance(pkg.get("name"), str):
                    names.add(pkg["name"])
        return names

    @staticmethod
    def _js_exports(tf: SourceFile) -> Optional[Set[str]]:
        """Every name a module exports, or None when it re-exports or uses CommonJS. Computed once per file
        (and kept across `vibeaudit watch` re-scans): one module is often imported by many files."""
        if "js_exports" in tf.cache:
            return tf.cache["js_exports"]
        views = tf.cache.get("views")
        if views is None:
            from .lexer import js_views

            views = js_views(tf.text or "")
        text = views.code  # comments blanked: a commented-out export is not an export
        names: Optional[Set[str]] = None
        if not re.search(r"\bexport\s*\*\s*from|module\.exports|\bexports\.\w+\s*=", text):
            # `export { a as b, c }` exports b and c (not a); `export { x as default }` exports only default
            listed = {item.strip().split(" as ")[-1].strip() for lst in re.findall(r"\bexport\s*(?:type\s*)?\{([^}]{0,5000})\}", text)
                      for item in lst.split(",")}
            names = {re.sub(r"^type\s+", "", n) for n in listed}
            names.update(re.findall(
                r"\bexport\s+(?:declare\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|class|const\s+enum|const|let|var|type|interface|enum"
                r"|abstract\s+class|namespace)\s+([A-Za-z_$][\w$]*)", text))
            # a namespace re-export from a barrel file: `export * as userService from './userService'`
            names.update(re.findall(r"\bexport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\b", text))
            for pattern in re.findall(r"\bexport\s+(?:const|let|var)\s*([{\[](?:[^{}\[\]]|[{\[][^{}\[\]]*[}\]])*)", text):
                names.update(re.findall(r"[A-Za-z_$][\w$]*", pattern))  # destructured: `export const { a, b: c } = x`
        tf.cache["js_exports"] = names
        return names

    def _check_js_names(self, sf: SourceFile, line: int, spec: str, target: str, clause: str) -> None:
        # not a read of the whole file: the step depends only on the names it exports
        exports = untracked(_exports_of, self.p, target)
        depend(("js exports", target), exports)
        if not isinstance(exports, frozenset):
            return  # not checkable by name (re-exports, CommonJS, other kinds of modules)
        m = re.search(r"\{([^}]*)\}", clause)
        if not m:
            return
        for part in m.group(1).split(","):
            name = part.strip().split(" as ")[0].strip()
            if not name or name.startswith("type ") or name == "default":
                continue
            if name not in exports:
                self.add(sf, "QA006", line, f"`{name}` is imported from `{spec}` but that file does not export it.")
