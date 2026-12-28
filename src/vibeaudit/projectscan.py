"""Project-wide checks: config files, deployment, database rules, routes/auth and missing tests or CI."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import heuristics as H
from . import accessscan, agentscan, apiscan, authflow, cryptoscan, ctlscan, iacscan as iac, logicscan, mcpscan, memoryscan, opsscan, promptscan, racescan, reviewgaps, routematrix, slopscan, statescan, storagescan, supplychain, trustscan, voicescan
from .guard import GUARD, finditer
from .files import ENV_EXAMPLE_RE, ENV_FILE_RE, VALUES, Project, SourceFile, depend, probe, read_ignore_file, _matches
from .lexer import py_views
from .phpscan import php_views
from .rustscan import rust_views
from .model import Finding, Route
from .store import loads_json, read_confined_bytes, run_git
from .aiscan import SERVICE_ROLE

# a Supabase client in use, not the word: a secret-redaction table naming "Supabase secret key" is not a project
SUPABASE = re.compile(r"@supabase/|\bsupabase\s*\.\s*(?:from|auth|storage|rpc|channel)\b|\b(?:from|import)\s+supabase\b"
                      r"|\bSUPABASE_(?:URL|ANON_KEY|SERVICE_ROLE_KEY|KEY)\b|\bsupabase[-_](?:js|py|flutter|go|rs|kt|swift)\b"
                      r"|\bsupabase\.co\b")
# a secret-named variable with a value, or a URL with credentials (APP_NAME=Monica alone is not worth flagging)
ENV_VALUE = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?(\w+)[ \t]*=[ \t]*['\"]?[^\s#'\"]")
ENV_CRED_URL = re.compile(r"://[^\s:/@]+:[^\s@/]+@")


def env_has_secret(text: str) -> bool:
    return bool(ENV_CRED_URL.search(text)) or any(re.search(r"(?i)KEY|SECRET|TOKEN|PASSW|CREDENTIAL|DSN", m.group(1))
                                                  for m in ENV_VALUE.finditer(text))

# prisma.document.findUnique({ where: { id } }), Invoice.findById(id), db.query.orders.findFirst(...): a private model
_PRIVATE_MODEL = (r"(document|invoice|order|user|profile|account|message|payment|file|note|record|patient|report|contract"
                  r"|transaction|subscription|customer|ticket|conversation|chat|booking|address)s?")
READ_BY_ID = re.compile(r"(?i)\b" + _PRIVATE_MODEL + r"\s*\.\s*(?:findUnique|findUniqueOrThrow|findFirst|findById|findOne|"
                        r"findByPk|get)\s*\(\s*(?:\{\s*where\s*:\s*\{\s*)?(?:_?id\b|\w*Id\b)")
# User.find({ where: { id: req.body.id } }) then user.save(): the caller picks whose record changes (DVNA's user edit)
BODY_ID_FETCH = re.compile(r"(?i)\b" + _PRIVATE_MODEL + r"\s*\.\s*(?:find\w*|get)\s*\(\s*(?:\{\s*where\s*:\s*\{\s*['\"]?_?id"
                           r"['\"]?\s*:\s*)?(?:req|request)\s*\.\s*body\s*\.\s*(?:_?id|\w*Id)\b")
BODY_ID_OWNER = re.compile(r"(?:req|request)\s*\.\s*body\s*\.\s*(?:_?id|\w*Id)\s*[!=]==?|[!=]==?\s*(?:req|request)\s*\.\s*body"
                           r"\s*\.\s*(?:_?id|\w*Id)\b")
ID_FROM_REQUEST = re.compile(r"searchParams\s*\.\s*get\s*\(\s*['\"]\w*id['\"]|\bparams\s*\.\s*\w*id\b|\breq\s*\.\s*(?:query|params)\b",
                             re.I)
# a Next.js middleware that turns a caller away, not one that only refreshes a session cookie
NEXT_DENY = re.compile(r"\b40[13]\b|\bredirect\s*\(|\.\s*protect\s*\(|\bUnauthorized\b|\bwithAuth\b")
# one that decides by path may let this route through: `if (!session && pathname.startsWith("/dashboard"))`
NEXT_BY_PATH = re.compile(r"\bpathname\b|\bcreateRouteMatcher\b|\.\s*url\s*\.\s*(?:includes|startsWith|match)\b")
# a private record looked up by its id alone: Prisma `where: { id }`, Mongoose `findById(id)`, Supabase `.eq('id', id)`
# (service role only: RLS filters a user's client), SQLAlchemy `session.get(Doc, id)` / `.filter_by(id=id)`, Django
# `objects.get(pk=pk)`. Group 1 is the model, group 2 the id expression.
_ID_EXPR = r"([\w$.\[\]'\"]{1,80})"
OBJECT_BY_ID = [
    re.compile(r"\b(?:prisma|db|tx)\s*\.\s*(\w+)\s*\.\s*(?:findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow"
               r"|update|updateMany|delete|deleteMany|upsert)"
               r"\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*(?::\s*" + _ID_EXPR + r")?\s*,?\s*\}"),
    # Drizzle ORM: db.select().from(tbl).where(eq(tbl.id, id)), db.update(tbl).set(...).where(eq(tbl.id, id)),
    # db.delete(tbl).where(eq(tbl.id, id)), db.query.tbl.findFirst({ where: eq(tbl.id, id) })
    re.compile(r"\b(?:db|tx)\s*\.\s*(?:select\s*\([^()]{0,200}\)\s*\.\s*from|update|delete)\s*\(\s*(\w+)\s*\)"
               r"(?:\s*\.\s*set\s*\([^{()]{0,200}(?:\{[^{}]{0,400}\})?\s*\))?\s*\.\s*where\s*\(\s*eq\s*\(\s*\w+\.id\s*,\s*"
               + _ID_EXPR + r"\s*\)\s*\)"),
    re.compile(r"\b(?:db|tx)\s*\.\s*query\s*\.\s*(\w+)\s*\.\s*findFirst\s*\(\s*\{\s*where\s*:\s*eq\s*\(\s*\w+\.id\s*,\s*"
               + _ID_EXPR + r"\s*\)"),
    # TypeORM repositories: documentRepo.findOneBy({ id }), documentRepository.findOne({ where: { id } })
    re.compile(r"\b(\w{2,30}?)(?:Repo|Repository)\s*\.\s*(?:findOneBy|findOneByOrFail|delete|softDelete)\s*\(\s*"
               r"(?:\{\s*id\s*(?::\s*" + _ID_EXPR + r")?\s*,?\s*\}|" + _ID_EXPR + r"\s*\))"),
    re.compile(r"\b(\w{2,30}?)(?:Repo|Repository)\s*\.\s*(?:findOne|findOneOrFail)\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*(?::\s*"
               + _ID_EXPR + r")?\s*,?\s*\}"),
    # Mongoose & Sequelize
    re.compile(r"\b([A-Z]\w*)\s*\.\s*(?:findById|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|findByPk)\s*\(\s*" + _ID_EXPR),
    re.compile(r"\b([A-Z]\w*)\s*\.\s*destroy\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*(?::\s*" + _ID_EXPR + r")?\s*,?\s*\}"),
    # Supabase (service role only)
    re.compile(r"\.from\s*\(\s*['\"](\w+)['\"]\s*\)\s*\.\s*(?:select|update|delete)\s*\([^()]{0,300}\)\s*\.\s*eq\s*\("
               r"\s*['\"]id['\"]\s*,\s*" + _ID_EXPR + r"\s*\)(?!\s*\.\s*eq\s*\()"),
    # SQLAlchemy & Django ORM
    re.compile(r"\.\s*get\s*\(\s*([A-Z]\w*)\s*,\s*" + _ID_EXPR + r"\s*\)"),
    re.compile(r"\.\s*query\s*\(\s*([A-Z]\w*)\s*\)\s*\.\s*(?:get\s*\(|filter_by\s*\(\s*id\s*=|filter\s*\(\s*\w+\.id\s*==)"
               r"\s*" + _ID_EXPR + r"\s*\)"),
    re.compile(r"\b([A-Z]\w*)\s*\.\s*query\s*\.\s*(?:get(?:_or_404)?\s*\(|filter_by\s*\(\s*id\s*=)\s*" + _ID_EXPR + r"\s*\)"),
    re.compile(r"\b(?:select|update|delete)\s*\(\s*([A-Z]\w*)\s*\)(?:\s*\.\s*values\s*\([^()]{0,300}\))?"
               r"\s*\.\s*where\s*\(\s*\w+\.id\s*==\s*" + _ID_EXPR + r"\s*\)"),
    re.compile(r"\b([A-Z]\w*)\s*\.\s*objects\s*\.\s*(?:get|filter)\s*\(\s*(?:pk|id)\s*=\s*" + _ID_EXPR + r"\s*\)"),
    re.compile(r"\bget_object_or_404\s*\(\s*([A-Z]\w*)\s*,\s*(?:pk|id)\s*=\s*" + _ID_EXPR + r"\s*\)"),
]
REQUEST_FIELD = re.compile(r"(?:req|request)\s*\.\s*(?:params|query|body|args|form|json|values|GET|POST|data)\b|params\b|searchParams\b")
PRIVATE_MODEL_NAME = re.compile(r"(?i)" + _PRIVATE_MODEL + r"\Z")
HAS_UPLOAD = re.compile(r"\brequest\s*\.\s*FILES\b")
FILE_WRITE = re.compile(r"\bopen\s*\([^()\n]{1,200},\s*['\"][wax+]|\.\s*(?:write_bytes|write_text)\s*\(")
LOGOUT_CONTROLLER = re.compile(r"(?i)\bLogout\w*Controller\b")
_SETUP_CONTROLLER_RE = re.compile(r"(?i)\b(?:Setup|Installer|FirstRuns?)Controller\b")
_SCIM_PATH_RE = re.compile(r"(?i)(?:^|/)scim(?:/|$)")
_PUBLIC_ENV_KEY_RE = re.compile(
    r"(?i)^(?:VITE|NEXT_PUBLIC|NUXT_PUBLIC|PUBLIC|REACT_APP|EXPO_PUBLIC)_.*(?:PUBLISHABLE_KEY|ANON_KEY|PUBLIC_KEY|PROJECT_ID|URL)$"
)
_RAILS_SIGNUP_SESSION_RE = re.compile(r"session\[:user_id\]\s*=|\bstart_new_session_for\b|\bsign_in\b")
_RAILS_SKIP_AUTH_RE = re.compile(r"\b(?:skip_before_action|require_unauthenticated_access|allow_unauthenticated_access)\b")
_PASSWORD_INPUT_RE = re.compile(r"(?i)\b(?:password|passwd|PasswordSignIn)\b")


def _is_public_env_entry(key: str, value: str) -> bool:
    if _PUBLIC_ENV_KEY_RE.match(key):
        return True
    if value.startswith("eyJ") and value.count(".") == 2:
        from .secretscan import _jwt_role

        return _jwt_role(value.split(".")[1]) == "anon"
    return False


def _is_rails_public_registration(r: Route) -> bool:
    if r.lang != "ruby" or r.methods != ["POST"]:
        return False
    if not (r.file == "users_controller.rb" or r.file.endswith("/users_controller.rb")):
        return False
    return bool(
        re.search(r"\bdef\s+create\b", r.body)
        and _RAILS_SIGNUP_SESSION_RE.search(r.body)
        and _RAILS_SKIP_AUTH_RE.search(r.body)
    )


def _is_protected_token_exchange(body: str) -> bool:
    return bool(
        re.search(r"\bCreateProtector\s*\(", body)
        and re.search(r"\.\s*Unprotect\s*\(", body)
        and not _PASSWORD_INPUT_RE.search(body)
    )


def strip_params(r: Route) -> str:
    """The route body with its path parameters and URL helpers blanked: a param is not ownership evidence, but
    `current_user().id` / `req.auth.user.id` are, and `user_messages_path(user_id: current_user.id)` checks nothing."""
    body = re.sub(r"(?<![\w.])(?:" + "|".join(map(re.escape, r.params)) + r")\b", "_", r.body) if r.params else r.body
    return re.sub(r"\b\w+_(?:path|url)\s*\([^()]*\)", "_", body)


def unscoped_object(r: Route) -> Optional[str]:
    """The private model a route loads by an id the caller chose (a request field or a path parameter)."""
    for rx in OBJECT_BY_ID:
        for m in finditer(rx, r.body):
            model = m.group(1)
            expr = next((g for g in m.groups()[1:] if g), "id")
            # a user's profile is public in most apps (flasky's /users/<id>); the session is the server's, not the caller's
            if not PRIVATE_MODEL_NAME.match(model) or re.match(r"(?i)(?:user|profile|account)s?\Z", model) \
                    or (re.search(r"\.from\s*\(\s*['\"]", m.group(0)) and not SERVICE_ROLE.search(r.body)):
                continue
            root = re.split(r"[.\[]", expr, maxsplit=1)[0]
            if REQUEST_FIELD.match(expr) or root in ("params", "searchParams") or (r.framework == "trpc" and root == "input") \
                    or root in r.params or re.search(
                    r"\b%s\b(?:\s*,\s*[\w$]+){0,6}\s*\}?\s*=\s*(?:await\s+)?(?:%s)" % (re.escape(root), REQUEST_FIELD.pattern), r.body):
                return model
    return None

SENSITIVE_COLUMN = re.compile(r"(?im)^[ \t]*\"?(email|phone\w*|mobile|address\w*|ssn|date_of_birth|dob|birth\w*|password\w*|"
                              r"\w{0,40}token|\w{0,40}secret|api_key|stripe_customer_id|iban|salary|passport\w*|national_id)\"?\s+\w"
                              r"|[(,]\s*\"?(email|phone\w*|address\w*|ssn|dob|password\w*|\w{0,40}token|\w{0,40}secret|api_key)\"?\s+\w")

PROVIDER_EVENT = re.compile(r"\.type\s*===?\s*['\"](?:checkout\.session|invoice|customer\.subscription|payment_intent|charge|"
                            r"account|payout|subscription|order)\.[a-z_.]+['\"]|case\s+['\"](?:checkout\.session|invoice|"
                            r"customer\.subscription|payment_intent|charge)\.[a-z_.]+['\"]")

Emit = Callable[[Finding], None]

LOCKS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")
PY_LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "requirements.lock")
CI_FILES = re.compile(
    r"^(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml|Jenkinsfile"
    r"|bitbucket-pipelines\.ya?ml|\.travis\.ya?ml|\.drone\.ya?ml|\.buildkite/.+|cloudbuild\.ya?ml|\.woodpecker\.ya?ml)$"
)
TEST_CONFIG = re.compile(r"(?:^|/)(?:pytest\.ini|tox\.ini|jest\.config\.[\w.]+|vitest\.config\.[\w.]+|playwright\.config\.[\w.]+|cypress\.config\.[\w.]+|karma\.conf\.js)$")
DEFAULT_DB_PW = re.compile(
    r"(?i)\b(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|MARIADB_ROOT_PASSWORD"
    r"|REDIS_PASSWORD|RABBITMQ_DEFAULT_PASS|PGPASSWORD|DB_PASSWORD)\s*[:=]\s*['\"]?(postgres|password|example|admin|root"
    r"|secret|123456|12345678|changeme|pass|mysql|mongo|test)['\"]?\s*$"
)
SECRET_ENV_NAME = re.compile(r"(?i)(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)")
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|discussion_comment|head_commit|commits|pages|workflow_run)"
    r"[\w.\[\]*]*\.(?:title|body|message|name|label|ref|head_ref|default_branch|email|description|page_name)"
    r"|github\.head_ref)\s*\}\}"
)


TEST_SOURCE_EXTS = (".cs", ".java", ".kt", ".go", ".rs", ".php", ".rb")
REPO_TEST_DIRS = ("tests", "test", "__tests__", "spec", "specs", "e2e", "src/test")
REPO_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "fixtures", "fixture", "mocks", "mock", "__mocks__", "testdata"}
REPO_TEST_EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", *TEST_SOURCE_EXTS)
ROOT_TEST_FILE = re.compile(r"^(?:test_[^/]+\.py|[^/]+_test\.(?:py|go)|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?)$", re.I)


def _git_root(root: Path) -> Optional[Path]:
    """Enclosing git top-level directory when `root` is a subfolder inside a repository."""
    try:
        out = run_git(["rev-parse", "--show-toplevel"], repo=root, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    raw = out.stdout.decode("utf-8", "replace").strip()
    if not raw:
        return None
    try:
        top = Path(raw).resolve()
        cur = root.resolve()
    except OSError:
        return None
    if top == cur or not cur.is_relative_to(top):
        return None
    return top


def _env_file_has_secret(ctx: Path, name: str) -> bool:
    try:
        text = read_confined_bytes(ctx, Path(name), 1_000_000).decode("utf-8", errors="replace")[:100000]
    except (OSError, PermissionError, ValueError):
        return False
    return env_has_secret(text)


def copied_env(ctx: Path) -> str:
    """The first .env file in a Docker build context that `COPY .` puts in the image, or "". Only files that set a
    value count (not `use flake` in .envrc, not `TOKEN=` left empty)."""
    try:
        envs = [p.name for p in sorted(ctx.glob(".env*")) if p.is_file() and not ENV_EXAMPLE_RE.search(p.name)
                and _env_file_has_secret(ctx, p.name)]
    except OSError:  # deleted while it was read
        return ""
    ignore = [p for p in read_ignore_file(ctx / ".dockerignore") if not p.startswith("!")]
    return envs[0] if envs and not any(_matches(e, ignore) for e in envs) else ""


VALUES["copied_env"] = lambda project, ctx: copied_env(Path(ctx))


def outer_repo_state(root: Path) -> str:
    """What QA001/QA002 read outside a subfolder scan (tests and CI at the enclosing git root), for cache keys."""
    top = _git_root(root)
    return "" if top is None else f"{top}|{int(_repo_has_tests(top))}|{int(_repo_has_ci(top))}"


def _repo_has_ci(git_root: Path) -> bool:
    for wf in (git_root / ".github" / "workflows").glob("*") if (git_root / ".github" / "workflows").is_dir() else ():
        if wf.is_file() and wf.suffix.lower() in (".yml", ".yaml"):
            return True
    bk = git_root / ".buildkite"
    if bk.is_dir() and any(p.is_file() for p in bk.iterdir()):
        return True
    candidates = (
        ".gitlab-ci.yml", ".gitlab-ci.yaml", ".circleci/config.yml", ".circleci/config.yaml",
        "azure-pipelines.yml", "azure-pipelines.yaml", "Jenkinsfile",
        "bitbucket-pipelines.yml", "bitbucket-pipelines.yaml", ".travis.yml", ".travis.yaml",
        ".drone.yml", ".drone.yaml", "cloudbuild.yml", "cloudbuild.yaml",
        ".woodpecker.yml", ".woodpecker.yaml",
    )
    return any((git_root / rel).is_file() for rel in candidates)


def _repo_has_tests(git_root: Path) -> bool:
    try:
        entries = list(git_root.iterdir())
    except OSError:
        return False
    for entry in entries:
        if entry.is_file() and (TEST_CONFIG.search(entry.name) or ROOT_TEST_FILE.match(entry.name)):
            return True
    seen = 0
    for rel_dir in REPO_TEST_DIRS:
        base = git_root / rel_dir
        if not base.is_dir():
            continue
        for _dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in REPO_SKIP_DIRS]
            for fn in filenames:
                seen += 1
                if fn.lower().endswith(REPO_TEST_EXTS):
                    return True
                if seen >= 200:
                    return False
    return False


# the slowest project-wide checks: a parallel scan runs them in a worker of their own (parts="api")
SPLIT_OFF = (ctlscan, logicscan, authflow)


class ProjectScanner:
    def __init__(self, project: Project, emit: Emit, routes: List[Route], parts: str = "all"):
        """`parts`: "all"; or, for two parallel workers, "main" (everything but SPLIT_OFF) and "api" (SPLIT_OFF)."""
        self.p = project
        self.parts = parts
        self.emit = emit
        self.routes = routes
        self.analyzer_ledger: List[Dict[str, Any]] = []
        # project-wide evidence is searched file by file (code with comments blanked, plus the manifests), and
        # each file's answer is kept in its cache, so a long-lived Project searches only the files that changed
        # Go sources and go.mod count too: project-wide evidence (rate limiting, CSRF protection) in a Go service
        self.code_files = [f for f in project.files if f.kind in ("py", "js", "html")
                           or f.rel.endswith(("package.json", "requirements.txt", "pyproject.toml", "go.mod"))
                           or (f.rel.endswith(".go") and not f.rel.endswith("_test.go"))
                           or (f.rel.endswith((".rs", ".php", ".rb")) and not f.is_test) or f.rel.endswith("Gemfile")]

    def _piece(self, f: SourceFile) -> str:
        views = f.cache.get("views") if f.kind in ("py", "js", "html") else None
        if f.rel.endswith(".rs") and f.text is not None:  # Rust without comments ("apply a rate-limit here")
            views = f.cache.get("rust_views") or rust_views(f.text)
            f.cache["rust_views"] = views
        elif f.rel.endswith(".php") and f.text is not None:  # PHP code only: no comments, no inline HTML
            views = f.cache.get("php_views") or php_views(f.text)
            f.cache["php_views"] = views
        return views.code if views is not None else (f.text or "")

    def any_code(self, rx: "re.Pattern[str]") -> bool:
        from .files import has

        return any(has(f, rx, self._piece(f)) for f in self.code_files)

    def code_matches(self, rx: "re.Pattern[str]") -> List[str]:
        """group(1) of every match of rx, file by file (kept per file like any_code)."""
        out: List[str] = []
        for f in self.code_files:
            key = ("groups", rx.pattern, rx.flags)
            hit = f.cache.get(key)
            if hit is None:
                hit = f.cache[key] = [m.group(1) for m in finditer(rx, self._piece(f))]
            out += hit
        return out

    def add(self, sf_or_rel, line: int, rule: str, msg: str, sev: str = "", evidence: Optional[dict] = None) -> None:
        sf = self.p.get(sf_or_rel) if isinstance(sf_or_rel, str) else sf_or_rel
        rel = sf.rel if sf else str(sf_or_rel)
        snippet = sf.line(line).strip() if sf and line else ""
        self.emit(Finding(rule, rel, line, msg, sev, snippet[:200], evidence=evidence))

    def run(self) -> None:
        if self.parts == "api":
            GUARD.run("<project>", "api checks", self.api_checks)
            return
        for sf in self.p.files:
            if sf.text is not None:
                GUARD.run(sf.rel, "configuration checks", self._file, sf)
        for step in (self.supabase_sql, self.env_files, self.lockfiles, self.supply_chain, self.tests_and_ci, self.express_headers, self.route_checks, self.api_checks):
            GUARD.run("<project>", step.__name__.replace("_", " "), step)

    def _file(self, sf: SourceFile) -> None:
        k = sf.kind
        name = sf.rel.rsplit("/", 1)[-1]
        if k == "docker":
            self.dockerfile(sf)
        elif k == "compose":
            self.compose(sf)
        elif k == "workflow":
            self.workflow(sf)
        elif k == "sql":
            pass  # handled together below
        elif k == "rules" or name == "database.rules.json":
            self.firebase(sf)
        if name in (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json") or sf.rel.endswith((".cursor/mcp.json", ".vscode/mcp.json")):
            self.mcp(sf)
        if name == "package.json":
            self.package_json(sf)
        if name in ("action.yml", "action.yaml") and k != "workflow":
            self.action_pins(sf)
        if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)|pip\.conf|pip\.ini|uv\.toml|pyproject\.toml", name) \
                or re.search(r"(?:^|/)requirements/[^/]+\.(?:txt|in)$", sf.rel):
            for m in finditer(r"(?im)^[ \t]*(?:--extra-index-url\b|extra[-_]index[-_]url[ \t]*=)", sf.text or ""):
                self.add(sf, sf.line_at(m.start()), "DEP008", "An extra package index is searched next to PyPI.")
        if k in ("yaml", "json", "other"):
            iac.scan(sf, self.add)
        if k == "py" and not sf.is_test:
            code = sf.cache.get("views") or py_views(sf.text or "")
            for m in finditer(H.DANGEROUS_AGENT_OPTIONS, code.code):
                if code.bare[m.start()] != code.code[m.start()]:
                    continue  # inside a string literal
                self.add(sf, sf.line_at(m.start()), "LLM006", f"Dangerous agent option: {m.group(0).strip()[:60]}")

    # ------------------------------------------------------------- docker
    def dockerfile(self, sf: SourceFile) -> None:
        lines = sf.lines
        stages: List[str] = []
        last_from = 0
        has_user = False
        for i, raw in enumerate(lines, 1):
            line = raw.strip()
            m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line)
            if m:
                image, alias = m.group(1), m.group(2)
                last_from = i
                has_user = False
                if image.lower() != "scratch" and image not in stages and "$" not in image:
                    if "@sha256:" not in image:
                        tag = image.rsplit("/", 1)[-1]
                        if ":" not in tag:
                            self.add(sf, i, "CFG002", f"Base image `{image}` has no tag (implicitly latest).")
                        elif tag.endswith(":latest"):
                            self.add(sf, i, "CFG002", f"Base image `{image}` uses the latest tag.")
                if alias:
                    stages.append(alias)
                continue
            if re.match(r"(?i)^USER\s+(?!root\b|0\b)\S+", line):
                has_user = True
            m = re.match(r"(?i)^(?:ENV|ARG)\s+(\w+)(?:\s*=\s*|\s+)(['\"]?)([^\s'\"$][^\s'\"]*)\2", line)
            if m and SECRET_ENV_NAME.search(m.group(1)) and not H.PLACEHOLDER.search(m.group(3)) and len(m.group(3)) >= 6:
                self.add(sf, i, "CFG003", f"{m.group(1)} is baked into the image.")
            if re.match(r"(?i)^(?:COPY|ADD)\s+(?:--\S+\s+)*\.\s+\S+", line):
                env = copied_env(sf.path.parent)
                depend(("copied_env", str(sf.path.parent)), env)  # a local .env is git-ignored: not a listed file
                if env:
                    self.add(sf, i, "CFG009", f"`{line[:60]}` copies {env} into the image (no .dockerignore entry).")
        image_line = lines[last_from - 1] if last_from else ""
        if last_from and not has_user and not re.search(r"(?i)nonroot|distroless.*:nonroot|scratch", image_line):
            self.add(sf, last_from, "CFG001", "The final image never switches to a non-root USER.")

    def compose(self, sf: SourceFile) -> None:
        for i, line in enumerate(sf.lines, 1):
            m = DEFAULT_DB_PW.search(line.strip().lstrip("- "))
            if m:
                self.add(sf, i, "CFG007", f"Default database password `{m.group(1)}`.")

    def workflow(self, sf: SourceFile) -> None:
        lines = sf.lines
        in_run = False
        run_indent = 0
        for i, raw in enumerate(lines, 1):
            stripped = raw.lstrip()
            indent = len(raw) - len(stripped)
            m = re.match(r"(?:-\s+)?(run|script):\s*(.*)$", stripped)
            if m:
                in_run = True
                run_indent = indent
                content = m.group(2)
            elif in_run and (indent > run_indent or not stripped):
                content = stripped
            else:
                in_run = False
                content = ""
            if in_run and UNTRUSTED_EXPR.search(content):
                self.add(sf, i, "CFG004", "Untrusted event data is expanded directly inside a script.")
        text = sf.text or ""
        if re.search(r"(?m)^\s*(?:on:\s*.*\bpull_request_target\b|pull_request_target\s*:|-\s*pull_request_target\b)", text) or re.search(r"(?m)^on:\s*\[?[^\n]*pull_request_target", text):
            for i_ln, raw_ln in enumerate(lines, 1):
                if raw_ln.lstrip().startswith("#"):
                    continue
                if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref", raw_ln) or (
                    "refs/pull/" in raw_ln and re.search(r"\b(?:ref:|checkout|switch|merge|cherry-pick)\b", raw_ln)
                ):
                    self.add(sf, i_ln, "CFG005", "pull_request_target workflow checks out the pull request's code.")
        self.action_pins(sf)
        for m in finditer(r"(?m)^[ \t]*permissions:[ \t]*['\"]?write-all\b", text):
            self.add(sf, sf.line_at(m.start()), "CFG011", "`permissions: write-all` gives the token write access to everything.")

    def action_pins(self, sf: SourceFile) -> None:
        """Third-party actions and reusable workflows used by tag or branch (workflows and composite actions)."""
        for m in finditer(r"(?m)^[ \t]*(?:-[ \t]+)?uses:[ \t]*['\"]?([\w.-]+/[\w./-]+)@([^\s'\"#]+)", sf.text or ""):
            owner = m.group(1).split("/", 1)[0].lower()
            if owner in ("actions", "github") or re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                continue  # GitHub's own actions, or pinned to a full commit SHA
            self.add(sf, sf.line_at(m.start()), "CFG010", f"`{m.group(1)}@{m.group(2)}` follows a tag or branch, not a commit.")

    # ---------------------------------------------------------- firebase
    def firebase(self, sf: SourceFile) -> None:
        text = sf.text or ""
        if sf.rel.endswith(".json"):
            for m in finditer(r"\"\.(read|write)\"\s*:\s*(?:true|\"true\")", text):
                self.add(sf, sf.line_at(m.start()), "AUTH007", f"Realtime Database rule allows {m.group(1)} for everyone.",
                         "critical" if m.group(1) == "write" else "high")
            return
        clean = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)
        for m in finditer(r"\ballow\s+([\w,\s]+?)\s*(?::\s*if\s+true\s*;|;)", clean):
            ops = m.group(1)
            sev = "critical" if re.search(r"write|create|update|delete", ops) else "high"
            self.add(sf, sf.line_at(m.start()), "AUTH007", f"Rule `allow {ops.strip()}` applies to everyone.", sev)
        for m in finditer(r"request\.time\s*<\s*timestamp\.date\s*\(", clean):
            self.add(sf, sf.line_at(m.start()), "AUTH007", "Test-mode rule: the database is open to everyone until the date passes.", "critical")
        # User-owned Firestore/Storage match block that only checks `request.auth != null` without comparing uid
        for m in finditer(r"\bmatch\s+/(?:users|profiles|accounts|orders|messages|private)/\{(\w+)\}[^{]{0,80}\{", clean):
            uid_var = m.group(1)
            block = clean[m.end():m.end() + 400]
            am = re.search(r"\ballow\s+([\w,\s]*?(?:write|create|update|delete)[\w,\s]*?):\s*if\s+request\.auth\s*!=\s*null\s*;", block)
            if am and f"request.auth.uid == {uid_var}" not in block and f"{uid_var} == request.auth.uid" not in block:
                self.add(sf, sf.line_at(m.end() + am.start()), "AUTH007",
                         f"Firebase rule allows any signed-in user to modify /{m.group(0).split('/')[1]}/{{{uid_var}}} without checking request.auth.uid == {uid_var}.",
                         "high")

    # ---------------------------------------------------------- supabase
    def supabase_sql(self) -> None:
        sql_files = self.p.of_kind("sql")
        if not sql_files:
            return
        joined = "\n".join(f.text or "" for f in sql_files)
        uses_supabase = self.any_code(SUPABASE) or any("supabase" in f.rel for f in sql_files) \
            or re.search(r"auth\.uid\(\)|auth\.users", joined)
        if not uses_supabase:
            return

        def norm(name: str) -> str:
            name = name.replace('"', "").lower()
            return name if "." in name else "public." + name

        created: Dict[str, tuple] = {}
        columns: Dict[str, str] = {}  # table -> its CREATE TABLE column list
        enable = r"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)\s+enable\s+row\s+level\s+security"
        # RLS can also be switched on by a setup script that runs the SQL (scripts/implement-rls-security.js)
        rls = {norm(name) for name in self.code_matches(re.compile(enable))}
        for sf in sql_files:
            text = sf.text or ""
            clean = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
            for m in finditer(r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)", clean):
                created.setdefault(norm(m.group(1)), (sf, sf.line_at(m.start())))
                end = clean.find(";", m.end())
                columns[norm(m.group(1))] = clean[m.end():end if end > 0 else m.end() + 4000]
            for m in finditer(r"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)\s+(enable|disable|force)\s+row\s+level\s+security", clean):
                if m.group(2).lower() == "disable":
                    self.add(sf, sf.line_at(m.start()), "AUTH005", f"Row Level Security is disabled on {norm(m.group(1))}.")
                else:
                    rls.add(norm(m.group(1)))
            for m in finditer(r"(?is)\bcreate\s+policy\s+(?:\"[^\"]*\"|\w+)\s+on\s+((?:\"?\w+\"?\.)?\"?\w+\"?)(.*?);", clean):
                body = m.group(2)
                cmd = re.search(r"(?i)\bfor\s+(all|select|insert|update|delete)\b", body)
                cmd_name = cmd.group(1).lower() if cmd else "all"
                only_service = re.search(r"(?i)\bto\s+service_role\b(?!\s*,)", body)  # service_role bypasses RLS anyway
                if cmd_name != "select" and not only_service and re.search(r"(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)", body):
                    self.add(sf, sf.line_at(m.start()), "AUTH006", f"Policy on {norm(m.group(1))} allows {cmd_name.upper()} for every row (true).")
                elif cmd_name in ("select", "all") and not only_service and re.search(r"(?i)\busing\s*\(\s*true\s*\)", body):
                    # a public catalogue may be readable by everyone; personal or secret columns may not
                    private = [c.group(1) or c.group(2) for c in SENSITIVE_COLUMN.finditer(columns.get(norm(m.group(1)), ""))]
                    if private:
                        who = "anyone" if re.search(r"(?i)\bto\s+(?:anon|public)\b", body) or not re.search(r"(?i)\bto\s+\w", body) \
                            else "every signed-in user"
                        self.add(sf, sf.line_at(m.start()), "AUTH006",
                                 f"Policy on {norm(m.group(1))} lets {who} read every row, including "
                                 f"{', '.join(sorted({c.lower() for c in private})[:4])}.")
        for table, (sf, line) in created.items():
            if table.startswith("public.") and table not in rls:
                self.add(sf, line, "AUTH005", f"Table {table} is created without enabling Row Level Security.")

    # --------------------------------------------------------------- mcp
    def mcp(self, sf: SourceFile) -> None:
        try:
            data = loads_json(sf.text or "")
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        nested = data.get("mcp")
        servers = data.get("mcpServers") or data.get("servers") or (nested.get("servers") if isinstance(nested, dict) else None)
        if not isinstance(servers, dict):
            return
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            raw_args = cfg.get("args")
            args = [str(a) for a in raw_args if isinstance(a, (str, int))] if isinstance(raw_args, list) else []
            self._mcp_exposure(sf, str(name), cfg, args)
            if mcpscan.config_server(sf, str(name), cmd, args, self.add):
                continue  # a git ref or URL source: MCP002, not DEP007
            if cmd.rsplit("/", 1)[-1] not in ("npx", "bunx", "pnpx", "uvx", "pipx", "dlx") and not (cmd in ("pnpm", "yarn") and "dlx" in args):
                continue
            pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx", "run")]
            if not pkgs:
                continue
            pkg = pkgs[0]
            if cmd.endswith(("uvx", "pipx")):
                pinned = re.search(r"==|@\d", pkg)
            else:
                pinned = re.search(r"^(?:@[^/]+/)?[^@]+@\d", pkg)
            if not pinned:
                line = next((i for i, ln in enumerate(sf.lines, 1) if f'"{pkg}"' in ln), 1)
                self.add(sf, line, "DEP007", f"MCP server `{name}` runs `{pkg}` without a pinned version.")

    def _mcp_exposure(self, sf: SourceFile, name: str, cfg: dict, args: List[str]) -> None:
        """Whole-disk filesystem servers, plain-HTTP remote servers and secrets written into the config."""
        def line_of(text: str) -> int:
            return next((i for i, ln in enumerate(sf.lines, 1) if text in ln), 1)

        if any("server-filesystem" in a or "mcp-server-filesystem" in a for a in args):
            for a in args:
                if re.fullmatch(r"/|~/?|\$HOME/?|%USERPROFILE%\\?|[A-Za-z]:[\\/]?|/(?:Users|home|root)/?", a.strip()):
                    self.add(sf, line_of(f'"{a}"'), "LLM013", f"MCP server `{name}` gives the agent the whole file system (`{a}`).", "high")
        url = cfg.get("url") or cfg.get("serverUrl")
        if isinstance(url, str) and url.startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1|\[::1\])(?::|/|$)", url):
            self.add(sf, line_of(url), "LLM013", f"MCP server `{name}` is reached over plain HTTP; its traffic and tokens can be intercepted.", "medium")
        for section in ("env", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                if not isinstance(value, str) or len(value) < 8 or H.PLACEHOLDER.search(value):
                    continue
                if H.SECRET_NAME.search(str(key)) or str(key).lower() == "authorization":
                    self.add(sf, line_of(value), "LLM014", f"MCP server `{name}` has `{key}` written into the config file.")

    def package_json(self, sf: SourceFile) -> None:
        try:
            data = loads_json(sf.text or "")
        except ValueError:
            return
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return
        for key in ("preinstall", "install", "postinstall", "prepare"):
            val = str(scripts.get(key, ""))
            if supplychain.downloads_and_runs(val):
                line = next((i for i, ln in enumerate(sf.lines, 1) if f'"{key}"' in ln), 1)
                self.add(sf, line, "DEP006", f"`{key}` script downloads and executes remote code.")

    # ---------------------------------------------------------- env files
    def env_files(self) -> None:
        for rel in sorted(f.rel for f in self.p.files
                          if ENV_FILE_RE.search(f.rel) and not ENV_EXAMPLE_RE.search(f.rel) and not re.search(r"\.erb$|\.demo$", f.rel, re.I)):
            if self.p.is_git:
                if rel in self.p.tracked and self._has_secret_value(rel):
                    self.add(rel, 0, "SEC006", f"{rel} is tracked by git and contains secret values.")
                elif rel in self.p.untracked:
                    self.add(rel, 0, "SEC007", f"{rel} is not covered by .gitignore.")
            else:  # outside a repository, discovery already left out the files .gitignore covers
                self.add(rel, 0, "SEC007", f"{rel} is not covered by .gitignore.")

    def _has_secret_value(self, rel: str) -> bool:
        """Committed .env templates with empty or placeholder values are fine; real values are not."""
        sf = self.p.get(rel)
        for line in (sf.text if sf and sf.text else "").splitlines():
            m = re.match(r"\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*(.*)", line)
            if not m:
                continue
            value = m.group(2).split(" #")[0].strip().strip("'\"")
            if _is_public_env_entry(m.group(1), value):
                continue
            if value and not H.PLACEHOLDER.search(value) and (H.SECRET_NAME.search(m.group(1)) or H.looks_random(value)):
                if value.lower() not in ("true", "false", "localhost", "postgres", "password", "admin", "root"):
                    return True
        return False

    def lockfiles(self) -> None:
        for f in self.p.files:
            name = f.rel.rsplit("/", 1)[-1]
            d = f.path.parent
            if name == "package.json" and not f.is_test:
                try:
                    data = loads_json(f.text or "")
                except ValueError:
                    continue
                deps = data.get("dependencies") if isinstance(data, dict) else None
                # a published library (it lists the files it ships and is not private) leaves the lockfile out on purpose
                library = isinstance(data, dict) and not data.get("private") and isinstance(data.get("files"), list)
                if isinstance(deps, dict) and deps and not library and not any(probe(d / lk, "exists") for lk in LOCKS):
                    if not any(probe(p / lk, "exists") for p in d.parents for lk in LOCKS if self.p.root in (p, *p.parents)):
                        self.add(f, 1, "DEP005", "package.json has dependencies but no lockfile is committed.")
            elif re.fullmatch(r"requirements[\w.-]*\.txt", name) and not f.is_test and not re.search(r"(?:^|/)docs?/", f.rel):
                reqs = [ln.strip() for ln in f.lines if ln.strip() and not ln.strip().startswith(("#", "-"))]
                unpinned = [r for r in reqs if "==" not in r and "@" not in r]
                if reqs and len(unpinned) * 2 > len(reqs) and not any(probe(d / lk, "exists") for lk in PY_LOCKS):
                    self.add(f, 1, "DEP005", f"{len(unpinned)} of {len(reqs)} requirements are not pinned to an exact version.")

    def supply_chain(self) -> None:
        supplychain.SupplyChain(self.p, self.add).run()

    def tests_and_ci(self) -> None:
        sources = [f for f in self.p.files if f.kind in ("py", "js") and not f.is_test and not re.search(r"\.config\.[cm]?[jt]s$|(?:^|/)(?:setup|conftest|manage)\.py$", f.rel)]
        if len(sources) < 3:
            return
        # tests in any language count: Go `_test.go`, Java/Kotlin under src/test, Rust, C#, PHP (conveyor, piggymetrics)
        has_tests = any(f.is_test and (f.kind in ("py", "js") or f.rel.endswith(TEST_SOURCE_EXTS)) and not re.search(r"(?:^|/)(?:fixtures?|mocks?|__mocks__|testdata)/", f.rel) for f in self.p.files) \
            or any(TEST_CONFIG.search(f.rel) for f in self.p.files)
        has_ci = any(CI_FILES.match(f.rel) for f in self.p.files)
        if not has_tests or not has_ci:
            git_root = _git_root(self.p.root)
            if git_root is not None:
                if not has_tests:
                    has_tests = _repo_has_tests(git_root)
                if not has_ci:
                    has_ci = _repo_has_ci(git_root)
        anchor = self.p.anchor()
        if not has_tests:
            self.add(anchor, 1, "QA001", f"No test files found for {len(sources)} source files.")
        if not has_ci:
            self.add(anchor, 1, "QA002", "No CI configuration found.")

    def _behind_next_middleware(self, r: Route) -> bool:
        """The app's own Next.js middleware covers this route's path, checks the session and turns callers away,
        whatever the path."""
        if r.framework not in ("next-app", "next-pages"):
            return False
        for f in self.p.files:
            m = None if f.is_test or not f.text else re.fullmatch(r"(.*?)(?:src/)?(?:middleware|proxy)\.[cm]?[jt]sx?", f.rel)
            if m and r.file.startswith(m.group(1)) and r.file[len(m.group(1)):].startswith(("app/", "pages/", "src/")) \
                    and NEXT_DENY.search(f.text or "") and not NEXT_BY_PATH.search(f.text or ""):
                matchers = routematrix.next_middleware(self.p, f)
                if matchers and routematrix.middleware_covers(matchers, r.path):
                    return True
        return False

    def _nextjs_middleware_matcher(self) -> None:
        unauth_api = [r for r in self.routes if r.path.startswith("/api") and not r.has_auth and not H.PUBLIC_PATH.search(r.path)]
        if not unauth_api:
            return
        mw_auth = re.compile(
            r"\b(?:clerkMiddleware|authMiddleware|withAuth|getToken|getSession|getUser|createMiddlewareClient)\b"
            r"|export\s+\{[^}]*\bauth\b|\bauth\s+as\s+middleware\b|\bexport\s+default\s+auth\s*\("
        )
        for f in self.p.files:
            if f.kind != "js" or f.is_test or f.text is None:
                continue
            if not re.search(r"(?:^|/)(?:src/)?middleware\.[jt]sx?$", f.rel):
                continue
            code = self._piece(f)
            if not (H.AUTH_EVIDENCE.search(code) or mw_auth.search(code)):
                continue
            mm = re.search(r"\bmatcher\s*:\s*(\[[^\]\n]{1,300}\]|['\"`][^'\"`\n]{1,200}['\"`])", code)
            if not mm:
                continue
            spec = mm.group(1)
            excludes_api = bool(re.search(r"\(\?!api\b|\(\?!\.\*api\b|\(\?![^)\n]*\|api\b", spec))
            if not excludes_api:
                strings = re.findall(r"""['"`]([^'"`\n]+)['"`]""", spec)
                if strings and all(not s.startswith("/api") and "(?!" not in s and ".*" not in s for s in strings):
                    excludes_api = True
            if excludes_api:
                sample = unauth_api[0].path
                self.add(f, f.line_at(mm.start()), "AUTH018",
                         f"Next.js middleware enforces auth, but matcher excludes API routes while `{sample}` has no inline auth.")

    def express_headers(self) -> None:
        deps = self.p.all_js_deps()
        if "express" not in deps or "helmet" in deps or "lusca" in deps:  # lusca sets the same headers (xframe, hsts, ...)
            return
        for f in self.p.files:
            if f.kind == "js" and not f.is_test and f.text:
                m = re.search(r"\bexpress\s*\(\s*\)", f.text)
                if m:
                    self.add(f, f.line_at(m.start()), "CFG008", "Express app created without helmet().")
                    return

    def _run_api_module(self, name: str, fn: Callable[[Callable[..., None]], None]) -> None:
        emitted = 0

        def _counting_add(sf_or_rel, line: int, rule: str, msg: str, sev: str = "", evidence: Optional[dict] = None) -> None:
            nonlocal emitted
            emitted += 1
            self.add(sf_or_rel, line, rule, msg, sev, evidence)

        skip0 = len(GUARD.skipped)
        err0 = len(GUARD.internal_errors)
        fn(_counting_add)
        skipped = len(GUARD.skipped) - skip0
        errors = len(GUARD.internal_errors) - err0
        status = "failed" if errors else ("partial" if skipped else "executed")
        self.analyzer_ledger.append({
            "analyzer": name,
            "status": status,
            "files_considered": len(self.code_files),
            "routes_considered": len(self.routes),
            "findings": emitted,
            "skipped": skipped,
            "errors": errors,
        })

    # -------------------------------------------------------------- routes
    def api_checks(self) -> None:
        csrf = self.any_code(apiscan.CSRF_EVIDENCE)
        checks = [
            (apiscan, lambda add: apiscan.run(self.p, self.routes, csrf, add)),
            (agentscan, lambda add: agentscan.run(self.p, self.routes, add)),
            (mcpscan, lambda add: mcpscan.run(self.p, add)),
            (memoryscan, lambda add: memoryscan.run(self.p, self.routes, add)),
            (promptscan, lambda add: promptscan.run(self.p, self.routes, add)),
            (accessscan, lambda add: accessscan.run(self.p, self.routes, add)),
            (opsscan, lambda add: opsscan.run(self.p, add)),
            (storagescan, lambda add: storagescan.run(self.p, add)),
            (slopscan, lambda add: slopscan.run(self.p, add)),
            (reviewgaps, lambda add: reviewgaps.run(self.p, self.routes, add)),
            (logicscan, lambda add: logicscan.run(self.p, self.routes, add)),
            (ctlscan, lambda add: ctlscan.run(self.p, add)),
            (trustscan, lambda add: trustscan.run(self.p, self.routes, add)),
            (voicescan, lambda add: voicescan.run(self.p, self.routes, add)),
            (authflow, lambda add: authflow.run(self.p, self.routes, add)),
            (statescan, lambda add: statescan.run(self.p, add)),
            (cryptoscan, lambda add: cryptoscan.run(self.p, add)),
            (racescan, lambda add: racescan.run(self.p, add)),
        ]
        for module, check in checks:
            if self.parts == "all" or (module in SPLIT_OFF) == (self.parts == "api"):
                self._run_api_module(module.__name__.rsplit(".", 1)[-1], check)

    def _check_param_idor(self, r: Route, path: str, is_admin: bool) -> bool:
        if _SCIM_PATH_RE.search(path):
            return False
        id_params = [p for p in r.params if re.search(r"(?i)id$|^pk$|^slug$", p)]
        handler = r.body.split("\n", 1)[-1]
        if id_params and any(re.search(r"\b" + re.escape(p) + r"\b", handler) for p in id_params) \
                and not H.OWNERSHIP_EVIDENCE.search(strip_params(r)) and not H.ADMIN_ROLE_EVIDENCE.search(r.body):
            self.add(r.file, r.line, "AUTH003", f"{'/'.join(r.methods)} {path} changes a record by id without checking that it belongs to the caller.")
            return True
        return False

    def _check_body_and_obj_idor(self, r: Route, path: str, is_admin: bool, idor: bool) -> bool:
        if not r.has_auth or _SCIM_PATH_RE.search(path):
            return idor
        fetched = BODY_ID_FETCH.search(r.body)
        if (fetched and r.mutating and re.search(r"\.\s*(?:save|update|destroy|set)\s*\(", r.body)
                and not BODY_ID_OWNER.search(r.body) and not H.ADMIN_ROLE_EVIDENCE.search(r.body)):
            idor = True
            self.add(r.file, r.line, "AUTH003", f"{'/'.join(r.methods)} {path} updates the {fetched.group(1)} whose id "
                                                "the request body names, so a user can change another user's record.")
        obj = unscoped_object(r) if not idor and not is_admin else None
        if obj and not H.OWNERSHIP_EVIDENCE.search(strip_params(r)) and not H.ADMIN_ROLE_EVIDENCE.search(r.body):
            self.add(r.file, r.line, "AUTH003", f"{'/'.join(r.methods)} {path} loads a {obj} by an id from the request "
                                                "without checking that it belongs to the caller (no user, owner or tenant "
                                                "condition), so any signed-in user can reach anyone's.")
        return idor

    _PURE_REDIRECT_DB_RE = re.compile(
        r"(?i)(?:\b(?:select|find\w*|where|all|query|fetch\w*)\s*\(|\bDB::|::(?:find|where|all|get|first)\s*\()"
    )

    @classmethod
    def _is_pure_redirect_route(cls, r: Route, writes: bool) -> bool:
        return (
            not writes
            and r.methods == ["GET"]
            and bool(re.search(r"\bredirect\s*\(", r.body))
            and not cls._PURE_REDIRECT_DB_RE.search(r.body)
        )

    def route_checks(self) -> None:
        rate_limited = self.any_code(H.RATE_LIMIT_EVIDENCE)
        roles = self.any_code(H.ANY_ROLE)  # no roles anywhere: every signed-in user is the admin
        reads_body: Optional[Route] = None
        for r in self.routes:
            path = r.path
            idor = False
            public = bool(H.PUBLIC_PATH.search(path) or (
                r.framework in ("trpc", "graphql", "grpc")
                and H.PUBLIC_PATH.search(re.sub(r"([a-z])([A-Z])", r"\1-\2", path))
            ) or LOGOUT_CONTROLLER.search(r.body) or _SETUP_CONTROLLER_RE.search(r.body) or _is_rails_public_registration(r)) or H.CUSTOM.is_public(path)
            # PUT/PATCH/DELETE change state by definition; POST and catch-all handlers are often reads, so they
            # need evidence of a write (or a paid model call) before we call them state-changing.
            semantic = any(m in ("PUT", "PATCH", "DELETE") for m in r.methods) and r.framework not in ("next-server-action",)
            poly_writes = r.lang not in ("py", "js") and bool(re.search(
                r"(?i)\.\s*(?:updates|exec|persist|merge|deleteById|ExecuteSqlRaw|SaveChangesAsync|execute)\s*\(|::(?:create|destroy)\s*\("
                # PHP: Doctrine's ->persist() / ->remove() / ->flush(), Eloquent's ->save() / ->delete() / ->update()
                r"|->\s*(?:persist|remove|flush|save|delete|update|create|insert|forceDelete|sync|attach|detach)\s*\(",
                r.body)) or (r.lang == "ruby" and bool(re.search(  # ActiveRecord calls without parentheses: `@post.save`
                    r"\.\s*(?:save|destroy|delete|update|create|update_columns?|update_all|delete_all|destroy_all|"
                    r"insert_all|upsert_all|increment|decrement|toggle|touch)!?(?![\w?=])", r.body)))
            writes = semantic or r.effects.get("interproc_db_write") == "yes" or bool(H.MUTATION_EVIDENCE.search(r.body)) or poly_writes \
                or (bool(HAS_UPLOAD.search(r.body)) and bool(FILE_WRITE.search(r.body)))
            mutating = r.mutating and (writes or r.calls_llm)
            is_admin = bool(re.search(r"(?i)(?:^|/)admin(?:/|$|[-_])", path) or re.search(r"(?i)(?:^|/)admin(?:/|\.|$)", r.file))
            # a provider's event handled by type (`event.type === "checkout.session.completed"`) is a webhook
            # receiver whatever its path is called (/api/stripe, /api/payments/notify)
            if H.WEBHOOK_PATH.search(path) or (r.mutating and PROVIDER_EVENT.search(r.body)):
                # an API key or login check on the route (alerta's @permission('write:webhooks')) replaces a signature
                if not H.WEBHOOK_VERIFY.search(r.body) and not r.has_auth:
                    self.add(r.file, r.line, "AUTH004", f"Webhook {path} does not verify the sender's signature.")
            elif is_admin and not H.ADMIN_ROLE_EVIDENCE.search(r.body) and (roles or not r.has_auth) and not self._is_pure_redirect_route(r, writes):
                msg = "has no authentication or role check" if not r.has_auth else "checks login but not the admin role"
                self.add(r.file, r.line, "AUTH002", f"{'/'.join(r.methods)} {path} {msg}.")
            elif (mutating and not r.has_auth and not public and not r.framework.endswith("-unsecured")  # JAVA001/CSHARP001
                  and not H.WEBHOOK_VERIFY.search(r.body) and not self._behind_next_middleware(r)):  # a signed webhook receiver (`x-hub-signature-256`)
                what = "has no authentication check" if writes else "calls a paid AI API without an authentication check"
                self.add(r.file, r.line, "AUTH001", f"{'/'.join(r.methods)} {path} {what}.")
            elif mutating and r.has_auth and r.params and r.methods != ["POST"]:
                idor = self._check_param_idor(r, path, is_admin)
            idor = self._check_body_and_obj_idor(r, path, is_admin, idor)
            read = READ_BY_ID.search(r.body)
            if (read and not mutating and not r.has_auth and not public and any(m in ("GET", "ALL") for m in r.methods)
                    and ID_FROM_REQUEST.search(r.body)):
                model = read.group(1)
                self.add(r.file, r.line, "AUTH003", f"GET {path} reads a {model} record by an id from the request with no "
                                                    "authentication or ownership check, so anyone can read anyone's.")
            if r.calls_llm and not rate_limited:
                self.add(r.file, r.line, "LLM004", f"{path} calls a model and the project has no rate limiting.",
                         "medium" if r.has_auth else "high")
            if H.LOGIN_PATH.search(path) and r.mutating and not rate_limited and not H.WEBHOOK_PATH.search(path) \
                    and (H.CREDENTIAL_PATH.search("/" + path.rstrip("/").rsplit("/", 1)[-1]) or H.CREDENTIAL_INPUT.search(r.body)) \
                    and not H.TOKEN_RESET.search(path + "\n" + r.body) \
                    and not _is_protected_token_exchange(r.body) \
                    and not H.ADMIN_ROLE_EVIDENCE.search(r.body):
                self.add(r.file, r.line, "AUTH010", f"{path} has no rate limiting.")
            if r.reads_body and r.lang in ("py", "js") and reads_body is None:
                reads_body = r
        self._nextjs_middleware_matcher()
        if reads_body is not None:
            from .files import has

            server_validation = any(
                has(f, H.SERVER_VALIDATION_EVIDENCE) for f in self.p.files
                if (f.kind in ("py", "js") or f.rel.endswith((".go", ".java", ".kt"))) and not f.is_client and not f.is_test)
            if not server_validation:
                client = next((f.rel for f in self.p.files if f.is_client and has(f, H.CLIENT_VALIDATION)), None)
                extra = f" Validation exists only in browser code ({client})." if client else ""
                self.add(reads_body.file, reads_body.line, "BE018", "Request bodies are read without a server-side validation library." + extra)
