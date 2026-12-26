"""Data and database checks: N+1 queries, over-fetched records, destructive migrations, money stored as floats,
world-readable private tables, naive timestamps, undocumented env vars, per-request DB clients, SQLite on
serverless hosts and multi-write handlers without a transaction."""
from __future__ import annotations

import ast
import re
from typing import Callable, Dict, List, Set

from .files import Project, SourceFile, py_tree, walk
from .guard import GUARD, finditer
from .lexer import match_close
from .model import Finding, Route

Emit = Callable[[Finding], None]

PY_QUERY_SUFFIXES = (
    ".objects.get", ".objects.filter", ".objects.create", ".objects.get_or_create", ".objects.update_or_create",
    ".objects.exclude", ".objects.count", "session.query", "session.get", "session.execute", ".query.get", ".query.filter",
    ".query.filter_by", "cursor.execute", ".find_one", ".find_one_and_update", ".insert_one", ".update_one",
    "supabase.table", ".table", "conn.execute", "connection.execute", "db.execute",
)
JS_QUERY = re.compile(
    r"\bawait\s+(?:[\w$.]+\.)?(?:prisma|db|tx|client|knex|sql|supabase|pool|connection|conn|mongoose|models?)\b[\w$.]*"
    r"(?:\.(?:find\w*|create\w*|update\w*|delete\w*|upsert|count|aggregate|query|execute|select|insert|from|rpc)\s*\()"
    r"|\bawait\s+[A-Z]\w*\.(?:find\w*|create|update\w*|delete\w*|count\w*|aggregate)\s*\("
)
JS_LOOP = re.compile(r"\bfor\s*(?:await\s*)?\(|\bwhile\s*\(|\.\s*(?:forEach|map|flatMap)\s*\(\s*async\b")
JS_WRITE = re.compile(
    r"\bawait\s+[\w$.]*?(?:\.(?:create|createMany|update|updateMany|upsert|delete|deleteMany|insert|insertOne|insertMany|"
    r"updateOne|deleteOne|save|destroy|increment|decrement)\s*\()"
)
SENSITIVE_MODEL = re.compile(r"(?i)^(?:user|users|account|accounts|customer|customers|member|members|admin|admins|profile|profiles)$")
MONEY = r"(?:price|amount|balance|cost|total|fee|fees|salary|subtotal|tax|discount|credit|credits|revenue|payout|refund|wage)\w*"
SENSITIVE_TABLE = re.compile(
    r"(?i)(?:^|\.)(?:users?|profiles?|customers?|orders?|payments?|messages?|api_keys?|secrets?|documents?|invoices?|"
    r"subscriptions?|accounts?|transactions?|notes?|chats?|conversations?|addresses|private\w*)$"
)
API_CLIENTS = re.compile(
    r"(?i)^(?:openai|anthropic|groq|mistral|cohere|replicate|together|stripe|resend|twilio|sgMail|sendgrid|mailgun|"
    r"postmark|slack|octokit|github|cloudinary|s3|s3Client|pusher|ably|clerk|clerkClient|posthog|analytics|sentry)$")
OTHER_DIALECT = re.compile(r"(?i)mysql|maria|sqlite|(?:^|[/_.-])h2(?:[/_.-]|$)|mssql|sqlserver|oracle")
OTHER_DIALECT_SQL = re.compile(r"(?i)\bengine\s*=|\bauto_increment\b|\bautoincrement\b|\bpragma\b|`\w+`|\bidentity\s*\(\s*1")
PG_PATH = re.compile(r"(?i)postgres|(?:^|[/_.-])pg(?:[/_.-]|$)|supabase")
PG_SQL = re.compile(r"(?i)\b(?:big)?serial\b|\btimestamptz\b|\bjsonb\b|::\s*\w|gen_random_uuid|uuid_generate|plpgsql"
                    r"|\bcreate\s+extension\b|generated\s+(?:always|by\s+default)\s+as\s+identity")
PG_DEPS = re.compile(r"""(?i)["'](?:pg|postgres|@neondatabase/serverless|@vercel/postgres|@supabase/supabase-js)["']\s*:"""
                     r"""|\bpsycopg|\basyncpg\b|postgresql://|\bprovider\s*=\s*"postgresql"|jackc/pgx|lib/pq\b"""
                     r"|\bimage:\s*['\"]?postgres|[\"']postgres(?:ql)?[\"']|\bpostgresql\b")  # Cargo features, Maven/Gradle
MANIFESTS = ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "Gemfile", "composer.json",
             "pom.xml", "build.gradle", "build.gradle.kts", "schema.prisma", "docker-compose.yml", "docker-compose.yaml")
NAIVE_COLUMN = re.compile(r"(?i)\b(\w+_at|created|updated|deleted|timestamp)\s+timestamp(?:\s+without\s+time\s+zone)?\b(?!\s+with\s+time\s+zone)(?!tz)")
PLATFORM_ENV = re.compile(
    r"^(?:NODE_ENV|PORT|HOST|HOSTNAME|HOME|PATH|PWD|USER|SHELL|LANG|TZ|CI|DEBUG|VERCEL\w*|NETLIFY\w*|RENDER\w*|RAILWAY\w*|"
    r"FLY_\w+|HEROKU\w*|GITHUB_\w+|RUNNER_\w+|NEXT_RUNTIME|NEXT_PHASE|PYTHON\w*|VIRTUAL_ENV|AWS_REGION|AWS_LAMBDA_\w+|"
    r"AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_DEFAULT_REGION|AWS_PROFILE|"
    r"AWS_EXECUTION_ENV|LAMBDA_TASK_ROOT|K_SERVICE|K_REVISION|GOOGLE_CLOUD_PROJECT|WEBSITE_\w+|DENO_\w+|SUPABASE_URL|"
    r"SUPABASE_ANON_KEY|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_DB_URL|DYNO|TERM|MODE|BASE_URL|DEV|PROD|SSR|npm_\w+|"
    r"KUBERNETES_\w+|POD_\w+|OTEL_\w+|LOG_LEVEL|APP_ENV|FLASK_ENV|DJANGO_SETTINGS_MODULE|RAILS_ENV|RUST_LOG|"
    r"HTTP_PROXY|HTTPS_PROXY|NO_PROXY|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|TMPDIR|TEMP|TMP|XDG_\w+|USERPROFILE|"
    r"APPDATA|LOCALAPPDATA|NO_COLOR|FORCE_COLOR|EDITOR|PAGER|PYTEST_\w+|JEST_\w+|VITEST_\w+|PLAYWRIGHT_\w+|"
    r"DOCKER_\w+|COMPOSE_\w+|BUILD_ID|GIT_SHA|GIT_COMMIT|COMMIT_SHA)$"
)
SEED_OR_CMD_PATH = re.compile(r"(?i)(?:^|/)(?:fixtures?|seeds?|factories|management/commands|console/commands|migrations?|demos?|samples?)(?:/|$)")
RETRY_TARGET_RE = re.compile(r"(?i)^(?:attempt|retry|retries|_retry|_attempt)$")
BATCH_NAME_RE = re.compile(r"(?i)^(?:chunks|batches)$")
JS_NON_N1_LOOP_RE = re.compile(r"(?i)\b(?:attempt|retry|retries|maxRetries|maxAttempts|chunks?|batches?)\b")


def _js_loop_body_span(bare: str, m: "re.Match[str]") -> tuple[int, int]:
    open_paren = bare.find("(", m.start())
    if m.group(0).startswith(("for", "while")):
        close = match_close(bare, open_paren)
        brace = bare.find("{", close)
        if close < 0 or brace < 0 or bare[close + 1:brace].strip():
            return (-1, -1)
        head = bare[open_paren:close + 1]
        if re.search(r"\bof\s*\[\s*[^\]]*\]", head) or JS_NON_N1_LOOP_RE.search(head):
            return (-1, -1)
        return (brace, match_close(bare, brace))
    prefix = bare[max(0, m.start() - 160):m.start()].rstrip()
    if prefix.endswith("]"):
        return (-1, -1)
    return (open_paren, match_close(bare, open_paren))


def _is_py_non_n1_loop(node: ast.AST, small_const_seqs: Set[str], dotted_fn) -> bool:
    """True when a Python loop iterates a literal/small const seq, chunk/batch, or retry counter."""
    it = getattr(node, "iter", None)
    if it is None or isinstance(it, (ast.Tuple, ast.List, ast.Set, ast.Constant)):
        return True
    if isinstance(it, ast.Name) and (it.id in small_const_seqs or BATCH_NAME_RE.match(it.id)):
        return True
    target = getattr(node, "target", None)
    if isinstance(target, ast.Name) and RETRY_TARGET_RE.match(target.id):
        return True
    if isinstance(it, ast.Call):
        fn_d = dotted_fn(it.func)
        if fn_d == "range" and len(it.args) == 3:
            return True
        if fn_d.endswith(("batched", "chunked", "chunk", "chunks")):
            return True
        if fn_d == "range" and len(it.args) == 1 and isinstance(it.args[0], ast.Constant) \
                and isinstance(it.args[0].value, int) and it.args[0].value <= 5 \
                and any(isinstance(s, ast.Try) for s in getattr(node, "body", ())):
            return True
    return False


# Switches and test toggles: optional by nature, so a missing entry cannot break a deploy.
OPTIONAL_FLAG = re.compile(
    r"^(?:IS|ENABLE|DISABLE|USE|SKIP|NO|ALLOW|FORCE|CI|ANALYZE|VERBOSE|LOG|TRACE|PROFILE|DRY_RUN)(?:_|$)|"
    r"_(?:ENABLED|DISABLED|DEBUG|VERBOSE|TEST|TESTS|SMOKE_TEST|FLAG|MODE)$|^(?:ANALYZE|DEBUG|VERBOSE|TESTING|CI)$")


def _example_env_files(project: Project) -> List[SourceFile]:
    return [f for f in project.files if re.search(r"(?:^|/)\.env\.(?:example|sample|template|dist|defaults?)$", f.rel)
            or re.search(r"(?:^|/)\.env\.[\w.-]+\.(?:example|sample|template)$", f.rel) or f.rel.endswith("env.example")]


class DataScanner:
    def __init__(self, project: Project, emit: Emit, routes: List[Route]):
        self.p = project
        self.emit = emit
        self.routes = routes

    def add(self, sf: SourceFile, rule: str, line: int, msg: str, sev: str = "") -> None:
        self.emit(Finding(rule, sf.rel, line, msg, sev, sf.line(line).strip()[:200]))

    @property
    def postgres_project(self) -> bool:
        """A manifest or compose file names Postgres: an unmarked .sql file is then Postgres too."""
        if not hasattr(self, "_pg"):
            self._pg = any(PG_DEPS.search(f.text or "") for f in self.p.files if f.rel.rsplit("/", 1)[-1] in MANIFESTS)
        return self._pg

    def run(self) -> None:
        self.serverless_config = self._serverless_config()
        serverless = self.serverless_config
        for sf in self.p.files:
            if sf.text is None or sf.is_test:
                continue
            if sf.kind == "py":
                GUARD.run(sf.rel, "data checks", self._python, sf, serverless)
            elif sf.kind == "js":
                GUARD.run(sf.rel, "data checks", self._javascript, sf, self._js_serverless(sf))
            elif sf.kind == "sql":
                GUARD.run(sf.rel, "data checks", self._sql, sf)
            elif sf.rel.endswith(".prisma"):  # schema.prisma or a multi-file schema folder
                GUARD.run(sf.rel, "data checks", self._prisma, sf)
        GUARD.run("<project>", "env var documentation", self._env_parity)
        GUARD.run("<project>", "transactions", self._transactions)

    def _serverless_config(self) -> bool:
        names = {f.rel.rsplit("/", 1)[-1] for f in self.p.files}
        return bool(names & {"vercel.json", "netlify.toml", "serverless.yml", "serverless.yaml", "wrangler.toml", "template.yaml"})

    def _js_serverless(self, sf: SourceFile) -> bool:
        """Next.js, Netlify, Vercel and Cloudflare apps run their server code on throw-away instances."""
        return self.serverless_config or bool(self.p.js_deps(sf.rel) & {"next", "@netlify/functions", "@vercel/node", "@cloudflare/workers-types"})

    # ------------------------------------------------------------- python
    def _python(self, sf: SourceFile, serverless: bool) -> None:
        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError, RecursionError):
            return
        from .pyscan import dotted

        parents_memo: List[Dict[int, ast.AST]] = []

        def parents() -> Dict[int, ast.AST]:  # built on first use: only datetime.now() checks need it
            if not parents_memo:
                parents_memo.append({id(child): parent for parent in walk(tree) for child in ast.iter_child_nodes(parent)})
            return parents_memo[0]

        # `import datetime as dt`, `from datetime import datetime as DT`: resolve the first name of a call.
        # Module-level imports only (also inside if/try/with), so huge files are not walked once more.
        aliases: Dict[str, str] = {}
        todo: List[ast.AST] = list(tree.body)
        while todo:
            n = todo.pop()
            for field in ("body", "orelse", "finalbody", "handlers"):
                if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    todo.extend(getattr(n, field, None) or [])
            if isinstance(n, ast.Import):
                for a in n.names:
                    aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    aliases[a.asname or a.name] = f"{n.module}.{a.name}"

        def resolve(d: str) -> str:
            head, _, rest = d.partition(".")
            return aliases.get(head, head) + ("." + rest if rest else "")

        # Module-level small constant literal sequences (<= 10 elements) so iterating fixed config tables isn't N+1
        small_const_seqs: Set[str] = set()
        todo_seqs: List[ast.AST] = list(tree.body)
        while todo_seqs:
            st = todo_seqs.pop()
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                    and isinstance(st.value, (ast.Tuple, ast.List, ast.Set)) and len(st.value.elts) <= 10 \
                    and all(isinstance(e, ast.Constant) for e in st.value.elts):
                small_const_seqs.add(st.targets[0].id)

        seed_or_cmd = bool(SEED_OR_CMD_PATH.search(sf.rel))
        for node in walk(tree):
            GUARD.tick()
            if isinstance(node, (ast.For, ast.AsyncFor)) and not sf.is_one_off and not seed_or_cmd \
                    and not _is_py_non_n1_loop(node, small_const_seqs, dotted) \
                    and not any(isinstance(n, ast.Call) and dotted(n.func).endswith("sleep") for n in self._walk_body(node.body)):
                for inner in self._walk_body(node.body):
                    if isinstance(inner, ast.Call):
                        d = dotted(inner.func)
                        if d.endswith(PY_QUERY_SUFFIXES) and not d.endswith((".executemany", "objects.bulk_create")):
                            self.add(sf, "DATA001", inner.lineno, f"Database call `{d.split('.')[-1]}()` runs once per loop iteration.")
                            break
            elif isinstance(node, ast.Call):
                d = dotted(node.func)
                full = resolve(d)
                no_tz = not node.keywords and (not node.args or (len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and node.args[0].value is None))
                if full in ("datetime.utcnow", "datetime.datetime.utcnow") or (
                        full in ("datetime.now", "datetime.datetime.now") and no_tz and self._persisted(node, parents())):
                    self.add(sf, "DATA006", node.lineno, f"`{d}()` returns a naive datetime without a time zone.")
                # match the call itself, not its unparsed text: closing(sqlite3.connect(...)) is one database
                literals = [a.value for a in list(node.args) + [k.value for k in node.keywords] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                if serverless and (full == "sqlite3.connect" or any(s.startswith("sqlite:///") for s in literals)) and not self._memory_db(node):
                    self.add(sf, "DATA009", node.lineno, "SQLite file database on a serverless host; the file is lost between requests.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(re.search(r"\.(?:route|api_route|get|post|put|patch|delete|websocket)\(|\bapi_view\b|\baction\(", ast.unparse(dec)) for dec in node.decorator_list):
                    for inner in self._walk_body(node.body):
                        if isinstance(inner, ast.Call) and dotted(inner.func).endswith(("create_engine", "create_async_engine", "MongoClient", "psycopg2.connect", "psycopg.connect")):
                            self.add(sf, "DATA008", inner.lineno, "A database client or engine is created on every request.")
            if isinstance(node, ast.Assign) or isinstance(node, ast.AnnAssign):
                target = ast.unparse(node.targets[0] if isinstance(node, ast.Assign) else node.target)
                value = node.value
                if value is not None and re.fullmatch(MONEY, target.split(".")[-1], re.I) and isinstance(value, ast.Call) and \
                        re.search(r"\b(?:FloatField|Float|Column\(\s*(?:sa\.|db\.)?Float|mapped_column\(\s*(?:sa\.)?Float)\b", ast.unparse(value)):
                    self.add(sf, "DATA004", node.lineno, f"`{target}` stores money as a floating-point number.")

    @staticmethod
    def _persisted(node: ast.AST, parents: Dict[int, ast.AST]) -> bool:
        """The value is stored, compared or used as a default, so its missing time zone matters."""
        parent = parents.get(id(node))
        if isinstance(parent, (ast.Compare, ast.keyword)):
            return not isinstance(parent, ast.keyword) or parent.arg in ("default", "default_factory", "server_default", "onupdate")
        if isinstance(parent, ast.BinOp):
            parent = parents.get(id(parent))  # now() + timedelta(...) is usually an expiry
        if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.keyword)):
            target = ast.unparse(parent.targets[0]) if isinstance(parent, ast.Assign) else (
                ast.unparse(parent.target) if isinstance(parent, ast.AnnAssign) else str(parent.arg))
            return bool(re.search(r"(?i)(?:_at|expires?\w*|expiry|deadline|timestamp|valid_until|created|updated)$", target))
        return False

    @staticmethod
    def _memory_db(node: ast.Call) -> bool:
        return ":memory:" in ast.unparse(node)

    @staticmethod
    def _walk_body(body):
        todo = list(body)
        while todo:
            n = todo.pop()
            yield n
            for child in ast.iter_child_nodes(n):
                if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    todo.append(child)

    # --------------------------------------------------------- javascript
    def _javascript(self, sf: SourceFile, serverless: bool) -> None:
        v = sf.cache.get("views")
        if v is None:
            return
        code, bare = v.code, v.bare
        reported: Set[int] = set()
        seed_or_cmd = bool(SEED_OR_CMD_PATH.search(sf.rel))
        for m in finditer(JS_LOOP, bare):
            if sf.is_one_off or seed_or_cmd:
                continue
            span = _js_loop_body_span(bare, m)
            if span[1] < 0:
                continue
            if re.search(r"\b(?:setTimeout|sleep)\s*\(", bare[span[0]:span[1]]):
                continue
            q = JS_QUERY.search(code, span[0], span[1])
            if q and sf.line_at(q.start()) not in reported:
                reported.add(sf.line_at(q.start()))
                self.add(sf, "DATA001", sf.line_at(q.start()), "Database call runs once per loop iteration.")
        # a full user record fetched without a field selection and sent to the client
        for m in finditer(r"\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+(?:[\w$.]*\.)?(\w+)\s*\.\s*(findUnique|findFirst|findOne|findById|findByPk)\s*\(", bare):
            name, model = m.group(1), m.group(2)
            if not SENSITIVE_MODEL.match(model):
                continue
            close = match_close(bare, m.end() - 1)
            if close < 0:
                continue  # unbalanced call (malformed code)
            args = code[m.end():close]
            if re.search(r"\bselect\s*:|\bomit\s*:|\.select\s*\(|\battributes\s*:|\bprojection\b|['\"]-\w", args + code[close:close + 60]):
                continue
            tail = code[close:close + 3000]
            pat_name = re.escape(name) + r"\s*[}),;]"
            http_ret = re.search(r"(?:res\s*\.\s*(?:json|send)|(?:Next)?Response\s*\.\s*json)\s*\(?\s*\{?\s*(?:\w+\s*:\s*)?" + pat_name, tail)
            bare_ret = re.search(r"\breturn\s+\(?\s*\{?\s*(?:\w+\s*:\s*)?" + pat_name, tail)
            auth_helper = bool(re.search(r"\bpassport\b|\bdone\s*\(\s*null\s*,", code) and not re.search(r"^\s*['\"]use server['\"]", code[:600], re.M))
            if http_ret or (bare_ret and not auth_helper):
                self.add(sf, "DATA002", sf.line_at(m.start()),
                         f"The whole `{model}` record (including password hashes or tokens) is returned without selecting fields.")
        for m in finditer(r"\bnew\s+PrismaClient\s*\(", bare):
            before = code[max(0, m.start() - 400):m.start()]
            if re.search(r"globalThis|global\.|globalForPrisma", before + code[m.end():m.end() + 200]):
                continue
            if self._inside_function(bare, m.start()):
                self.add(sf, "DATA008", sf.line_at(m.start()), "A PrismaClient is created inside a function; each call opens new connections.")
        if serverless:
            for m in finditer(r"""new\s+(?:Database|sqlite3\.Database)\s*\(\s*['"`](?!:memory:)[^'"`]+['"`]|\brequire\s*\(\s*['"]better-sqlite3['"]\)|from\s+['"]better-sqlite3['"]""", code):
                self.add(sf, "DATA009", sf.line_at(m.start()), "SQLite file database on a serverless host; the file is lost between requests.")
                break

    @staticmethod
    def _inside_function(bare: str, pos: int) -> bool:
        depth = 0
        for k in range(pos, -1, -1):
            ch = bare[k]
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    head = bare[max(0, k - 200):k]
                    return bool(re.search(r"(?:=>|\))\s*$", head.rstrip()) or re.search(r"\bfunction\b[^{]*$", head))
                depth -= 1
        return False

    # ------------------------------------------------------- sql / prisma
    def _sql(self, sf: SourceFile) -> None:
        text = sf.text or ""
        clean = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
        migration = bool(re.search(r"(?i)(?:^|/)(?:migrations?|migrate|db/migrate|alembic|versions)(?:/|$)", sf.rel))
        for m in finditer(r"(?i)\b(drop\s+table|drop\s+column|truncate(?:\s+table)?|alter\s+column\s+\S+\s+(?:set\s+data\s+)?type)\b", clean):
            statement = clean[m.start():m.start() + 2000].split(";", 1)[0]  # bounded window: linear per file
            if m.group(1).lower().startswith("alter") and (
                re.search(r"(?i)\busing\b", statement)
                or re.search(r"(?i)\btype\s+(?:varchar\s*\(\s*\d+\s*\)|character\s+varying(?:\s*\(\s*\d+\s*\)|\b)|text\b)", statement)
            ):
                continue  # ALTER COLUMN ... TYPE uuid USING ... or safe text widening converts/keeps values in place
            if migration and not re.search(r"(?i)\bdown\b|rollback|revert", sf.rel):
                self.add(sf, "DATA003", sf.line_at(m.start()), f"Migration runs `{m.group(1).upper()}`, which destroys data irreversibly.")
        for m in finditer(r"(?i)\b(" + MONEY + r")\b\s+(float4?|float8|real|double\s+precision|double)\b", clean):
            self.add(sf, "DATA004", sf.line_at(m.start()), f"Column `{m.group(1)}` stores money as `{m.group(2).upper()}`.")
        # only column definitions: `SELECT created_at timestamp` is an alias, not a column type
        # `timestamp` is naive only in Postgres: MySQL converts it to UTC, SQLite has no such type
        postgres = not OTHER_DIALECT.search(sf.rel) and not OTHER_DIALECT_SQL.search(clean) \
            and bool(PG_PATH.search(sf.rel) or PG_SQL.search(clean) or self.postgres_project)
        for st in finditer(r"(?i)\b(?:create\s+(?:(?:temp|temporary|unlogged)\s+)?table|alter\s+table)\b[^;]*",
                           clean if postgres else ""):
            for m in NAIVE_COLUMN.finditer(clean, st.start(), st.end()):
                self.add(sf, "DATA006", sf.line_at(m.start()), f"Column `{m.group(1)}` is a timestamp without time zone.")
        for m in finditer(r"(?is)\bcreate\s+policy\s+(?:\"[^\"]*\"|\w+)\s+on\s+((?:\"?\w+\"?\.)?\"?\w+\"?)([^;]*);", clean):
            body = m.group(2)
            cmd = re.search(r"(?i)\bfor\s+(all|select|insert|update|delete)\b", body)
            table = m.group(1).replace('"', "")
            if cmd and cmd.group(1).lower() == "select" and re.search(r"(?i)\busing\s*\(\s*true\s*\)", body) and SENSITIVE_TABLE.search(table) \
                    and not re.search(r"(?i)\bto\s+(?:authenticated|service_role)\b", body):
                self.add(sf, "DATA005", sf.line_at(m.start()), f"Everyone (including anonymous visitors) can read every row of `{table}`.")

    def _prisma(self, sf: SourceFile) -> None:
        for m in finditer(r"(?m)^[ \t]*(" + MONEY + r")[ \t]+Float\b", sf.text or ""):
            self.add(sf, "DATA004", sf.line_at(m.start()), f"Field `{m.group(1)}` stores money as Float.")

    # ---------------------------------------------------- env documentation
    def _env_parity(self) -> None:
        examples = _example_env_files(self.p)
        if not examples:
            return
        by_dir: Dict[str, Set[str]] = {}
        for f in examples:
            folder = f.rel.rsplit("/", 1)[0] if "/" in f.rel else ""
            by_dir.setdefault(folder, set()).update(
                re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?#?[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=", f.text or ""))
        names = {k: [f.rel for f in examples if (f.rel.rsplit("/", 1)[0] if "/" in f.rel else "") == k][0] for k in by_dir}

        def example_for(rel: str):
            parts = rel.split("/")[:-1]
            edge = rel.startswith("supabase/functions/") or "/supabase/functions/" in rel
            while True:
                key = "/".join(parts)
                if key in by_dir and (not edge or "supabase" in key):
                    return key
                if not parts:
                    return None
                parts.pop()

        seen: Set[str] = set()
        pattern = re.compile(
            r"""\bos\.(?:environ\s*(?:\.get\s*\(|\[)|getenv\s*\()\s*['"]([A-Z][A-Z0-9_]+)['"]"""
            r"""|\bprocess\.env\.([A-Z][A-Z0-9_]+)\b(?!\s*(?:\|\||\?\?))|\bprocess\.env\[\s*['"]([A-Z][A-Z0-9_]+)['"]\s*\](?!\s*(?:\|\||\?\?))"""
            r"""|\bimport\.meta\.env\.([A-Z][A-Z0-9_]+)\b|\bDeno\.env\.get\(\s*['"]([A-Z][A-Z0-9_]+)['"]""")
        for sf in self.p.files:
            if sf.kind not in ("py", "js") or sf.is_test or sf.is_one_off or sf.text is None:
                continue
            v = sf.cache.get("views")
            code = v.code if v is not None else (sf.text or "")
            bare = v.bare if v is not None else code
            reads = self._collect_env_reads(pattern, code, bare, sf.kind == "py")
            # one guarded read makes the variable optional in this file: `process.env.X ? { url: process.env.X } : {}`
            present = set(re.findall(r"""['"]([A-Z][A-Z0-9_]+)['"]\s+in\s+os\.environ\b""", code)) if reads else set()
            py_guarded_lines = self._py_guarded_env_lines(sf) if (reads and sf.kind == "py") else set()
            js_guarded_offsets = self._js_guarded_env_offsets(code, bare) if (reads and sf.kind == "js") else []
            optional = {
                name for m, name in reads
                if self._guarded_env(code, m, name, present)
                or (sf.kind == "py" and (sf.line_at(m.start()), name) in py_guarded_lines)
                or (sf.kind == "js" and self._in_js_guard(m.start(), name, js_guarded_offsets))
            }
            for m, name in reads:
                if name in optional:
                    continue
                bare_name = re.sub(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)", "", name)
                folder = example_for(sf.rel)
                if folder is None or name in by_dir[folder] or name in seen or PLATFORM_ENV.match(bare_name) or OPTIONAL_FLAG.search(bare_name):
                    continue
                seen.add(name)
                self.add(sf, "DATA007", sf.line_at(m.start()),
                         f"`{name}` is read from the environment but is not in {names[folder]}.")

    @classmethod
    def _collect_env_reads(cls, pattern: re.Pattern, code: str, bare: str, is_py: bool) -> List[tuple]:
        out: List[tuple] = []
        for m in finditer(pattern, code):
            if cls._in_plain_string(bare, m.start(), is_py):
                continue
            if re.match(r"\s*\]\s*=(?!=)", code[m.end():m.end() + 12]):
                continue
            out.append((m, next(g for g in m.groups() if g)))
        return out

    @classmethod
    def _guarded_env(cls, code: str, m: "re.Match[str]", name: str, present: Set[str]) -> bool:
        after = code[m.end():m.end() + 40]
        if re.match(r"\s*,", after) or re.match(r"\s*[)\]]?\s*(?:==|!=|===|!==|\bor\b|\bin\b|\|\||\?\?|\?(?!\.))", after):
            return True  # a default, a fallback, a comparison or a ternary: a missing value cannot crash the app
        # `z.string().optional()` / `.default(...)` or `Boolean(process.env.X)` / `typeof process.env.X`
        before_short = code[max(0, m.start() - 32):m.start()]
        if re.search(r"\b(?:Boolean|typeof)\s*\(?\s*$", before_short) or re.match(r"\s*[)\]]?\s*\.\s*(?:optional|default)\s*\(", after):
            return True
        line_start = max(code.rfind("\n", 0, m.start()) + 1, m.start() - 120)
        if re.search(r"\bif\b[^:\n]{0,80}:=\s*$", code[line_start:m.start()]):
            return True
        return cls._optional_env(code, m.start(), name, present)

    @staticmethod
    def _env_prefix(name: str) -> str:
        return name.split("_", 1)[0] if "_" in name else ""

    @classmethod
    def _py_guarded_env_lines(cls, sf: SourceFile) -> Set[tuple]:
        """(lineno, VAR) pairs guarded by try/except or `if <VAR/PREFIX_VAR in os.environ / os.getenv(...)>:`."""
        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError, RecursionError):
            return set()
        guarded: Set[tuple] = set()
        env_read_rx = re.compile(r"""(?:['"]([A-Z][A-Z0-9_]+)['"]\s+in\s+os\.environ|os\.(?:getenv|environ\.get)\(\s*['"]([A-Z][A-Z0-9_]+)['"])""")
        env_any_rx = re.compile(r"""\bos\.(?:environ(?:\.get)?|getenv)\s*(?:\[|\()\s*['"]([A-Z][A-Z0-9_]+)['"]""")

        def record_block(stmts, allowed_names: Set[str], prefixes: Set[str], allow_all: bool = False) -> None:
            for st in stmts:
                for sub in walk(st):
                    if isinstance(sub, (ast.Call, ast.Subscript)):
                        txt = ast.unparse(sub)
                        for m in env_any_rx.finditer(txt):
                            var = m.group(1)
                            if allow_all or var in allowed_names or cls._env_prefix(var) in prefixes:
                                guarded.add((getattr(sub, "lineno", 0), var))

        for node in walk(tree):
            if isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
                if any(
                    not (h.body and isinstance(h.body[-1], ast.Raise))
                    and (h.type is None or any(k in ast.unparse(h.type) for k in ("KeyError", "Exception", "LookupError")))
                    for h in node.handlers  # type: ignore[attr-defined]
                ):
                    record_block(node.body, set(), set(), allow_all=True)  # type: ignore[attr-defined]
            elif isinstance(node, ast.If):
                test_txt = ast.unparse(node.test)
                guards = {g for m in env_read_rx.finditer(test_txt) for g in m.groups() if g}
                if guards:
                    prefixes = {cls._env_prefix(g) for g in guards if cls._env_prefix(g)}
                    record_block(node.body, guards, prefixes)
        return guarded

    @classmethod
    def _js_guarded_env_offsets(cls, code: str, bare: str) -> List[tuple]:
        """[(start, end, guarded_names, guarded_prefixes)] for `if (process.env.X ...)` blocks."""
        out: List[tuple] = []
        for m in finditer(r"\bif\s*\(", bare):
            open_p = m.end() - 1
            close_p = match_close(bare, open_p)
            if close_p < 0:
                continue
            cond = code[open_p + 1:close_p]
            names = set(re.findall(r"\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]+)\b", cond))
            if not names:
                continue
            brace = bare.find("{", close_p)
            if brace < 0 or bare[close_p + 1:brace].strip():
                continue
            end_b = match_close(bare, brace)
            if end_b > brace:
                prefixes = {cls._env_prefix(n) for n in names if cls._env_prefix(n)}
                out.append((brace, end_b, names, prefixes))
        return out

    @classmethod
    def _in_js_guard(cls, offset: int, name: str, spans: List[tuple]) -> bool:
        pref = cls._env_prefix(name)
        return any(a <= offset <= b and (name in names or (pref and pref in prefs)) for a, b, names, prefs in spans)

    @staticmethod
    def _in_plain_string(bare: str, i: int, py: bool) -> bool:
        """The read is inside a string literal (an example in a prompt), not a Python f-string interpolation.
        The bare view blanks string contents; JS keeps `${...}` as code, Python blanks whole f-strings."""
        if i >= len(bare) or bare[i].strip():
            return False
        if not py:
            return True
        j, floor = i, max(0, i - 4000)  # bounded: a huge literal full of reads must not make this quadratic
        while j > floor and bare[j] not in "\"'":
            j -= 1
        if bare[j] not in "\"'":
            return True
        while j >= 0 and bare[j] in "\"'":
            j -= 1
        return not (j >= 0 and (bare[j] in "fF" or (bare[j] in "rR" and j >= 1 and bare[j - 1] in "fF")))

    @staticmethod
    def _optional_env(code: str, start: int, name: str, present: Set[str]) -> bool:
        """Optional by design where it is read: tested for presence (`"X" in os.environ`, `if (process.env.X)`),
        the second choice of a fallback chain (`A or os.environ.get("X")`), or read into a variable that is then
        used only when set (`if x:`) or given a default (`if not x: x = "llama2"`). A test that returns or throws
        (`if (!secret) return 503`) silently disables or stops the feature, so that read is still reported."""
        if name in present:
            return True
        # the end of the line before the read only: an anchored search over a megabyte line would be quadratic
        line_start = max(code.rfind("\n", 0, start) + 1, start - 200)
        before = code[line_start:start]
        if re.search(r"(?:\bif\s*\(?\s*|\bor\s+|\|\|\s*|\?\?\s*|\.\.\.\s*\()$", before):
            return True
        if re.search(r"\badd_argument\s*\([^()\n]{0,200}\bdefault\s*=\s*$", before):
            return True
        assigned = re.search(r"(?:\b(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[\w\[\]|, ]+)?=\s*$", before)
        if not assigned:
            assigned = re.match(r"^[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]{1,40})?=(?!=)", before)
        if not assigned:
            return False
        var = re.escape(assigned.group(1))
        tail = code[start:start + 600]
        test = re.search(r"\bif\s*\(?\s*(!\s*|not\s+)?%s\b(?!\s*\.)" % var, tail)
        if test is not None:
            if not test.group(1):
                return True
            branch = code[start + test.end():start + test.end() + 120]
            return bool(re.match(r"[\s):{]*%s\s*=(?!=)" % var, branch))
        return bool(re.search(r"\b%s\s*(?:\?(?!\.)|\?\?|\|\||\bor\b)" % var, tail))

    # ------------------------------------------------------- transactions
    def _transactions(self) -> None:
        for r in self.routes:
            if r.lang not in ("py", "js"):
                continue
            body = r.body
            # writes through a transaction client (`tx.order.create`, `trx(...)`) are inside a transaction
            # even when the code that opened it is not visible here
            if re.search(r"\$transaction|\.transaction\s*\(|\btransaction\.atomic\b|@atomic\b|\bBEGIN\b|\bbatch\s*\(|\.begin\s*\("
                         r"|\bawait\s+(?:tx|trx|transaction)\s*[.(]", body):
                continue
            if r.lang == "py" and self.atomic_requests:
                continue  # Django ATOMIC_REQUESTS wraps every view in a transaction
            models = self._py_write_models(body) if r.lang == "py" else []
            multi = len(set(models)) >= 2 if r.lang == "py" else self._js_max_branch_write_models(body) >= 2
            # writes to two different models (tables) need to succeed or fail together
            if multi:
                sf = self.p.get(r.file)
                if sf is not None:
                    self.add(sf, "DATA010", r.line, f"{'/'.join(r.methods)} {r.path} makes several writes without a transaction.")

    @property
    def atomic_requests(self) -> bool:
        """Django ATOMIC_REQUESTS anywhere in the project; computed once (it was once per route: quadratic)."""
        if not hasattr(self, "_atomic"):
            self._atomic = any(f.kind == "py" and "ATOMIC_REQUESTS" in (f.text or "")
                               and re.search(r"ATOMIC_REQUESTS['\"]?\s*[:=]\s*True", f.text or "") for f in self.p.files)
        return self._atomic

    @classmethod
    def _js_max_branch_write_models(cls, body: str) -> int:
        sw = re.search(r"\bswitch\s*\(", body)
        if not sw:
            return len(set(cls._js_write_models(body)))
        brace = body.find("{", sw.end())
        if brace < 0:
            return len(set(cls._js_write_models(body)))
        depth = 0
        end = -1
        for idx in range(brace, len(body)):
            if body[idx] == "{":
                depth += 1
            elif body[idx] == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end < 0:
            return len(set(cls._js_write_models(body)))
        outside = set(cls._js_write_models(body[:sw.start()] + "\n" + body[end + 1:]))
        inner = body[brace + 1:end]
        parts = re.split(r"\bcase\b[^:]{0,120}:|\bdefault\s*:", inner)
        best = len(outside)
        for part in parts[1:]:
            if not part.strip():
                continue
            count = len(outside | set(cls._js_write_models(part)))
            if count > best:
                best = count
        return best

    @staticmethod
    def _js_write_models(body: str) -> List[str]:
        """The model or table each write in a handler goes to: prisma.order.create -> order, Order.create -> order,
        db.insert(orders) -> orders (Drizzle), order.save() -> order (Mongoose), supabase.from('orders').insert -> orders."""
        out: List[str] = []
        for w in re.finditer(JS_WRITE, body):
            parts = re.sub(r"\s", "", w.group(0))[len("await"):].rstrip("(").split(".")
            method, owner = parts[-1], [p for p in parts[:-1] if p]
            if owner and API_CLIENTS.match(owner[0]):
                continue  # openai.embeddings.create, stripe.checkout.sessions.create: API calls, not database writes
            if method in ("insert", "update", "delete"):
                arg = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\)", body[w.end():w.end() + 80])
                if arg:
                    out.append(arg.group(1).lower())
                    continue
            if owner and owner[-1] not in ("session", "req", "res", "this"):
                out.append(owner[-1].lower())
        out += [m.group(1).lower() for m in re.finditer(r"""\.from\(\s*['"`](\w+)['"`]\s*\)\s*\.\s*(?:insert|update|upsert|delete)\s*\(""", body)]
        return out

    @staticmethod
    def _py_write_models(body: str) -> List[str]:
        """Django ORM writes (autocommit: each is its own transaction) and supabase-py table writes."""
        out = [m.group(1).lower() for m in re.finditer(r"\b([A-Z]\w*)\.objects\.(?:create|bulk_create|get_or_create|update_or_create)\s*\(", body)]
        out += [m.group(1).lower() for m in re.finditer(r"""\.table\(\s*['"](\w+)['"]\s*\)\s*\.\s*(?:insert|update|upsert|delete)\s*\(""", body)]
        return out
