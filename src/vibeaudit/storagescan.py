"""Data, storage and container checks added in 0.8.3: DATA011-DATA013 and CFG017 (all preview)."""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Set, Tuple

from .files import Project, SourceFile
from .guard import GUARD, finditer

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

MIGRATION = re.compile(r"(?i)(?:^|/)(?:migrations?|migrate|db/migrate|alembic|versions)(?:/|$)")
# migrations that run inside one transaction, where CREATE INDEX CONCURRENTLY is not allowed
TRANSACTIONAL_RUNNER = re.compile(r"(?i)(?:^|/)(?:supabase/migrations|prisma/migrations)/")
POSTGRES_HINT = re.compile(r"(?i)\b(?:postgres(?:ql)?|psycopg2?|asyncpg|supabase|pg_\w+|jsonb|serial|bigserial|timestamptz|uuid_generate_v4|gen_random_uuid)\b")
OTHER_DIALECT = re.compile(r"(?i)mysql|maria|sqlite|(?:^|[/_.-])h2(?:[/_.-]|$)|mssql|sqlserver|oracle")
OTHER_DIALECT_SQL = re.compile(
    r"(?i)\bengine\s*=|\bauto_increment\b|\bautoincrement\b|\bpragma\b|`\w+`|\bidentity\s*\(\s*1|\bunsigned\b|\btinyint\b"
)
CREATE_TABLE = re.compile(r"(?i)\bcreate\s+(?:(?:temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)")
CREATE_INDEX = re.compile(
    r"(?i)\bcreate\s+(?:unique\s+)?index\s+(concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:\"?\w+\"?\s+)?on\s+(?:only\s+)?"
    r"((?:\"?\w+\"?\.)?\"?\w+\"?)\s*(?:using\s+\w+\s*)?\(\s*\(*\s*\"?(\w+)\"?")
ALTER_INDEX_ADD = re.compile(
    r"(?i)\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)\s+add\s+"
    r"(?:constraint\s+\"?\w+\"?\s+)?(?:primary\s+key|unique)\s*\(\s*\"?(\w+)\"?"
)
EXPLICIT_TX = re.compile(r"(?i)\bbegin(?:\s+transaction)?\s*;[\s\S]*\bcommit(?:\s+transaction)?\s*;")
# a column definition with an inline foreign key: `user_id uuid references users(id)`
INLINE_FK = re.compile(r"(?im)^[ \t]*(?!(?:constraint|foreign|primary|unique|check|add|alter)\b)\"?(\w+)\"?[ \t]+[\w ()]{1,60}?\breferences\b[ \t]+((?:\"?\w+\"?\.)?\"?\w+\"?)")
TABLE_FK = re.compile(r"(?i)\bforeign\s+key\s*\(\s*\"?(\w+)\"?\s*\)\s*references\s+((?:\"?\w+\"?\.)?\"?\w+\"?)")
ALTER_FK = re.compile(r"(?i)\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)[^;]{0,400}?\bforeign\s+key\s*\(\s*\"?(\w+)")

REDIS_CLIENT = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:new\s+)?(?:(?:redis|aioredis|ioredis)\s*\.\s*)?"
    r"(?:(?:Redis|StrictRedis)\s*\.\s*from_url|Redis|StrictRedis|from_url|createClient|Redis\.fromEnv|Cluster)\s*\(")
TTL_EVIDENCE = re.compile(r"\b(?:ex|px|exat|pxat|keepttl|EX|PX|KEEPTTL)\b|\bexpire\w*\s*\(|\bsetex\s*\(|\bpsetex\s*\(|\bttl\b|\bTTL\b")

SECRET_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.npmrc|\.pypirc|\.netrc|\.git-credentials|id_rsa|id_ed25519|id_ecdsa|credentials(?:\.json)?"
    r"|service[-_]?account[\w.-]*\.json|[\w.-]*\.pem|[\w.-]*\.key|[\w.-]*\.p12|[\w.-]*\.pfx|\.aws(?:/|$)|\.env(?:\.[\w.-]+)?)$")
# public certificates and CA bundles share the .pem extension with private keys
PUBLIC_CERT = re.compile(r"(?i)(?:^|[/_.-])(?:ca|cacert|certs?|bundle|chain|fullchain|public|pub|root)(?:[/_.-][^/]*)?\.pem$|\.(?:example|sample|template|dist)$")
SECRET_ARG =re.compile(r"(?i)^ARG\s+(\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|CREDENTIALS?)\w*)\s*$")


def run(project: Project, add: Add) -> None:
    sql = [f for f in project.files if f.kind == "sql" and f.text is not None and not f.is_test]
    if sql:
        GUARD.run("<project>", "foreign key indexes", _sql_checks, project, sql, add)
    for sf in project.files:
        if sf.text is None or sf.is_test:
            continue
        if sf.kind in ("py", "js"):
            GUARD.run(sf.rel, "redis ttl", _redis_ttl, sf, add)
            if sf.kind == "py":
                GUARD.run(sf.rel, "secure deletion claims", _ssd_shredding_claim, sf, add)
        elif sf.kind == "docker":
            GUARD.run(sf.rel, "docker secrets", _docker_secrets, project, sf, add)


_SHRED_FN_RE = re.compile(r"(?i)^_?(?:shred|secure_delete|secure_erase|wipe_file|erase_file|physical_erase)")
_OVERWRITE_RE = re.compile(r"\.write\s*\(\s*(?:os\.urandom|b['\"]\\x00|bytes\()")
_UNLINK_RE = re.compile(r"\b(?:os\.unlink|os\.remove|\.unlink\s*\(|subprocess\.\w+\([^)]*shred)")
_CRYPTO_SHRED_RE = re.compile(r"(?i)destroy_key|delete_key|rotate_key|kms|crypto_?shred|zeroize_key")


def _ssd_shredding_claim(sf: SourceFile, add: Add) -> None:
    """DATA029: overwrite-then-unlink file shredding does not guarantee physical erasure on SSDs or CoW filesystems."""
    import ast

    from .files import py_tree

    text = sf.text or ""
    if not re.search(r"(?i)shred|secure_delete|secure_erase|wipe_file|erase_file|physical_erase", text):
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _SHRED_FN_RE.match(fn.name):
            continue
        src = "\n".join(sf.lines[fn.lineno - 1: getattr(fn, "end_lineno", fn.lineno) or fn.lineno])
        if _CRYPTO_SHRED_RE.search(src):
            continue
        if (_OVERWRITE_RE.search(src) and _UNLINK_RE.search(src)) or re.search(r"""['"]shred['"]""", src):
            add(sf, fn.lineno, "DATA029",
                f"`{fn.name}` overwrites and unlinks files to erase data, which does not guarantee physical erasure on "
                "wear-leveling SSDs or copy-on-write filesystems. Use per-record encryption with key destruction (crypto-shredding).")


def _norm(name: str) -> str:
    name = name.replace('"', "").lower()
    return name.split(".", 1)[1] if name.startswith("public.") else name


def _blank_comments(text: str) -> str:
    return re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _sql_checks(project: Project, files: List[SourceFile], add: Add) -> None:
    joined = "\n".join(f.text or "" for f in files)
    hints = joined + " " + " ".join(sorted(project.js_deps("") if hasattr(project, "js_deps") else []))
    if not POSTGRES_HINT.search(hints) and not any("supabase" in f.rel for f in files):
        return  # MySQL indexes foreign keys by itself, and SQLite has no lock problem to speak of
    cleaned: Dict[str, str] = {f.rel: _blank_comments(f.text or "") for f in files}
    pg_files = [
        f for f in files
        if not OTHER_DIALECT.search(f.rel) and not OTHER_DIALECT_SQL.search(cleaned[f.rel])
    ]
    if not pg_files:
        return
    indexed: Set[Tuple[str, str]] = set()
    created_in: Dict[str, str] = {}
    for f in pg_files:
        text = cleaned[f.rel]
        for m in finditer(CREATE_INDEX, text):
            indexed.add((_norm(m.group(2)), m.group(3).lower()))
        for m in finditer(ALTER_INDEX_ADD, text):
            indexed.add((_norm(m.group(1)), m.group(2).lower()))
        for m in finditer(r"(?i)\b(?:primary\s+key|unique)\s*\(\s*\"?(\w+)", text):
            table = _table_before(text, m.start())
            if table:
                indexed.add((table, m.group(1).lower()))
        for m in finditer(CREATE_TABLE, text):
            created_in.setdefault(_norm(m.group(1)), f.rel)
    # DATA011: CREATE INDEX on a table that already existed, in a migration that can use CONCURRENTLY
    for f in pg_files:
        if not MIGRATION.search(f.rel) or TRANSACTIONAL_RUNNER.search(f.rel):
            continue
        text = cleaned[f.rel]
        if EXPLICIT_TX.search(text):
            continue  # Postgres forbids CREATE INDEX CONCURRENTLY inside an explicit BEGIN...COMMIT transaction
        here = {_norm(m.group(1)) for m in CREATE_TABLE.finditer(text)}
        for m in finditer(CREATE_INDEX, text):
            table = _norm(m.group(2))
            if not m.group(1) and table not in here:
                add(f, f.line_at(m.start()), "DATA011",
                    f"CREATE INDEX on existing table `{table}` without CONCURRENTLY blocks writes to it until the index is built.")
    # DATA012: a foreign key column with no index that starts with it
    for f in pg_files:
        text = cleaned[f.rel]
        fks: List[Tuple[str, str, int]] = []
        for m in finditer(INLINE_FK, text):
            table = _table_before(text, m.start())
            if table:
                fks.append((table, m.group(1).lower(), m.start()))
        for m in finditer(TABLE_FK, text):
            table = _table_before(text, m.start())
            if table:
                fks.append((table, m.group(1).lower(), m.start()))
        for m in finditer(ALTER_FK, text):
            fks.append((_norm(m.group(1)), m.group(2).lower(), m.start()))
        for table, column, off in fks:
            if column in ("id",) or (table, column) in indexed:
                continue
            line = text[text.rfind("\n", 0, off) + 1:text.find("\n", off) if text.find("\n", off) >= 0 else len(text)]
            if re.search(r"(?i)\bprimary\s+key\b|\bunique\b", line):
                continue  # the column is a key itself, which Postgres indexes
            add(f, f.line_at(off), "DATA012",
                f"Foreign key `{table}.{column}` has no index: deletes in the referenced table scan `{table}` and lock it.")


def _table_before(text: str, off: int) -> str:
    """The table of the CREATE TABLE statement that contains `off` (empty when there is none)."""
    start = text.rfind(";", 0, off) + 1
    m = CREATE_TABLE.search(text, start, off)
    return _norm(m.group(1)) if m else ""


def _redis_ttl(sf: SourceFile, add: Add) -> None:
    v = sf.cache.get("views")
    if v is None:
        return
    code, bare = v.code, v.bare
    if not re.search(r"\bredis\b|ioredis|@upstash/redis|aioredis", code, re.I):
        return
    clients = {m.group(1) for m in REDIS_CLIENT.finditer(code)}
    if not clients:
        return
    names = "|".join(re.escape(c) for c in sorted(clients))
    for m in finditer(r"\b(?:%s)\s*\.\s*(set|hset|hmset|lpush|rpush|sadd|zadd)\s*\(" % names, bare):
        close = _close_paren(bare, m.end() - 1)
        args = code[m.end():close] if close > 0 else code[m.end():m.end() + 300]
        rest = code[close:close + 600] if close > 0 else ""
        key = args.split(",", 1)[0].strip()
        if TTL_EVIDENCE.search(args):
            continue
        if key and re.search(r"\bexpire\w*\s*\(\s*%s" % re.escape(key[:80]), rest):
            continue  # set first, then expire the same key
        if m.group(1) != "set" and re.search(r"\bexpire\w*\s*\(", rest):
            continue
        add(sf, sf.line_at(m.start()), "DATA013", f"Redis `{m.group(1)}` stores a key with no expiry, so the key lives until it is deleted.")


def _close_paren(bare: str, i: int) -> int:
    depth = 0
    for j in range(i, min(len(bare), i + 4000)):
        c = bare[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


_ENV_COPY_RE = re.compile(r"(?i)(?:^|/)\.env(?:\.[\w.-]+)?$")


def _env_text_has_secret(text: str) -> bool:
    from . import heuristics as H
    from .projectscan import _is_public_env_entry

    for line in text.splitlines():
        m = re.match(r"\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*(.*)", line)
        if not m:
            continue
        value = m.group(2).split(" #")[0].strip().strip("'\"")
        if _is_public_env_entry(m.group(1), value):
            continue
        if value and not H.PLACEHOLDER.search(value) and (H.SECRET_NAME.search(m.group(1)) or H.looks_random(value)):
            return True
    return False


def _copied_env_has_no_secrets(project: Project, sources: List[str]) -> bool:
    matched = [s.rstrip("/") for s in sources if SECRET_FILE.search(s.rstrip("/")) and not PUBLIC_CERT.search(s)]
    if not matched:
        return False
    for s in matched:
        if not _ENV_COPY_RE.search(s):
            return False
        env_sf = project.get(s.lstrip("./"))
        if env_sf is None or env_sf.text is None or _env_text_has_secret(env_sf.text):
            return False
    return True


def _docker_secrets(project: Project, sf: SourceFile, add: Add) -> None:
    stages: List[Dict] = []
    for i, raw in enumerate(sf.lines, 1):
        line = raw.strip()
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?\S+(?:\s+AS\s+(\S+))?", line)
        if m:
            stages.append({"name": (m.group(1) or "").lower(), "secrets": [], "args": [], "copies_from": []})
            continue
        if not stages:
            continue
        st = stages[-1]
        c = re.match(r"(?i)^(?:COPY|ADD)\s+((?:--\S+\s+)*)(.+)$", line)
        if c:
            flags, rest = c.group(1), c.group(2).split()
            src = re.search(r"--from=(\S+)", flags)
            sources = rest[:-1] if len(rest) > 1 else []
            if src:
                st["copies_from"].append((src.group(1).lower(), sources, i))
            elif (
                any(SECRET_FILE.search(s.rstrip("/")) and not PUBLIC_CERT.search(s) for s in sources)
                and not _copied_env_has_no_secrets(project, sources)
            ):
                st["secrets"].append(i)
        a = SECRET_ARG.match(line)
        if a:
            st["args"].append((a.group(1), i))
    if not stages:
        return
    final = stages[-1]
    for line in final["secrets"]:
        add(sf, line, "CFG017", "A secret file is copied into the final image, where anyone who pulls the image can read it.")
    for name, line in final["args"]:
        if re.search(r"\$\{?%s\b" % re.escape(name), "\n".join(sf.lines[line:])):
            add(sf, line, "CFG017", f"Build argument `{name}` holds a secret; build arguments are kept in the image history.")
    by_name = {s["name"]: s for s in stages if s["name"]}
    for stage_name, sources, line in final["copies_from"]:
        src_stage = by_name.get(stage_name)
        if src_stage and src_stage["secrets"] and any(s in ("/", ".", "/app", "/app/", "./") or s.endswith("/") for s in sources):
            add(sf, line, "CFG017", f"The final image copies a whole folder from stage `{stage_name}`, which had a secret file copied into it.")
