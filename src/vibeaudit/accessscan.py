"""Access-control checks added in 0.8.7: AUTH015-AUTH017 and FE008 (all preview).

AUTH015: a password change or reset that leaves the other sessions and refresh tokens valid.
AUTH016: a signed-in route that reads or changes a tenant-scoped table without filtering by tenant (extends AUTH003).
AUTH017: an admin or feature-flag endpoint that any signed-in user can call (no role check).
FE008: a server action that returns a server secret, or closes over one (Next.js sends closures to the client).
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Set

from . import heuristics as H
from .files import Project, SourceFile
from .guard import GUARD, finditer
from .model import Route

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

PASSWORD_ROUTE = re.compile(r"(?i)(?:reset|change|update|set|new|forgot)[-_/]?password|password[-_/]?(?:reset|change|update)")
PASSWORD_WRITE = re.compile(
    r"(?i)\bset_password\s*\(|\w{0,20}password\w{0,10}['\"]?\s*[:=]\s*(?:await\s+)?[\w.]{0,40}(?:hash|crypt|argon|make_password)"
    r"|\bpassword\s*[=:]\s*(?:body|data|payload|form|request|req|input|params|values)\w{0,10}\.\w{0,20}password"
    r"|\bupdateUser\s*\(\s*\{[^}]{0,200}\bpassword\b|\bupdate_user\s*\([^)]{0,200}\bpassword\b|\bupdatePassword\s*\(")
REVOKE = re.compile(
    r"(?i)(?:revoke|invalidat\w{0,10}|expire)\w{0,10}[ \t(._]{0,3}\w{0,20}(?:sessions?|tokens?|refresh|all)"
    r"|log_?out_?(?:all|other|everywhere)|sign_?out\s*\(\s*\{?\s*scope|delete\w*sessions?"
    # session records (a Session model, a sessions table or store), not an ORM's database session
    r"|(?-i:Session|Sessions|sessions|sessionStore|session_store|UserSession\w*)\s*\.\s*(?:delete\w*|destroy\w*|remove\w*)\s*\("
    r"|update_session_auth_hash|token_?version|password_?changed_?at|security_?stamp"
    r"|refresh_?tokens?\s*\.\s*(?:delete|destroy|remove)|deny_?list|block_?list|black_?list|logout_user|deleteMany\s*\(\s*\{\s*where\s*:\s*\{\s*userId")
# frameworks that drop the other sessions on a password change by themselves
SELF_REVOKING = re.compile(r"(?i)\bfrom\s+django\b|\bimport\s+django\b|firebase|@clerk/|next-auth.{0,40}database|\bdevise\b")

TENANT_COL = re.compile(r"(?i)\b(?:tenant|org|organi[sz]ation|team|workspace|company)_?id\b|\b(?:tenantId|orgId|organizationId|teamId|workspaceId|companyId)\b")
TENANT_WORD = re.compile(
    r"(?i)tenant|\borg(?:ani[sz]ation)?_?id\b|\borgId\b|organi[sz]ation|team_?id|teamId|workspace|company_?id|companyId"
    r"|current_?org|currentOrg|\.org\b|\.team\b|scoped|for_tenant|forTenant")
SQL_TABLE = re.compile(r"(?is)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?\w+\"?\.)?\"?(\w+)\"?\s*\(([^;]{0,6000}?)\)\s*;")
PRISMA_MODEL = re.compile(r"(?m)^model\s+(\w+)\s*\{([^}]{0,6000})\}")
PY_MODEL = re.compile(r"(?m)^class\s+(\w+)\s*\([^)]*(?:Model|Base|SQLModel|Document)[^)]*\)\s*:\n((?:[ \t]+[^\n]*\n|[ \t]*\n){1,200})")
RLS = re.compile(r"(?i)enable\s+row\s+level\s+security")
DB_TOUCH = r"(?:find\w*|filter|get|all|select|update\w*|delete\w*|insert|create\w*|query|exec\w*|raw|aggregate|count)"

CODE_EXTS = (".go", ".rs", ".java", ".kt", ".cs", ".php", ".rb")
ADMIN_ROUTE = re.compile(r"(?i)/admin\b|/feature[-_]?(?:flags?|toggles?)\b|/flags?\b|/toggles?\b|/maintenance\b|/site[-_]?settings\b")
# `/contacts/{contact}/quickFacts/toggle` flips one record's field and `/preferences/toggle-dark-mode` the caller's own
# setting; `/accounts/toggle-enabled` and `/toggles` are switches
OWN_TOGGLE = re.compile(r"(?i)\{[^}\n]{0,200}\}[^\n]{0,500}/toggles?\b"
                        r"|/(?:preferences|profile|me|my[-_]\w{1,40}|account)/(?:[^/\n]{1,100}/){0,8}toggle")
CONTENT_FLAG = re.compile(
    r"(?i)/(?:stories|story|posts?|comments?|replies|messages?|reviews?|questions?|answers?|issues?|threads?|topics?"
    r"|items?|users?|profiles?|photos?|videos?|media|articles?|entries|listings?)/[^/\n]+/flag\b"
)
ROLE_CHECK = re.compile(
    r"(?i)admin|\brole|is_?staff|is_?superuser|superuser|permission|\bcan\s*\(|authori[sz]e|ability|polic(?:y|ies)|has_?perm"
    r"|requireRole|require_role|is_?owner|isOwner|owner_?only|staff_?member_required|user_passes_test|\bscopes?\b|\bclaims?\b")

# a role or admin flag read from what the client sent: `req.body.role`, `req.headers['x-user-role']`,
# `request.headers.get("X-Role")`, `request.json["is_admin"]`
_CLIENT_ROLE = (r"(?:req|request)\s*\.\s*(?:body|query|headers|cookies|json|form|args|values|GET|POST|params)\s*"
                r"(?:\.\s*get\s*\(\s*|\[\s*|\.\s*)['\"]?(?:x-)?(?:user[-_]?)?(?:role|is_?admin|admin)['\"]?(?![\w-])")
CLIENT_ROLE_CHECK = re.compile(
    r"(?i)" + _CLIENT_ROLE + r"\s*[\])]?\s*(?:===?|!==?)|(?:===?|!==?)\s*" + _CLIENT_ROLE
    + r"|\bif\s*\(?\s*(?:not\s+|!\s*)?" + _CLIENT_ROLE)
# the same value put in a variable first: `const role = req.headers['x-role']`, `const { role } = req.body`
CLIENT_ROLE_VAR = re.compile(r"(?i)\b(\w+)\s*=\s*" + _CLIENT_ROLE
                             + r"|\{([^{}]{0,200})\}\s*=\s*(?:req|request)\s*\.\s*(?:body|query|headers|cookies)\b")

SERVER_ROLE = re.compile(r"(?i)\b(?:user|session|auth|token|claims|principal)\s*\??\.\s*(?:roles?|is_?admin)\b"
                         r"|current_?user|currentUser")

USE_SERVER_FILE = re.compile(r"""\A\s*(?:/\*[\s\S]*?\*/\s*|//[^\n]*\n\s*)*['"]use server['"]""")
SECRET_ENV = re.compile(r"\bprocess\.env\.(?!NEXT_PUBLIC_)(\w*(?:KEY|SECRET|TOKEN|PASSWORD|PRIVATE)\w*)")
RETURN_SECRET = re.compile(r"\breturn\b[^;\n]{0,200}?\bprocess\.env\.(?!NEXT_PUBLIC_)(\w*(?:KEY|SECRET|TOKEN|PASSWORD|PRIVATE)\w*)")
INLINE_ACTION = re.compile(r"""\b(?:async\s+function\s+\w+\s*\([^)]{0,200}\)|=\s*async\s*\([^)]{0,200}\)\s*=>)\s*\{\s*['"]use server['"]""")


def _is_admin_or_flag_route(path: str) -> bool:
    admin = ADMIN_ROUTE.search(path)
    if not admin:
        return False
    matched = admin.group(0).lower()
    if "feature" in matched:
        return True
    if "toggle" in matched and OWN_TOGGLE.search(path):
        return False
    if "flag" in matched and CONTENT_FLAG.search(path):
        return False
    return True


def run(project: Project, routes: List[Route], add: Add) -> None:
    files = [f for f in project.files if f.text is not None and not f.is_test and not f.is_example]
    GUARD.run("<project>", "password changes", _password_changes, project, routes, add)
    GUARD.run("<project>", "tenant scoping", _tenant_scoping, project, files, routes, add)
    # no roles anywhere in the code: every signed-in user is the admin, so there is no role to check
    roles = any(H.ANY_ROLE.search(f.text or "") for f in files if f.kind in ("py", "js", "html") or f.rel.endswith(CODE_EXTS))
    for r in routes:
        if roles and _is_admin_or_flag_route(r.path) and r.has_auth and not ROLE_CHECK.search(r.body) \
                and set(m.upper() for m in r.methods) & {"POST", "PUT", "PATCH", "DELETE"}:
            add(r.file, r.line, "AUTH017", f"{r.path} changes admin or feature-flag state, and any signed-in user can call it: "
                                           "nothing checks a role.")
    for sf in files:
        if sf.kind == "js":
            GUARD.run(sf.rel, "server action secrets", _server_actions, sf, add)
        if sf.kind in ("py", "js") and not sf.is_client:
            GUARD.run(sf.rel, "client-supplied role", _client_role, sf, add)


def _client_role_signing_oracle(sf: SourceFile, add: Add) -> None:
    """Flag signing/token-minting endpoints accepting a caller-supplied role (Pydantic model or dict)."""
    import ast

    from .files import py_tree

    if sf.kind != "py":
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    sign_fn_re = re.compile(r"(?i)^(?:sign|seal|issue_token|mint|create_token|hmac|new)(?:_\w+)?$")
    role_attr_re = re.compile(r"(?i)^(?:role|roles|caller_tier|trust_tier|tier|is_admin|admin|privilege|clearance)$")
    admin_check_re = re.compile(r"(?i)(?:is_admin|require_role|has_role|require_admin|current_user\.role|session\.role|superuser|permission)")
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_src = ast.unparse(fn)
        if admin_check_re.search(fn_src):
            continue
        # Parameters representing client request payloads
        params = {a.arg for a in (*fn.args.args, *fn.args.kwonlyargs) if a.arg not in ("self", "cls", "db", "session")}
        role_vars: Set[str] = {p for p in params if role_attr_re.match(p)}
        for st in ast.walk(fn):
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                tgt = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else (st.target if isinstance(st, ast.AnnAssign) else None)
                if isinstance(tgt, ast.Name) and _is_client_role_expr(st.value, params, role_attr_re):
                    role_vars.add(tgt.id)
        for call in ast.walk(fn):
            if not isinstance(call, ast.Call):
                continue
            cname = call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id if isinstance(call.func, ast.Name) else ""
            if not sign_fn_re.match(cname):
                continue
            if _call_uses_client_role(call, params, role_vars, role_attr_re):
                add(sf, call.lineno, "AUTH019",
                    f"`{cname}()` signs or mints a token with a caller-supplied role in `{fn.name}` without verifying caller authority.")
                return


_CLIENT_RECEIVERS = frozenset({"request", "req", "body", "payload", "data", "json", "form"})


def _root_name(node) -> str:
    import ast

    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Call):
        return _root_name(cur.func)
    return cur.id if isinstance(cur, ast.Name) else ""


def _is_client_role_expr(expr, params: Set[str], role_attr_re: "re.Pattern[str]") -> bool:
    import ast

    allowed = params | _CLIENT_RECEIVERS
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id in params:
        return bool(role_attr_re.match(expr.attr))
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and expr.args:
        if isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str) and role_attr_re.match(expr.args[0].value):
            return _root_name(expr.func.value) in allowed
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str):
        if role_attr_re.match(expr.slice.value):
            return _root_name(expr.value) in allowed
    return False


def _call_uses_client_role(call, params: Set[str], role_vars: Set[str], role_attr_re: "re.Pattern[str]") -> bool:
    import ast

    for kw in call.keywords:
        if kw.arg and role_attr_re.match(kw.arg):
            if isinstance(kw.value, ast.Name) and kw.value.id in role_vars:
                return True
            if _is_client_role_expr(kw.value, params, role_attr_re):
                return True
    for arg in call.args:
        if isinstance(arg, ast.Name) and arg.id in role_vars:
            return True
        if _is_client_role_expr(arg, params, role_attr_re):
            return True
    return False


def _client_role(sf: SourceFile, add: Add) -> None:
    v = sf.cache.get("views")
    code = v.code if v is not None else (sf.text or "")
    if "role" not in code.lower() and "admin" not in code.lower() and "tier" not in code.lower():
        return
    _client_role_signing_oracle(sf, add)
    hit = CLIENT_ROLE_CHECK.search(code)
    if hit is None:
        for m in finditer(CLIENT_ROLE_VAR, code):
            names = [m.group(1)] if m.group(1) else re.findall(r"(?i)\b\w*(?:role|admin)\b", m.group(2) or "")
            for name in names:
                hit = re.compile(r"\b%s\b\s*(?:===?|!==?)|\bif\s*\(?\s*(?:not\s+|!\s*)?%s\b" % (name, name)).search(code, m.end())
                if hit:
                    break
            if hit:
                break
    # `req.body.role === 'admin' && req.user.role !== 'admin'`: a requested role checked against the server's own
    if hit and not SERVER_ROLE.search(code, max(0, hit.start() - 300), hit.end() + 300):
        add(sf, sf.line_at(hit.start()), "AUTH019", "A role or admin flag taken from the request decides access; the "
                                                    "client sets it, so any user can claim to be an admin.")


def _password_changes(project: Project, routes: List[Route], add: Add) -> None:
    code = "\n".join(f.text or "" for f in project.files if f.kind in ("py", "js") and not f.is_test)
    if SELF_REVOKING.search(code) or REVOKE.search(code):
        return  # sessions are dropped somewhere (or by the framework); per route that is too fine to tell
    for r in routes:
        if PASSWORD_ROUTE.search(r.path + " " + r.body[:300]) and PASSWORD_WRITE.search(r.body):
            add(r.file, r.line, "AUTH015", f"{r.path} sets a new password but keeps every existing session and refresh token "
                                           "valid, so whoever had the account stays signed in.")


def _tenant_tables(project: Project) -> Set[str]:
    tables: Set[str] = set()
    for sf in project.files:
        text = sf.text or ""
        if sf.kind == "sql" or sf.rel.endswith(".sql"):
            for m in finditer(SQL_TABLE, text):
                if TENANT_COL.search(m.group(2)):
                    tables.add(m.group(1).lower())
        elif sf.rel.endswith(".prisma"):
            for m in finditer(PRISMA_MODEL, text):
                if TENANT_COL.search(m.group(2)):
                    tables.add(m.group(1).lower())
        elif sf.kind == "py" and not sf.is_test:
            for m in finditer(PY_MODEL, text):
                if TENANT_COL.search(m.group(2)):
                    tables.add(m.group(1).lower())
    return tables


def _tenant_scoping(project: Project, files: List[SourceFile], routes: List[Route], add: Add) -> None:
    tables = _tenant_tables(project)
    if not tables:
        return
    rls = any(RLS.search(f.text or "") for f in project.files if f.rel.endswith(".sql"))
    names = "|".join(sorted(re.escape(t) for t in tables))
    touch = re.compile(
        r"(?i)(?:\b(?:%s)s?\s*\.\s*(?:objects\s*\.\s*)?%s\s*\(|\b(?:query|select|filter)\s*\(\s*(?:%s)\b"
        r"|\.from\s*\(\s*['\"`](?:%s)s?['\"`]\s*\)|\b(?:from|into|update)\s+\"?(?:%s)s?\"?\b)"
        % (names, DB_TOUCH, names, names, names))
    for r in routes:
        if not r.has_auth or TENANT_WORD.search(r.body):
            continue
        m = touch.search(r.body)
        if not m or (rls and ".from(" in m.group(0)):
            continue  # Supabase queries under row level security are filtered by the database
        add(r.file, r.line, "AUTH016", f"{r.path} queries a tenant-scoped table without filtering by tenant, so users "
                                       "can read or change other organizations' rows.")


def _server_actions(sf: SourceFile, add: Add) -> None:
    v = sf.cache.get("views")
    if v is None or "use server" not in (sf.text or ""):
        return
    code = v.code
    if USE_SERVER_FILE.search(sf.text or ""):
        for m in finditer(RETURN_SECRET, code):
            add(sf, sf.line_at(m.start()), "FE008", f"A server action returns `{m.group(1)}`; every client that calls it "
                                                    "receives the secret.")
    secrets: Dict[str, str] = {}
    for m in finditer(re.compile(r"\b(?:const|let)\s+(\w+)\s*=\s*process\.env\.(?!NEXT_PUBLIC_)(\w*(?:KEY|SECRET|TOKEN|PASSWORD|PRIVATE)\w*)"), code):
        secrets[m.group(1)] = m.group(2)
    if not secrets:
        return
    for m in finditer(INLINE_ACTION, code):
        brace = code.find("{", m.start())
        body = code[brace:brace + 2000]
        for name, env in secrets.items():
            if re.search(r"\b%s\b" % re.escape(name), body):
                add(sf, sf.line_at(m.start()), "FE008",
                    f"An inline server action closes over `{name}` ({env}); Next.js sends closed-over values to the "
                    "browser (encrypted) and back. Read the secret inside the action instead.")
                break
