"""The per-route authorization model (all rules experimental).

For each request handler (every Route the framework scanners found, plus Django function views), infer:

- the resources it loads or changes: an ORM get, filter, update or delete (Django ORM, SQLAlchemy, Flask-SQLAlchemy,
  Prisma, Mongoose, Sequelize, Drizzle, GORM) whose condition uses an id from the request, with the operation (read,
  write, delete), the variable it is bound to, and whether the query itself is scoped to the caller (an owner or user
  key next to the caller's identity) or to a tenant (a workspace, organization or tenant key);
- the principal checks that guard it: authentication, role or scope checks (decorators, dependencies, middleware,
  inline `is_admin` tests), and ownership comparisons on a loaded record (`obj.owner_id != user.id`) or access-check
  calls that take it (`check_access(user, project)`).

Three inconsistencies are reported, each with the lines that show it:

AUTH030 a record is read or changed by a request id with no owner or tenant condition and no check after it, while
        sibling handlers on the same model do scope it (for a read: a sibling read; for a write or delete: any sibling).
        Handlers with a role check are left out: an admin endpoint may act on any record.
AUTH031 the handler checks that the caller owns one record, then changes a record of another model loaded by another
        request id, without tying it to the checked one (`Card.board_id == board.id`) or checking it.
AUTH032 a handler deletes a record without a role check, while most sibling handlers that change the same model
        (at least two) do check a role.

The model rides along in `vibeaudit routes` (route matrix column `authz`). Findings land on the query line (AUTH030,
AUTH031), where the fix goes, or on the handler (AUTH032).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from .files import Project, SourceFile
from .model import Route

Add = Callable[..., None]

# ------------------------------------------------------------------------------------------------ resource accesses
ACCESS = [re.compile(p) for p in (
    # Django ORM, get_object_or_404
    r"\b(?P<model>[A-Z]\w*)\.objects(?:\s*\.\s*\w+\s*\([^()]*\))*\s*\.\s*(?P<op>get|filter|exclude|update|delete"
    r"|get_or_create|update_or_create)\s*\(",
    r"\bget_object_or_404\s*\(\s*(?P<model>[A-Z]\w*)\s*,",
    # Flask-SQLAlchemy, SQLAlchemy session / 2.0 core
    r"\b(?P<model>[A-Z]\w*)\.query\s*\.\s*(?P<op>get|get_or_404|filter_by|filter|first_or_404)\s*\(",
    r"\.\s*query\s*\(\s*(?P<model>[A-Z]\w*)\s*\)",
    r"\.\s*(?P<op>get|get_one)\s*\(\s*(?P<model>[A-Z]\w*)\s*,",
    r"(?<![.\w])(?P<op>select|update|delete)\s*\(\s*(?P<model>[A-Z]\w*)\s*\)",
    # Prisma, Drizzle, TypeORM
    r"\b(?:prisma|db|tx|client)\s*\.\s*(?P<model>[a-z]\w*)\s*\.\s*(?P<op>findUnique\w*|findFirst\w*|update\w*|delete\w*"
    r"|upsert)\s*\(",
    r"\b(?:db|tx)\s*\.\s*(?P<op>update|delete)\s*\(\s*(?P<model>[a-z]\w*)\s*\)",
    r"\b(?:db|tx)\s*\.\s*(?P<op>select)\s*\([^()]{0,120}\)\s*\.\s*from\s*\(\s*(?P<model>[a-z]\w*)\s*\)",
    r"\b(?:db|tx)\s*\.\s*query\s*\.\s*(?P<model>[a-z]\w*)\s*\.\s*(?P<op>findFirst|findMany)\s*\(",
    r"\b(?P<model>[a-z]\w{1,25}?)(?:Repo|Repository)\s*\.\s*(?P<op>findOne\w*|update|delete|softDelete|remove)\s*\(",
    # Mongoose, Sequelize, model helpers
    r"\b(?P<model>[A-Z]\w*)\s*\.\s*(?P<op>findById\w*|findByPk|findOne\w*|deleteOne|updateOne|destroy|update"
    r"|replaceOne)\s*\(",
    # GORM: db.First(&t, id), db.Delete(&Ticket{}, id), db.Where(...).First(&t), db.Model(&t).Update(...)
    r"\.\s*(?P<op>First|Take|Last|Delete|Save|Updates?|UpdateColumns?)\s*\(\s*&(?P<model>\w+)(?:\s*\{\s*\})?",
)]
# people are looked up by id on purpose (profiles, mentions): owning a user record is not the caller's scope
PEOPLE = {"user", "profile", "account", "member", "person", "customuser", "authuser"}
# the tenant object itself is often public by slug (an organizer's page); a read of it is not a cross-tenant read
TENANTS = {"group", "organizer", "organization", "organisation", "org", "tenant", "workspace", "team", "company"}
NOT_MODELS = {"Object", "Array", "JSON", "Promise", "Math", "Date", "Number", "String", "Reflect", "Response",
              "NextResponse", "Request", "Map", "Set", "URL", "Buffer", "Symbol", "React", "Http", "HTTPException"}
DELETE_OP = re.compile(r"(?i)delete|destroy|remove")
WRITE_OP = re.compile(r"(?i)update|save|upsert|replace|set\b|create")
GO_VAR = re.compile(r"\bvar\s+(\w+)\s+\[?\]?\*?(?:\w+\.)?([A-Z]\w*)|\b(\w+)\s*:=\s*&?(?:\w+\.)?([A-Z]\w*)\s*\{")
BOUND = re.compile(r"(?:\b(?:const|let|var)\s+|^\s*)([A-Za-z_$][\w$]*)\s*(?::=|=)\s*(?:await\s+)?[^=;]*$")

# ------------------------------------------------------------------------------------------------ principal checks
USER_KEY = re.compile(r"(?i)\b\w{0,20}(?:user|owner|author|creator|created_?by|account|member|profile)(?:_?id)?\b")
TENANT_KEY = re.compile(r"(?i)\b\w{0,10}(?:tenant|org|organi[sz]ation|workspace|team|company|project|space)_?id\b"
                        r"|\b(?:tenant|organi[sz]ation|workspace|team|company)\b")
IDENTITY = re.compile(r"(?i)\b(?:req|request|ctx|context|event|g|locals|c)\s*\.\s*(?:state\s*\.\s*|locals\s*\.\s*)?"
                      r"(?:user|auth|session|principal|claims)\b|\bcurrent_?user\w*|\bcurrentUser\w*|\bsession\b"
                      r"|\bauth\s*\(|\bget_jwt_identity\b|\bprincipal\b|\bclaims\b|\buser\s*\.\s*(?:id|pk|_id|uid|sub)\b"
                      r"|\buser_?id\s*\(|\bme\b|\bviewer\b")
ROLE = re.compile(
    r"(?i)\b(?:roles?_required|requires?_?(?:roles?|admin|permissions?|scopes?|perms?|staff|superuser)|has_?(?:roles?"
    r"|permissions?|perms?|scopes?|any_?role|authority)|permission_required|permission_classes\s*=\s*\[[^\]]*(?:admin|staff|superuser|role|scope)|admin_?(?:required|only)"
    r"|is_?(?:admin|staff|superuser)|IsAdmin\w*|staff_member_required|superuser_required|check_?(?:roles?|permissions?"
    r"|perms?|scopes?|admin)|ensure_?(?:admin|role|permission)\w*|role checked)\b|@\s*Roles\b|\bscopes\s*=|"
    r"\bauthorize\s*\(\s*['\"]|\brole\s*(?:===?|!==?|\bin\b)|\.roles?\s*(?:===?|!==?|\.\s*includes|\bin\b)"
    r"|\bRoles?\s*\.\s*[A-Z]\w*|\bPermissions?\s*\.\s*[A-Z]\w*"
    # a project decorator named for a guard: `@admin_or_owner_required`, `@decorators.moderators_only`
    r"|@[ \t]*[\w.]{0,60}(?:admin|owner|moderator|staff|role|permission|perm|superuser)\w{0,40}"
    # a dependency or middleware named for one: `Depends(get_current_active_superuser)`, `requireAdminOrOwner`
    r"|\b(?:Depends|Security)\s*\(\s*[\w.]{0,60}(?:admin|superuser|staff|role|permission|scope)\w{0,40}")
OWN_FIELD = re.compile(r"(?:owner|user|author|creator|created_?by|tenant|org|organi[sz]ation|workspace|team"
                       r"|account|member)\w*", re.I)
COMPARE = re.compile(r"!==?|===?|\bis\s+not\b|\bnot\s+in\b|\bin\b")
GUARD_CALL = re.compile(r"(?i)\b\w{0,30}(?:access|permission|perms?|owner|ownership|authori[sz]e|allowed|can_\w+|member"
                        r"|visible|policy)\w{0,30}\s*\(")
REQUEST = re.compile(r"\b(?:req|request|ctx|c|r)\s*\.\s*(?:query|params|body|args|form|json|data|files|URL|FormValue"
                     r"|PostFormValue|Param|Query|PostForm|DefaultQuery|Bind\w*|ShouldBind\w*|get_json|values|GET|POST"
                     r"|path_params|query_params|match_info|kwargs)\b|\$_(?:GET|POST|REQUEST)\b|\bmux\.Vars\b"
                     r"|\bchi\.URLParam\b|\bparams\s*\.\s*\w|\bsearchParams\b|\bself\.kwargs\b")
# `user=user`, `owner_id: me.id`: an owner key set from a name for the caller
OWNER_PAIR = re.compile(r"(?i)\b\w{0,20}(?:user|owner|author|creator)\w{0,10}\s*(?:==|=|:)\s*[\w.]{0,40}"
                        r"(?:user|owner|me|caller|principal|account|viewer)\w{0,10}\b")
# the request and the caller themselves are never a record id
NOT_IDS = {"request", "req", "ctx", "c", "r", "context", "user", "current_user", "currentUser", "session", "self", "g"}
BY_ID = re.compile(r"(?i)\b(?:id|pk|uuid|_id)\b|[a-z0-9]_?id\b|[a-z]Id\b|findById|findByPk|\.\s*get(?:_one)?\s*\(\s*[A-Z]\w*\s*,"
                   r"|\.\s*(?:First|Take|Last)\s*\(|get_or_404\s*\(")
PATH_PARAM = re.compile(r"\{(\w+)(?::[^}]*)?\}|<(?:\w+:)?(\w+)>|:(\w+)|\[(?:\.\.\.)?(\w+)\]")
PY_DEF = re.compile(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(([^)]*)\)", re.M)
DJANGO_VIEWS = re.compile(r"(?:^|/)views?(?:/|\.py$)")
DJANGO_AUTH = re.compile(r"@\s*(?:\w+\.)?(?:login_required|permission_required|staff_member_required|user_passes_test"
                         r"|api_view|permission_classes)\b|LoginRequiredMixin|PermissionRequiredMixin|IsAuthenticated")
DJANGO_CBV_CLASS = re.compile(
    r"^class\s+(\w+)\s*\(([^)]{1,240})\)\s*:", re.M
)
DJANGO_CBV_BASE = re.compile(
    r"\b(?:APIView|GenericAPIView|ViewSet|ModelViewSet|ReadOnlyModelViewSet|Retrieve\w*APIView|Update\w*APIView"
    r"|Destroy\w*APIView|DetailView|UpdateView|DeleteView|View)\b"
)
DJANGO_CBV_METHOD = re.compile(
    r"^[ \t]+def\s+(get|post|put|patch|delete|get_object|get_queryset)\s*\(\s*self\b([^)]*)\)", re.M
)


@dataclass
class Access:
    model: str  # normalized: lowercase, no separators, no plural s
    name: str  # as written
    op: str  # read | write | delete
    line: int
    text: str
    var: Optional[str]
    ids: Set[str]  # request ids its condition uses
    scope: Optional[str]  # owner | tenant | None
    checked_line: int = 0  # a check after the load that compares the record with the caller
    file: str = ""  # non-empty when the ORM access lives in a delegated service/repository helper

    def guarded(self) -> bool:
        return bool(self.scope or self.checked_line)


@dataclass
class Handler:
    file: str
    line: int
    name: str
    methods: List[str]
    path: str
    framework: str
    has_auth: bool
    lines: List[Tuple[int, str]]  # (file line, text)
    accesses: List[Access] = field(default_factory=list)
    roles: List[Tuple[int, str]] = field(default_factory=list)
    checks: List[Tuple[int, str, str]] = field(default_factory=list)  # (line, checked variable or id, text)
    route: Optional[Route] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"resources": [{"model": a.name, "op": a.op, "line": a.line, "ids": sorted(a.ids), "scope": a.scope,
                               "checked_line": a.checked_line or None} for a in self.accesses],
                "roles": [{"line": n, "expression": t} for n, t in self.roles],
                "owner_checks": [{"line": n, "object": v, "expression": t} for n, v, t in self.checks]}


def _norm(name: str) -> str:
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    return n[:-1] if len(n) > 3 and n.endswith("s") and not n.endswith("ss") else n


def _statement(text: str, start: int, open_at: int, limit: int = 600) -> str:
    """From `start` through the balanced call at `open_at` and any chained `.x(...)` calls."""
    i, depth = open_at, 0
    end = min(len(text), open_at + limit)
    while i < end:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth <= 0:
                m = re.match(r"\s*\.\s*\w+\s*\(", text[i + 1:i + 80])
                if not m:
                    return text[start:i + 1]
                i += m.end()
                depth = 1
        i += 1
    return text[start:end]


def _constraint(stmt: str) -> str:
    """The part of a query that selects the record, without the values it writes."""
    stmt = re.split(r"\bdata\s*:|\)\s*\.\s*(?:update|save|Update\w*|set)\s*\(", stmt, maxsplit=1)[0]
    m = re.search(r"\b(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|replaceOne)\s*\(", stmt)
    if m:  # Mongoose: the first argument is the filter, the second the update
        depth, i = 0, m.end() - 1
        while i < len(stmt):
            depth += stmt[i] in "([{"
            depth -= stmt[i] in ")]}"
            if depth == 1 and stmt[i] == ",":
                return stmt[:i]
            i += 1
    return stmt


def _words(text: str) -> Set[str]:
    return set(re.findall(r"[A-Za-z_$][\w$]*", text))


def _vars(text: str) -> Set[str]:
    """Names used as variables: not attribute names (`x.id` gives `x`, not `id`)."""
    # not keys or keyword names either: `{ id: x }`, `filter(pk=x)` use x, not id or pk
    return set(re.findall(r"(?<![\w$.])(?<!->)[A-Za-z_$][\w$]*(?![\w$])(?!\s*:(?![:=]))(?!\s*=(?!=))", text))


class _Index:
    """Per file: stripped-line prefix -> line numbers, to place a handler's text back in its file."""

    def __init__(self) -> None:
        self.cache: Dict[str, Tuple[List[str], Dict[str, List[int]]]] = {}

    def get(self, sf: SourceFile) -> Tuple[List[str], Dict[str, List[int]]]:
        got = self.cache.get(sf.rel)
        if got is None:
            lines = (sf.text or "").split("\n")
            idx: Dict[str, List[int]] = {}
            for n, ln in enumerate(lines, 1):
                key = ln.strip()[:40]
                if key:
                    idx.setdefault(key, []).append(n)
            got = self.cache[sf.rel] = (lines, idx)
        return got


def _place(index: _Index, sf: SourceFile, body: str, hint: int) -> List[Tuple[int, str]]:
    """The body's lines with their file line numbers (a route body is a slice of the file, sometimes after a
    registration line taken from elsewhere; JS bodies have comments blanked)."""
    lines, idx = index.get(sf)
    out: List[Tuple[int, str]] = []
    prev = 0
    for raw in body.split("\n"):
        key = raw.strip()[:40]
        cands = [n for n in idx.get(key, []) if lines[n - 1].strip().startswith(raw.strip()[:40])] if key else []
        n = 0
        if cands:
            after = [c for c in cands if c > prev]
            n = min(after, key=lambda c: c - prev) if prev and after else min(cands, key=lambda c: abs(c - hint))
        elif prev:
            n = prev + 1
        if n:
            out.append((n, lines[n - 1] if n <= len(lines) else raw))
            prev = n
    return out


def _request_names(h: Handler, ids: List[str]) -> Set[str]:
    names = set(ids) - NOT_IDS
    for _n, text in h.lines:
        if len(text) > 400:
            continue
        m = re.match(r"\s*(?:const|let|var)?\s*\{?\s*([\w$, ]+?)\s*\}?\s*(?::=|=)(?!=)(.*)", text)
        rhs = m.group(2) if m else ""
        if m and (REQUEST.search(rhs) or re.search(r"\b(?:req|request)\s*\.\s*json\s*\(", rhs)
                  or (_vars(rhs) & names and not any(rx.search(rhs) for rx in ACCESS))):  # an id, not a loaded record
            names |= {x.strip() for x in m.group(1).split(",") if x.strip()}
    return names - NOT_IDS


MAX_CALLEE_DEPTH = 6


def _has_trusted_principal(expr: str, untrusted_vars: Set[str]) -> bool:
    """True when `expr` references a verified principal/identity rather than request-controlled input."""
    if REQUEST.search(expr):
        return False
    if IDENTITY.search(expr):
        return True
    vs = _vars(expr)
    if vs and vs <= untrusted_vars:
        return False
    return bool(re.search(r"(?i)\b(?:owner|caller|tenant)(?:_?id)?\b", expr)) and not (vs & untrusted_vars)


def _query_scope(cond: str, used: Set[str]) -> Optional[str]:
    """Classify query owner/tenant scoping after stripping predicates driven by request-supplied ids."""
    rest = cond
    if used:
        used_alt = "|".join(map(re.escape, sorted(used)))
        # Remove `owner_id=<req_var>` / `user_id: <req_var>` pairs whose RHS is request-controlled.
        rest = re.sub(
            rf"(?i)\b\w{{0,20}}(?:user|owner|author|creator|tenant|org|workspace|team)\w{{0,10}}\s*(?:==|=|:)\s*(?:{used_alt})\b",
            "",
            rest,
        )
        rest = re.sub(rf"(?<![\w$.])(?:{used_alt})\b", "", rest)
    if IDENTITY.search(rest) or OWNER_PAIR.search(rest) or GUARD_CALL.search(rest):
        return "owner"
    if TENANT_KEY.search(rest):
        return "tenant"
    return None


def _is_trusted_post_check(line: str, var: str, req: Set[str]) -> bool:
    v = re.escape(var)
    if re.search(GUARD_CALL.pattern + rf"[^)]*\b{v}\b", line):
        return True
    if re.search(rf"\b{v}\s*\??\.\s*\w+\s*\([^)]*\b(?:request\.user|req\.user|user|current_user|currentUser)\b", line):
        return True
    if re.search(rf"\b\w+\s*\((?=[^)]*\b{v}\b)(?=[^)]*\b(?:request|req|user|current_user|ctx)\b)", line):
        return True
    if re.search(rf"\b{v}\s*\??(?:\.|\[|->)\s*['\"]?{OWN_FIELD.pattern}", line, re.I):
        # Comparing `obj.owner_id == req_user_id` is NOT an ownership check unless a trusted identity is present.
        if IDENTITY.search(line):
            return True
        rhs_match = COMPARE.search(line)
        if rhs_match:
            other_side = line[rhs_match.end():] if var in line[:rhs_match.start()] else line[:rhs_match.start()]
            other_ids = set(re.findall(r"(?<![\w$.])(?<!->)[A-Za-z_$][\w$]*(?![\w$])", other_side))
            if REQUEST.search(other_side) or (other_ids & req):
                return False
        return True
    return False


def _analyse(h: Handler, ids: List[str]) -> None:
    # comment lines are blanked (a commented-out query is not an access); line numbers stay
    h.lines = [(n, "" if re.match(r"\s*(?:#|//|/?\*)", t) else t) for n, t in h.lines]
    text = "\n".join(t for _n, t in h.lines)
    starts = []
    pos = 0
    for _n, t in h.lines:
        starts.append(pos)
        pos += len(t) + 1
    def line_of(off: int) -> int:
        i = max(0, sum(1 for s in starts if s <= off) - 1)
        return h.lines[i][0]
    req = _request_names(h, ids)
    go_types = {}
    for m in GO_VAR.finditer(text):
        go_types[m.group(1) or m.group(3)] = m.group(2) or m.group(4)
    seen: Set[int] = set()
    for rx in ACCESS:
        for m in rx.finditer(text):
            name = m.group("model")
            if name in NOT_MODELS:
                continue
            line_start = text.rfind("\n", 0, m.start()) + 1
            if line_of(m.start()) in seen:
                continue
            open_at = text.find("(", m.start(), m.end() + 1) if "(" in m.group(0) else -1
            stmt = _statement(text, m.start(), open_at) if open_at >= 0 else text[m.start():text.find("\n", m.end())]
            prefix = text[max(line_start, m.start() - 300):m.start()]
            go = m.group(0).lstrip(".").lstrip()[:1].isupper() and "&" in m.group(0)
            var = None
            if go:
                var = name if not m.group(0).rstrip().endswith("}") else None
                name = go_types.get(name, name if name[:1].isupper() else "")
                if not name:
                    continue
                cond = _constraint(prefix + stmt)
            else:
                bm = BOUND.search(prefix)
                var = bm.group(1) if bm else None
                cond = _constraint(stmt)
            used = {w for w in _vars(cond) if w in req}
            if not used and not REQUEST.search(cond):
                continue
            op_text = (m.groupdict().get("op") or "") + " " + stmt
            op = "delete" if DELETE_OP.search(op_text) else "write" if WRITE_OP.search(op_text) else "read"
            if op == "read" and not BY_ID.search(cond):
                continue  # a read by slug or name is usually a public page
            scope = _query_scope(cond, used)
            seen.add(line_of(m.start()))
            h.accesses.append(Access(_norm(name), name, op, line_of(m.start()), " ".join(stmt.split())[:160], var,
                                     used or {"request"}, scope))
    h.accesses.sort(key=lambda a: a.line)
    # what happens to a loaded record later: changed, deleted, or compared with the caller
    for a in h.accesses:
        if not a.var:
            continue
        v = re.escape(a.var)
        for n, t in h.lines:
            if n <= a.line:
                continue
            if re.search(rf"(?:\b(?:delete|remove|destroy|Delete)\w*\s*\(\s*&?{v}\b|\b{v}\s*\.\s*(?:delete|destroy|remove"
                         rf"|deleteOne)\s*\()", t):
                a.op = "delete"
            elif a.op == "read" and re.search(rf"\b{v}\s*\.\s*(?:save|update\w*|set|assign)\s*\(|\b{v}\s*\.\s*\w+\s*=[^=]"
                                              rf"|Model\s*\(\s*&?{v}\s*\)\s*\.\s*Update|\.Save\s*\(\s*&?{v}\b", t):
                a.op = "write"
            if not a.checked_line and re.search(rf"\b{v}\b", t) and _is_trusted_post_check(t, a.var, req):
                a.checked_line = n
                h.checks.append((n, a.var, " ".join(t.split())[:160]))
    # access checks that take a request id: `check_access(user, project_id)`
    for n, t in h.lines:
        for gm in GUARD_CALL.finditer(t):
            args = _vars(t[gm.end():gm.end() + 160].split(")")[0])
            for i in args & req:
                h.checks.append((n, i, " ".join(t.split())[:160]))
    for n, t in h.lines:
        rm = ROLE.search(t)
        if rm:
            h.roles.append((n, " ".join(rm.group(0).split())))


def _route_handlers(project: Project, routes: Iterable[Route], index: _Index) -> List[Handler]:
    out = []
    for r in routes:
        sf = project.get(r.file)
        if sf is None or sf.text is None or not r.body:
            continue
        placed = _place(index, sf, r.body, r.line)
        if not placed:
            continue
        h = Handler(r.file, r.line, "", list(r.methods), r.path, r.framework, r.has_auth, placed, route=r)
        ids = [next(g for g in m.groups() if g) for m in PATH_PARAM.finditer(r.path)] + list(r.params)
        _analyse(h, ids)
        if not h.roles:  # middleware and decorators that the body places outside the handler's own lines
            rm = ROLE.search(r.body)
            if rm:
                h.roles.append((r.line, " ".join(rm.group(0).split())))
        out.append(h)
    return out


def _django_cbv_handlers(sf: SourceFile, lines: List[str], routed: Set[Tuple[str, int]]) -> List[Handler]:
    """Django/DRF class-based views (`class ItemView(APIView): def get(self, request, pk): ...`)."""
    text = sf.text or ""
    out: List[Handler] = []
    for cm in DJANGO_CBV_CLASS.finditer(text):
        bases = cm.group(2)
        if not DJANGO_CBV_BASE.search(bases):
            continue
        cls_line = text.count("\n", 0, cm.start()) + 1
        end = cls_line
        while end < len(lines) and (not lines[end].strip() or lines[end][:1] in (" ", "\t")):
            end += 1
        cls_text = "\n".join(lines[cls_line - 1:end])
        cls_has_auth = bool(DJANGO_AUTH.search(bases) or DJANGO_AUTH.search(cls_text))
        cls_roles = [(cls_line, " ".join(rm.group(0).split())) for rm in [ROLE.search(bases + "\n" + cls_text)] if rm]
        method_verb = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}
        for mm in DJANGO_CBV_METHOD.finditer(cls_text):
            mname = mm.group(1)
            m_line = cls_line + cls_text.count("\n", 0, mm.start())
            if (sf.rel, m_line) in routed:
                continue
            m_indent = len(mm.group(0)) - len(mm.group(0).lstrip())
            m_end = m_line
            while m_end < end and (not lines[m_end].strip() or len(lines[m_end]) - len(lines[m_end].lstrip()) > m_indent):
                m_end += 1
            body = [(n, lines[n - 1]) for n in range(m_line, m_end + 1)]
            params = [p.split(":")[0].split("=")[0].strip() for p in mm.group(2).split(",") if p.strip()]
            ids = [p for p in params if p not in ("request", "args", "kwargs", "format")]
            methods = [method_verb[mname]] if mname in method_verb else ["GET"]
            h = Handler(sf.rel, m_line, f"{cm.group(1)}.{mname}", methods, "", "django", cls_has_auth, body)
            h.roles.extend(cls_roles)
            _analyse(h, ids)
            out.append(h)
    return out


def _django_handlers(project: Project, routed: Set[Tuple[str, int]]) -> List[Handler]:
    """Django function views and class-based views in a views module."""
    out = []
    for sf in project.files:
        if not sf.rel.endswith(".py") or not DJANGO_VIEWS.search(sf.rel) or sf.text is None or "request" not in sf.text:
            continue
        lines = sf.text.split("\n")
        for m in PY_DEF.finditer(sf.text):
            params = [p.split(":")[0].split("=")[0].strip() for p in m.group(3).split(",") if p.strip()]
            if params[:1] != ["request"]:
                continue
            first = sf.text.count("\n", 0, m.start()) + 1
            if (sf.rel, first) in routed:
                continue
            top = first
            while top > 1 and lines[top - 2].lstrip().startswith("@"):
                top -= 1
            end = first
            indent = len(m.group(1))
            while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
                end += 1
            body = [(n, lines[n - 1]) for n in range(top, end + 1)]
            head = "\n".join(t for _n, t in body[: first - top + 1])
            h = Handler(sf.rel, first, m.group(2), _django_methods(m.group(2), "\n".join(t for _n, t in body)), "",
                        "django", bool(DJANGO_AUTH.search(head)), body)
            _analyse(h, params[1:])
            out.append(h)
        out.extend(_django_cbv_handlers(sf, lines, routed))
    return out


def _django_methods(name: str, body: str) -> List[str]:
    found = re.findall(r"request\.method\s*==\s*['\"](\w+)['\"]", body)
    if found:
        return [x.upper() for x in found]
    if re.search(r"(?i)delete|destroy|remove", name):
        return ["DELETE"]
    return ["POST"] if re.search(r"(?i)update|edit|create|move|rename|lock|archive|set|save", name) else ["GET"]


_HELPER_DEF = re.compile(
    r"^(?P<indent>[ \t]*)(?:export\s+)?(?:async\s+)?def\s+(?P<py_name>[A-Za-z_]\w*)\s*\((?P<py_params>[^)]*)\)|"
    r"^(?P<jindent>[ \t]*)(?:export\s+)?(?:async\s+)?function\s+(?P<js_name>[A-Za-z_$][\w$]*)\s*\((?P<js_params>[^)]*)\)\s*(?::[^{=\n]{0,80})?\{|"
    r"^[ \t]*(?:public\s+|private\s+|async\s+|static\s+)*(?P<m_name>[A-Za-z_$][\w$]*)\s*\((?P<m_params>[^)]*)\)\s*(?::[^{=\n]{0,80})?\{",
    re.M,
)


def _lang_group(rel: str) -> str:
    low = rel.lower()
    if low.endswith(".py"):
        return "py"
    if low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return "js"
    return ""


def _helper_index(project: Project) -> Dict[Tuple[str, str], List[Tuple[str, List[str], List[Tuple[int, str]]]]]:
    """Extract non-test Python/JS helper/service/repository functions -> (file, param_names, lines)."""
    out: Dict[Tuple[str, str], List[Tuple[str, List[str], List[Tuple[int, str]]]]] = {}
    skip = {"if", "for", "while", "switch", "catch", "constructor", "return", "get", "post", "put", "patch", "delete",
            "save", "create", "update", "find", "list", "query", "where", "first", "one", "execute", "render", "json",
            "send", "status", "abort", "raise"}
    for sf in project.files:
        lg = _lang_group(sf.rel)
        if not lg or sf.is_test or sf.is_example or not sf.text or "migrations/" in sf.rel:
            continue
        lines = sf.text.split("\n")
        for i, ln in enumerate(lines):
            m = _HELPER_DEF.match(ln)
            if not m:
                continue
            name = m.group("py_name") or m.group("js_name") or m.group("m_name")
            raw_p = m.group("py_params") if m.group("py_name") else (
                m.group("js_params") if m.group("js_name") else m.group("m_params"))
            if not name or name in skip:
                continue
            params = [re.sub(r"^\.\.\.", "", p.split(":")[0].split("=")[0].strip()) for p in (raw_p or "").split(",")]
            params = [p for p in params if p and p not in ("self", "cls")]
            first = i + 1
            body: List[Tuple[int, str]] = [(first, ln)]
            if m.group("py_name"):
                indent = len(m.group("indent") or "")
                j = i + 1
                while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
                    body.append((j + 1, lines[j]))
                    j += 1
            else:
                depth = ln.count("{") - ln.count("}")
                j = i + 1
                while j < len(lines) and depth > 0 and j - i < 120:
                    body.append((j + 1, lines[j]))
                    depth += lines[j].count("{") - lines[j].count("}")
                    j += 1
            if len(body) > 1:
                out.setdefault((lg, name), []).append((sf.rel, params, body))
    return out


def _project_callees(h: Handler, helpers: Dict[Tuple[str, str], List[Tuple[str, List[str], List[Tuple[int, str]]]]],
                     ids: List[str], depth: int = 0, visited: Optional[Set[Tuple[str, int]]] = None) -> None:
    """Link controller -> service -> repo calls so ORM accesses in helpers land on `h`."""
    lg = _lang_group(h.file)
    if depth >= MAX_CALLEE_DEPTH or not lg:
        return
    if visited is None:
        visited = {(h.file, h.line)}
    req = _request_names(h, ids)
    req |= {i for i in ids if i}
    call_rx = re.compile(r"(?:\b[A-Za-z_$][\w$]*\s*\.\s*)?\b([A-Za-z_$][\w$]{2,50})\s*\(([^()\n]{0,200})\)")
    for _n, line_txt in list(h.lines):
        for cm in call_rx.finditer(line_txt):
            cname, arg_txt = cm.group(1), cm.group(2)
            cands = helpers.get((lg, cname))
            if not cands:
                continue
            args = [a.strip() for a in arg_txt.split(",") if a.strip()]
            passed_tainted = [a for a in args if (_vars(a) & req) or REQUEST.search(a)]
            if not passed_tainted:
                continue
            caller_has_identity = any(_has_trusted_principal(a, req) for a in args)
            for cfile, cparams, clines in cands[:2]:
                target_key = (cfile, clines[0][0])
                if target_key in visited:
                    continue
                visited.add(target_key)
                param_ids: List[str] = []
                for idx_a, aval in enumerate(args):
                    if idx_a < len(cparams) and ((_vars(aval) & req) or REQUEST.search(aval)):
                        param_ids.append(cparams[idx_a])
                if not param_ids:
                    continue
                sub_h = Handler(cfile, clines[0][0], cname, list(h.methods), h.path, h.framework, h.has_auth, list(clines), route=h.route)
                _analyse(sub_h, param_ids)
                if not sub_h.accesses and depth + 1 < MAX_CALLEE_DEPTH:
                    _project_callees(sub_h, helpers, param_ids, depth + 1, visited)
                for a in sub_h.accesses:
                    a.file = a.file or cfile
                    if caller_has_identity and any(re.search(r"(?i)\b(?:user|owner|caller|tenant)(?:_?id)?\b", p) for p in cparams):
                        a.scope = a.scope or "owner"
                    h.accesses.append(a)
                h.checks.extend(sub_h.checks)
                h.roles.extend(sub_h.roles)


def handlers(project: Project, routes: Iterable[Route]) -> List[Handler]:
    index = _Index()
    routes = list(routes)
    out = _route_handlers(project, routes, index)
    out += _django_handlers(project, {(r.file, r.line) for r in routes})
    helpers = _helper_index(project)
    for h in out:
        ids = [next(g for g in m.groups() if g) for m in PATH_PARAM.finditer(h.path)] + (list(h.route.params) if h.route else [])
        _project_callees(h, helpers, ids)
    return out


def _mutating(h: Handler) -> bool:
    return any(m in ("POST", "PUT", "PATCH", "DELETE", "ALL") for m in h.methods) or any(a.op != "read" for a in h.accesses)


def _evidence(rule: str, steps: List[Tuple[str, int, str]]) -> Dict[str, Any]:
    return {"authorization": rule, "lines": [{"file": f, "line": n, "note": note} for f, n, note in steps]}


def run(project: Project, routes: List[Route], add: Add, skip: Set[Tuple[str, int]] = frozenset()) -> None:  # type: ignore[assignment]
    hs = handlers(project, routes)
    guarded: Dict[str, Dict[str, List[Tuple[Handler, Access]]]] = {}
    for h in hs:
        for a in h.accesses:
            if a.guarded():
                guarded.setdefault(a.model, {}).setdefault(a.op, []).append((h, a))
    reported: Set[Tuple[str, int]] = set(skip)
    flagged: Set[Tuple[str, int]] = set()  # handlers already reported (AUTH032): one finding per flaw
    # AUTH032: destructive action without the role check its siblings have
    by_model: Dict[str, List[Handler]] = {}
    for h in hs:
        for m in {a.model for a in h.accesses if a.op != "read"}:
            by_model.setdefault(m, []).append(h)
    for h in hs:
        if h.roles or (h.file, h.line) in reported:
            continue
        dels = [a for a in h.accesses if a.op == "delete"]
        if not dels:
            continue
        a = dels[0]
        sibs = [s for s in by_model.get(a.model, []) if s is not h and _mutating(s)]
        with_role = [s for s in sibs if s.roles]
        if len(with_role) < 2 or len(with_role) * 2 <= len(sibs):
            continue
        reported.add((h.file, h.line))
        flagged.add((h.file, h.line))
        add(h.file, h.line, "AUTH032",
            f"This handler deletes {a.name} (line {a.line}) with no role check, while {len(with_role)} of {len(sibs)} "
            f"sibling handlers that change {a.name} check a role (e.g. `{with_role[0].roles[0][1]}` at "
            f"{with_role[0].file}:{with_role[0].roles[0][0]}).",
            evidence=_evidence("AUTH032", [(h.file, a.line, f"delete {a.name}")] +
                               [(s.file, s.roles[0][0], f"sibling role check: {s.roles[0][1]}") for s in with_role[:3]]))
    # AUTH031: checked one object, changed another
    for h in hs:
        if h.roles:
            continue  # an admin-only handler may act on any record
        checked = {a.var for a in h.accesses if a.guarded() and a.var} | {c[1] for c in h.checks}
        checked |= {i for a in h.accesses if a.guarded() for i in a.ids if i != "request"}  # the checked record's id
        if not checked:
            continue
        chk = next((a for a in h.accesses if a.guarded()), None)
        for a in h.accesses:
            af = a.file or h.file
            if a.op == "read" or a.guarded() or (af, a.line) in reported or (a.var and a.var in checked):
                continue
            if chk is None or chk.model == a.model or a.ids & checked or _vars(_constraint(a.text)) & checked:
                continue
            if any(chk.var and re.search(rf"\b{re.escape(chk.var)}\b", t) and a.var and re.search(rf"\b{re.escape(a.var)}\b", t)
                   and COMPARE.search(t) for n, t in h.lines if n > a.line):
                continue  # `if card.board_id != board.id: abort(404)`: tied to the checked record afterwards
            reported.add((af, a.line))
            line = chk.checked_line or chk.line
            chk_file = chk.file or h.file
            add(af, a.line, "AUTH031",
                f"The handler checks that the caller may use {chk.name} ({chk_file}:{line}), then "
                f"{'deletes' if a.op == 'delete' else 'changes'} {a.name} by the request id `{sorted(a.ids)[0]}` without "
                f"tying it to that {chk.name}: a caller who owns any {chk.name} can change another user's {a.name}.",
                evidence=_evidence("AUTH031", [(chk_file, line, f"check on {chk.name}"),
                                               (af, a.line, f"{a.op} {a.name} by {', '.join(sorted(a.ids))}")]))
    # AUTH030: unscoped where siblings scope
    loose_by_model: Dict[str, List[Tuple[Handler, Access]]] = {}
    for h in hs:
        for x in h.accesses:
            if not x.guarded():
                loose_by_model.setdefault(x.model, []).append((h, x))
    for h in hs:
        # with no caller identity anywhere (no auth, no current user) there is nothing to scope to: AUTH001 and
        # AUTH003 report a route that needs authentication
        if h.roles or not (h.has_auth or any(IDENTITY.search(t) for _n, t in h.lines)):
            continue
        for a in h.accesses:
            af = a.file or h.file
            if a.guarded() or a.model in PEOPLE or (a.op == "read" and a.model in TENANTS) or (af, a.line) in reported \
                    or (h.file, h.line) in flagged:
                continue
            g = guarded.get(a.model, {})
            sib = [x for x in (g.get("read", []) if a.op == "read" else [y for v in g.values() for y in v]) if x[0] is not h]
            # the model is scoped as a rule, not by exception: guarded siblings at least match the unguarded ones
            # (same operation; for a write or delete, every change counts)
            ops = ("read",) if a.op == "read" else ("write", "delete")
            same = sum(len(g.get(o, [])) for o in ops)
            loose = sum(1 for x, y in loose_by_model.get(a.model, []) if y.op in ops and y is not a
                        and ((y.file or x.file), y.line) not in reported)  # AUTH031 cases are reported already
            if not sib or (same and same < loose) or (not same and loose > 0):
                continue
            sh, sa = sib[0]
            sf_loc = sa.file or sh.file
            reported.add((af, a.line))
            add(af, a.line, "AUTH030",
                f"{a.name} is {'read' if a.op == 'read' else 'changed' if a.op == 'write' else 'deleted'} by the request "
                f"id `{sorted(a.ids)[0]}` with no owner or tenant condition and no check after it, while "
                f"{len(sib)} sibling handler{'s' if len(sib) > 1 else ''} on {a.name} scope{'' if len(sib) > 1 else 's'} it "
                f"({sf_loc}:{sa.line}): a caller who knows an id reaches another user's record.",
                evidence=_evidence("AUTH030", [(af, a.line, f"{a.op} {a.name} by {', '.join(sorted(a.ids))}"),
                                               (sf_loc, sa.line, f"sibling: {sa.scope or 'checked'} {sa.name}")]))
