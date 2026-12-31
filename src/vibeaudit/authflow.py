"""Authorization flaws found by following a request-controlled id to the query that uses it (all experimental).

AUTH027 object-level authorization (IDOR): an id the request controls reaches a database read, update or delete, the
        query has no owner condition, and nothing after it compares the record with the caller, while the project
        does scope that model by owner elsewhere (another query on it filters by the caller). Python (Django ORM,
        SQLAlchemy, get_object_or_404) and JS/TS (Prisma, Mongoose, Sequelize, model helpers such as
        `Chats.get({...})`), including one hop into a helper that the route calls. An ownership check guarded by
        `if record.owner:` is fail-open and does not count.
AUTH028 tenant isolation: a function receives the caller's workspace, tenant or organization, then loads a record by
        another id without using that scope in the query.
AUTH029 missing authentication by sibling comparison: a sub-app or router that imports the module providing its
        siblings' auth middleware registers state-changing routes without it; a route reads a path parameter that its
        sibling routes pass to an access-check function, and never calls it; a Starlette Route or FastMCP
        custom_route (which skips the server's auth) mounts a state-changing handler that checks no credential, or
        checks it only when a secret is configured.
MCP007  an MCP server served over HTTP whose authentication is off unless configured, bound to every interface.

Findings land on the query or mount line, where the fix goes, not on the route decorator.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import PurePosixPath
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple, Union

from . import heuristics as H
from .files import Project, SourceFile, py_tree, walk
from .lexer import js_views
from .model import Route

Add = Callable[..., None]
Fn = Union[ast.FunctionDef, ast.AsyncFunctionDef]
FN = (ast.FunctionDef, ast.AsyncFunctionDef)

# keys and names that tie a query to the caller (owner) or to the caller's tenant
USER_KEY = re.compile(r"(?i)\b(?:user|users|user_?id|owner|owners|owner_?id|created_?by|author|author_?id|account_?id"
                      r"|fk_user_id|member|members|uid|sub|session_key|creator|creator_?id|profile_?id)\b")
TENANT_KEY = re.compile(r"(?i)\b(?:tenant|tenant_?id|org|org_?id|organi[sz]ation|organi[sz]ation_?id|workspace"
                        r"|workspace_?id|team|team_?id|company|company_?id|project_?id|space_?id)\b")
IDENTITY = re.compile(r"\b(?:request|req|ctx|c|context|res|response)\s*\.\s*(?:user|auth|session|locals|state|context)\b"
                      r"|\bcurrent_user\b|\bcurrentUser\b|\bsession\s*\.\s*user\b|\bg\s*\.\s*user\b|\buserFromSession\b"
                      r"|\bget_current_user\b|\bauth\s*\(\s*\)|\bgetServerSession\b|\buser\s*\.\s*id\b|\buser_id\b|\buserId\b")
GUARD_CALL = re.compile(r"(?i)\b\w{0,40}(?:access|permission|perms?|owner|ownership|authori[sz]e|member|visible|allowed)"
                        r"\w{0,30}\s*\(")
ID_NAME = re.compile(r"(?i)(?:^|_)(?:id|pk|uuid|slug)$|[a-z]Id$|^(?:id|pk|uuid)$")
ADMIN_ONLY = re.compile(r"(?i)\b(?:is_?admin|is_?staff|is_?superuser|require_?admin|admin_?required|ensure_?admin|ROLES\s*\.\s*admin"
                        r"|staff_member_required|superuser_required|IsAdminUser)\b|role\s*[!=]==?\s*['\"](?:super_?)?admin")
CAPABILITY = re.compile(r"(?i)code|token|secret|nonce|otp|invite|hash|key$|state$|ticket")
SCOPE_PARAM = re.compile(r"(?i)^(?:workspace|tenant|org|organi[sz]ation|team|company|space)$")
# `user=request.user`, `owner_id == current_user.id`, `Model.user_id == user.id`: a query that ties a model to the caller
OWNER_FILTER = re.compile(r"(?i)\b(?:user|owner|created_by|author|creator)(?:_?id)?(?:__\w{1,20})?\s*==?\s*"
                          r"(?:request\.user|self\.request\.user|current_user|g\.user|user\b|user_id\b|caller\b|principal\b)")
OWNER_COMPARE = re.compile(r"\.\s*(?:user_?id|owner\w{0,6}|user)\s*[!=]=")
PUBLIC_FILTER = re.compile(r"(?i)\bis_public\b|\bpublic\b|visibility|published|shared")


# =================================================================================================== Python
PY_SOURCE = re.compile(r"\b(?:request|self\.request)\s*\.\s*(?:GET|POST|args|form|json|data|query_params|path_params|values"
                       r"|get_json|files|match_info|rel_url|query)\b|\bself\s*\.\s*kwargs\b|\bkwargs\s*\[|\bself\s*\.\s*data\b"
                       r"|\bvalidated_data\b")
VIEW_SOURCE = re.compile(r"\bself\s*\.\s*(?:kwargs|request)\b")
VIEW_DECORATOR = re.compile(r"(?i)admin|staff|superuser|permission|owner")
PY_SINK_FUNCS = {"get_object_or_404", "get_list_or_404", "aget_object_or_404"}
PY_QUERY_ATTRS = {"get", "filter", "filter_by", "where", "update", "delete", "first", "one", "one_or_none", "get_or_none",
                  "aget", "afilter", "scalar", "scalars", "execute", "exclude", "one_by_id", "get_by_id", "find_by_id",
                  "first_or_404", "get_or_404", "one_or_404", "select_for_update"}


def _name_of(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Call):
        return _name_of(n.func)
    return ""


def _own(fn: Fn) -> Iterator[ast.AST]:
    """Nodes of a function body, not of functions or classes nested in it."""
    todo: List[ast.AST] = list(fn.body)
    while todo:
        n = todo.pop()
        yield n
        todo += [c for c in ast.iter_child_nodes(n) if not isinstance(c, (*FN, ast.ClassDef, ast.Lambda))]


def _names(n: ast.AST) -> Set[str]:
    return {x.id for x in ast.walk(n) if isinstance(x, ast.Name)}


def _src(n: ast.AST) -> str:
    """The expression itself, not the whole lines it spans."""
    try:
        return ast.unparse(n)
    except (ValueError, RecursionError, AttributeError):
        return ""


class _PyIndex:
    def __init__(self, project: Project):
        self.trees: Dict[str, ast.Module] = {}
        self.funcs: Dict[str, List[Tuple[str, Fn]]] = defaultdict(list)
        for f in project.files:
            if f.kind != "py" or f.is_test or f.is_example or not f.text or "migrations/" in f.rel:
                continue
            try:
                tree = py_tree(f)
            except (SyntaxError, ValueError, RecursionError):
                continue
            self.trees[f.rel] = tree
            for n in walk(tree):
                if isinstance(n, FN):
                    self.funcs[n.name].append((f.rel, n))


def _py_query(call: ast.Call) -> Tuple[str, List[ast.AST]]:
    """(model name, nodes holding the query condition) when `call` reads or changes records, else ("", [])."""
    fname = _name_of(call.func)
    if fname in PY_SINK_FUNCS and call.args:
        return _name_of(call.args[0]), [*call.args[1:], *call.keywords]
    if not isinstance(call.func, ast.Attribute) or fname not in PY_QUERY_ATTRS:
        return "", []
    # walk the receiver chain: Model.objects.filter(..).first(), db.query(M).filter(..), session.get(M, x)
    conds: List[ast.AST] = [*call.args, *call.keywords]
    model = ""
    cur: ast.AST = call.func.value
    while True:
        if isinstance(cur, ast.Attribute):
            if cur.attr == "objects" and isinstance(cur.value, ast.Name):
                model = cur.value.id
                break
            cur = cur.value
        elif isinstance(cur, ast.Call):
            inner = _name_of(cur.func)
            if inner in ("query", "select", "delete", "update") and cur.args:
                model = _name_of(cur.args[0])
                break
            if isinstance(cur.func, ast.Attribute) and inner in PY_QUERY_ATTRS | {"objects"}:
                conds += [*cur.args, *cur.keywords]
            cur = cur.func.value if isinstance(cur.func, ast.Attribute) else cur.func
        elif isinstance(cur, ast.Name):
            if fname in ("get", "one_by_id", "get_by_id", "find_by_id") and cur.id[:1].isupper():
                model = cur.id  # Cluster.one_by_id(session, id), Model.get(id)
            elif fname == "get" and call.args and _name_of(call.args[0])[:1].isupper() and cur.id in ("session", "db", "s"):
                model, conds = _name_of(call.args[0]), [*call.args[1:], *call.keywords]
            break
        else:
            break
    return (model, conds) if model and model[:1].isupper() else ("", [])


def _cond_text(conds: List[ast.AST]) -> str:
    return " ".join(f"{c.arg or ''}=" + _src(c.value) if isinstance(c, ast.keyword) else _src(c) for c in conds)


def _py_tainted(fn: Fn, route: Optional[Route], seeds: Set[str]) -> Set[str]:
    tainted = set(seeds)
    if route is not None:
        params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
        tainted |= {p for p in route.params if p in params} | {p for p in params if ID_NAME.search(p) and p in route.path}
    for n in sorted((x for x in _own(fn) if isinstance(x, (ast.Assign, ast.AnnAssign))), key=lambda x: x.lineno):
        value = n.value
        if value is None:
            continue
        if PY_SOURCE.search(_src(value)) or _names(value) & tainted:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                tainted |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
    return tainted


_TRUSTED_PRINCIPAL = re.compile(
    r"\b(?:request|self\.request|req|ctx|c|context|res|response|session|g)\s*\.\s*(?:user|auth|session|locals|state|context)\b"
    r"|\b(?:current_user|currentUser|get_current_user|userFromSession|getServerSession|caller|principal)\b"
)
_OWNER_BINDING = re.compile(
    r"(?i)\b(?:user|owner|created_by|author|creator|tenant|org|workspace|team|account)(?:_?id)?\s*==?\s*"
    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)"
)
_NON_TAINT_ROOTS = frozenset({"self", "request", "current_user", "session", "g", "caller", "principal"})


def _trusted_query_scope(text: str, taint: Set[str]) -> bool:
    """True when query predicate binds ownership/tenant to a trusted principal (not a tainted request value)."""
    if PUBLIC_FILTER.search(text) or _TRUSTED_PRINCIPAL.search(text):
        return True
    if not (USER_KEY.search(text) or IDENTITY.search(text) or TENANT_KEY.search(text)):
        return False
    rhs_vals = _OWNER_BINDING.findall(text)
    if rhs_vals and all((v.split(".", 1)[0] in taint and v.split(".", 1)[0] not in _NON_TAINT_ROOTS) for v in rhs_vals):
        return False
    return True


def _guarded_after(idx: _PyIndex, fn: Fn, var: str, line: int, depth: int = 0) -> Tuple[bool, bool]:
    """(an owner/permission check on `var` after `line`, that check is skipped when the owner field is empty)."""
    fail_open = False
    skip: Set[int] = set()
    bare = re.compile(r"\s*" + re.escape(var) + r"\s*\.\s*\w+\s*") if var else None
    if bare is not None:  # `if o.session_key:` / `if obj.owner_id:` wrapping the comparison: no owner, no check
        for n in _own(fn):
            if isinstance(n, ast.If) and n.lineno > line and bare.fullmatch(_src(n.test)) and USER_KEY.search(_src(n.test)):
                fail_open = True
                skip |= {id(x) for s in n.body for x in ast.walk(s)}
    for n in _own(fn):
        if getattr(n, "lineno", 0) < line or id(n) in skip:
            continue
        if isinstance(n, ast.If) and bare is not None:
            test = _src(n.test)
            if re.search(r"\b" + re.escape(var) + r"\s*\.\s*\w+", test) and (IDENTITY.search(test) or USER_KEY.search(test)) \
                    and not (fail_open and bare.fullmatch(test)):
                return True, False
        if isinstance(n, ast.Call):
            text = _src(n)
            if GUARD_CALL.search(text) and (not var or re.search(r"\b" + re.escape(var) + r"\b", text)):
                return True, False
            if _name_of(n.func) in ("check_object_permissions", "has_perm", "has_object_permission", "authorize"):
                return True, False
            # the record handed to a project helper that checks it (up to 2 hops: delete_helper -> verify_owner)
            if var and any(isinstance(a, ast.Name) and a.id == var for a in n.args):
                for _crel, cfn in idx.funcs.get(_name_of(n.func), [])[:2]:
                    body = _src(cfn)
                    if GUARD_CALL.search(body) or OWNER_FILTER.search(body) or OWNER_COMPARE.search(body):
                        return True, False
                    if depth < 2:
                        params = [a.arg for a in cfn.args.args if a.arg not in ("self", "cls")]
                        pos_args = [a for a in n.args]
                        for pi, pa in enumerate(pos_args):
                            if isinstance(pa, ast.Name) and pa.id == var and pi < len(params):
                                h_guard, _ = _guarded_after(idx, cfn, params[pi], 0, depth=depth + 1)
                                if h_guard:
                                    return True, False
    return False, fail_open


def _node_guards(
    n: ast.AST, used_taint: Set[str], has_admin: bool, has_guard: bool, has_owner: bool, has_ident: bool,
) -> bool:
    if has_admin and isinstance(n, (ast.Name, ast.Attribute, ast.Call, ast.If, ast.Compare)):
        if ADMIN_ONLY.search(_src(n)):
            return True
    if isinstance(n, ast.Call) and has_guard:
        txt = _src(n)
        return bool(GUARD_CALL.search(txt) and ((_names(n) & used_taint) or (has_ident and IDENTITY.search(txt))))
    if isinstance(n, ast.If) and (has_owner or has_guard or has_ident):
        txt = _src(n)
        return bool(
            (has_owner and OWNER_COMPARE.search(txt))
            or (has_guard and GUARD_CALL.search(txt))
            or (has_ident and IDENTITY.search(txt) and (_names(n.test) & used_taint))
        )
    return False


def _caller_guards_args(fn: Fn, used_taint: Set[str], call_line: int) -> bool:
    """True when `fn` enforces admin, guard-call, or owner checks on the arguments or caller before calling callee."""
    if ADMIN_ONLY.search(_src(fn.args)):
        return True
    fn_src = _src(fn)
    has_admin = bool(ADMIN_ONLY.search(fn_src))
    has_guard = bool(GUARD_CALL.search(fn_src))
    has_owner = bool(OWNER_COMPARE.search(fn_src))
    has_ident = bool(IDENTITY.search(fn_src))
    if not (has_admin or has_guard or has_owner or (has_ident and used_taint)):
        return False
    return any(
        getattr(n, "lineno", 0) <= call_line and _node_guards(n, used_taint, has_admin, has_guard, has_owner, has_ident)
        for n in _own(fn)
    )


def _py_scan(project: Project, routes: List[Route], add: Add, idx: Optional[_PyIndex] = None) -> None:
    if idx is None:
        idx = _PyIndex(project)
    if not idx.trees:
        return
    handlers: Dict[int, Route] = {}
    for r in routes:
        tree = idx.trees.get(r.file) if r.lang == "py" else None
        if tree is None:
            continue
        for n in walk(tree):
            if isinstance(n, FN) and min([d.lineno for d in n.decorator_list] + [n.lineno]) <= r.line <= n.lineno:
                handlers[id(n)] = r
                break
    # pass 1: the queries, and the models that some query scopes by the caller
    scoped: Set[str] = set()
    queries: List[Tuple[str, Fn, ast.Call, str, str]] = []
    for rel, tree in idx.trees.items():
        for fn in (n for n in walk(tree) if isinstance(n, FN)):
            for c in _own(fn):
                if isinstance(c, ast.Call):
                    model, conds = _py_query(c)
                    if model:
                        text = _cond_text(conds)
                        queries.append((rel, fn, c, model, text))
                        if OWNER_FILTER.search(text):
                            scoped.add(model)
    # multi-hop (up to 3 hops): helper parameters that routes/callers pass request data to, and whether callers guard
    seeds: Dict[int, Set[str]] = defaultdict(set)
    caller_edges: Dict[int, Dict[int, bool]] = defaultdict(dict)  # callee_id -> {caller_id: directly_guarded}
    all_fns = [(rel, fn) for rel, tree in idx.trees.items() for fn in walk(tree) if isinstance(fn, FN)]
    for _hop in range(3):
        changed = False
        for _rel, fn in all_fns:
            if id(fn) not in handlers and id(fn) not in seeds:
                continue
            taint = _py_tainted(fn, handlers.get(id(fn)), seeds.get(id(fn), set()))
            for c in (x for x in _own(fn) if isinstance(x, ast.Call)):
                for _crel, cfn in idx.funcs.get(_name_of(c.func), [])[:3]:
                    if id(cfn) == id(fn):
                        continue
                    params = [a.arg for a in cfn.args.args if a.arg not in ("self", "cls")]
                    matched_args: Set[str] = set()
                    for i, a in enumerate(c.args):
                        if i < len(params) and (_names(a) & taint or PY_SOURCE.search(_src(a))):
                            matched_args |= _names(a) & taint
                            if params[i] not in seeds[id(cfn)]:
                                seeds[id(cfn)].add(params[i])
                                changed = True
                    for k in c.keywords:
                        if k.arg in params and (_names(k.value) & taint or PY_SOURCE.search(_src(k.value))):
                            matched_args |= _names(k.value) & taint
                            if k.arg not in seeds[id(cfn)]:
                                seeds[id(cfn)].add(k.arg)
                                changed = True
                    if matched_args or any(PY_SOURCE.search(_src(a)) for a in c.args):
                        direct_g = _caller_guards_args(fn, matched_args or taint, c.lineno)
                        caller_edges[id(cfn)][id(fn)] = caller_edges[id(cfn)].get(id(fn), False) or direct_g
        if not changed:
            break
    guarded_by_callers: Set[int] = set()
    for _ in range(3):
        g_changed = False
        for callee_id, edges in caller_edges.items():
            if callee_id in handlers or not edges or callee_id in guarded_by_callers:
                continue
            if all(direct_g or caller_id in guarded_by_callers for caller_id, direct_g in edges.items()):
                guarded_by_callers.add(callee_id)
                g_changed = True
        if not g_changed:
            break
    seen: Set[Tuple[str, int]] = set()
    for rel, fn, c, model, text in queries:
        route = handlers.get(id(fn))
        if route is None and id(fn) in guarded_by_callers:
            continue  # all callers already enforce authorization before delegating to this repository helper
        view_only = route is None and id(fn) not in seeds  # a class-based view method: only the fail-open variant
        if view_only and not VIEW_SOURCE.search(_src(fn)):
            continue
        if route is not None and (ADMIN_ONLY.search(route.body) or H.PUBLIC_PATH.search(route.path)):
            continue
        if any(VIEW_DECORATOR.search(_src(d)) for d in fn.decorator_list):
            continue
        signature = _src(fn.args)  # `Depends(require_permission("manage_users"))`
        if GUARD_CALL.search(signature) or ADMIN_ONLY.search(signature):
            continue
        taint = _py_tainted(fn, route, seeds.get(id(fn), set()))
        cond_names = set(re.findall(r"\w+", text))
        if not (any(ID_NAME.search(n) for n in cond_names & taint) or PY_SOURCE.search(text)):
            continue
        if _trusted_query_scope(text, taint):
            continue
        var = ""  # the variable the record lands in
        for st in _own(fn):
            if isinstance(st, ast.Assign) and any(x is c for x in ast.walk(st.value)) and isinstance(st.targets[0], ast.Name):
                var = st.targets[0].id
        guarded, fail_open = _guarded_after(idx, fn, var, c.lineno)
        key = (rel, c.lineno)
        if guarded or key in seen or (view_only and not fail_open):
            continue
        scope = [a.arg for a in fn.args.args if SCOPE_PARAM.match(a.arg) or (a.arg.endswith("_id") and SCOPE_PARAM.match(a.arg[:-3]))]
        if fail_open:
            seen.add(key)
            add(rel, c.lineno, "AUTH027",
                f"{model} is loaded by an id from the request, and its owner check only runs when the record has an "
                "owner set: a record with an empty owner field is served to anyone who has its id.")
        elif scope and not any(re.search(r"\b" + s + r"\b", text) for s in scope):
            seen.add(key)
            add(rel, c.lineno, "AUTH028",
                f"{model} is loaded by an id from the request without the `{scope[0]}` this function was given, so a "
                "caller can reach a record of another workspace or tenant by its id.")
        elif model in scoped and (route is None or route.has_auth or id(fn) in seeds):
            seen.add(key)
            add(rel, c.lineno, "AUTH027",
                f"{model} is read or changed by an id from the request with no owner condition and no check after it, "
                f"while other queries on {model} filter by the caller: any caller who knows an id reaches another "
                "user's record.")


# =================================================================================================== JS / TS
JS_QUERY = re.compile(r"(?:\bprisma|\btx|\bdb|\bthis\.prisma|\bctx\.prisma)\s*\.\s*(\w+)\s*\.\s*"
                      r"(findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findMany|update|updateMany|delete|deleteMany"
                      r"|upsert)\s*\("
                      r"|\b([A-Z]\w*)\s*\.\s*(get|findOne|findById|findByPk|findOneAndUpdate|findOneAndDelete|findByIdAndUpdate"
                      r"|findByIdAndDelete|findByIdAndRemove|updateOne|deleteOne|update|delete|destroy|findFirst|findUnique)\s*\("
                      r"|\badapter\s*\.\s*(findOne|findMany|update|delete|deleteMany|updateMany)\s*(?:<[\w\[\]]{1,40}>)?\s*\(")
# model/repository self-calls (`this.get({ id })`) inside a file that already performs ORM/DB queries
JS_THIS_QUERY = re.compile(r"\bthis\s*\.\s*(get|findOne|findById|findByPk|findFirst|findUnique|updateOne|deleteOne|delete)\s*\(")
JS_SOURCE = re.compile(r"\b(?:req|request|ctx|c\.req|event|context)\s*\.\s*(?:params|body|query)\b|\bc\.req\.param\s*\("
                       r"|\bc\.req\.query\s*\(|\breqBody\s*\(\s*\w+\s*\)|\bctx\.body\b|\bsearchParams\.get\s*\(")
JS_SOURCE_KEY = re.compile(r"\b(?:params|body|query)\s*\.\s*(\w+)")
JS_DESTRUCT = re.compile(r"\b(?:const|let|var)\s+\{([^}]{1,300})\}\s*=\s*([^;\n]{1,120})")
JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]{1,160})")
JS_FUNC_START = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\b|=>\s*\{\s*$|^\s*(?:async\s+)?\w+\s*:\s*(?:async\s+)?function\b"
                           r"|^\s*(?:public\s+|private\s+)?(?:async\s+)?\w+\s*\([^)]{0,200}\)\s*(?::\s*[^{]{1,80})?\{\s*$"
                           r"|\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['\"`]")
JS_OWNER_AFTER = re.compile(r"(?i)\.\s*(?:user_?id|owner\w{0,10}|created_?by|author\w{0,6}|fk_user_id|account_?id)\s*[!=]==?"
                            r"|[!=]==?\s*\w+\??\.\s*(?:user_?id|owner\w{0,10}|created_?by|fk_user_id)\b")
JS_SECRET_ARG = re.compile(r"(?i)\.\s*\w{0,20}(?:code|token|secret|state)\b")
JS_CALLER_ARG = re.compile(r"\b(?:session|user|currentUser|caller)\s*\.|\b(?:userId|ownerId|callerId)\b")
API_KEY = re.compile(r"(?i)api_?key")
JS_FN_BLOCK = re.compile(
    r"(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]+([A-Za-z_$][\w$]*)[ \t]*\(([^)\n]{0,200})\)[ \t]*(?::[^{=\n]{0,80})?\{|"
    r"\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n]{0,80})?=[ \t]*(?:async[ \t]+)?\(([^)\n]{0,200})\)[ \t]*(?::[^{=\n]{0,80})?=>[ \t]*\{|"
    r"^[ \t]*(?:(?:public|private|async|static)[ \t]+)*([A-Za-z_$][\w$]*)[ \t]*\(([^)\n]{0,200})\)[ \t]*(?::[^{=\n]{0,80})?\{",
    re.M,
)


def _balanced(text: str, start: int, limit: int = 2000, bare: Optional[str] = None) -> str:
    """The text inside the parentheses opened just before `start`, using lexer bare view so strings/comments are skipped."""
    end = min(len(text), start + limit)
    if bare is None or len(bare) < end:
        scan = js_views(text[start:end]).bare
        offset = start
    else:
        scan = bare
        offset = 0
    depth = 1
    i = start
    while i < end:
        ch = scan[i - offset]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:end]


def _js_enclosing(lines: List[str], line: int) -> Tuple[int, str]:
    """(first line, header) of the function around 1-based `line`: a backwards scan for a function header."""
    for i in range(line - 1, max(-1, line - 80), -1):
        if JS_FUNC_START.search(lines[i]):
            return i + 1, lines[i]
    return max(1, line - 40), ""


def _js_tainted(window: str) -> Set[str]:
    tainted: Set[str] = set()
    for m in JS_DESTRUCT.finditer(window):
        if JS_SOURCE.search(m.group(2)) or re.match(r"\s*(?:req|request)\s*\.\s*(?:params|body|query)", m.group(2)):
            tainted |= {p.split(":")[-1].split("=")[0].strip() for p in m.group(1).split(",") if p.strip()}
    for _ in range(2):
        for m in JS_ASSIGN.finditer(window):
            rhs = m.group(2)
            if JS_SOURCE.search(rhs) or any(re.search(r"\b" + re.escape(t) + r"\b", rhs) for t in tainted if t):
                tainted.add(m.group(1))
    return {t for t in tainted if t and re.fullmatch(r"\w+", t)}


def _js_model(m: re.Match, f: Optional[SourceFile] = None) -> str:
    if m.re is JS_THIS_QUERY:
        return PurePosixPath(f.rel).stem if f is not None else "model"
    return m.group(1) or m.group(3) or "adapter"


def _js_helpers(
    files: List[SourceFile],
    bare_map: Optional[Dict[str, str]] = None,
) -> Dict[str, List[Tuple[SourceFile, int, int, List[str]]]]:
    """Index named JS/TS functions and service methods -> (SourceFile, start_line, end_line, param_names)."""
    out: Dict[str, List[Tuple[SourceFile, int, int, List[str]]]] = defaultdict(list)
    skip = {"if", "for", "while", "switch", "catch", "constructor", "return"}
    for f in files:
        txt = f.text or ""
        bare = bare_map[f.rel] if bare_map is not None and f.rel in bare_map else js_views(txt).bare
        for m in JS_FN_BLOCK.finditer(bare):
            name = m.group(1) or m.group(3) or m.group(5)
            raw_p = m.group(2) if m.group(1) else m.group(4) if m.group(3) else m.group(6)
            if not name or name in skip:
                continue
            start_line = txt.count("\n", 0, m.start()) + 1
            open_b = bare.find("{", m.end() - 1)
            if open_b < 0:
                continue
            depth, i, n = 0, open_b, min(len(bare), open_b + 8000)
            while i < n:
                ch = bare[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            end_line = txt.count("\n", 0, i) + 1
            params = []
            for p in (raw_p or "").split(","):
                pm = re.match(r"\s*(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)", p)
                if pm:
                    params.append(pm.group(1))
            out[name].append((f, start_line, end_line, params))
    return out


def _js_call_args_split(text: str, bare: Optional[str] = None) -> List[str]:
    """Split top-level call arguments on `,`, using lexer bare view so strings/comments are ignored."""
    scan = bare if (bare is not None and len(bare) == len(text)) else js_views(text).bare
    out: List[str] = []
    start = 0
    depth = 0
    for idx, ch in enumerate(scan):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            out.append(text[start:idx].strip())
            start = idx + 1
    if start < len(text) or out:
        out.append(text[start:].strip())
    return out


def _js_scan(project: Project, add: Add) -> None:
    prod_js = [f for f in project.files if f.kind == "js" and f.context == "production" and f.text
               and not f.secrets_only and "/dist/" not in "/" + f.rel]
    bare_map = {f.rel: js_views(f.text or "").bare for f in prod_js}
    files = [f for f in prod_js if JS_QUERY.search(bare_map[f.rel])]
    if not files:
        return
    helpers = _js_helpers(prod_js, bare_map)
    # propagate request-tainted id arguments from controllers into service/repo helpers (2 hops)
    js_seeds: Dict[Tuple[str, int], Set[str]] = defaultdict(set)  # (rel, start_line) -> seeded param names
    js_caller_guards: Dict[Tuple[str, int], List[bool]] = defaultdict(list)
    call_rx = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
    for _hop in range(2):
        for f in prod_js:
            txt = f.text or ""
            bare = bare_map[f.rel]
            for m in call_rx.finditer(bare):
                cname = m.group(1)
                cands = helpers.get(cname)
                if not cands:
                    continue
                cline = f.line_at(m.start())
                cstart, cheader = _js_enclosing(f.lines, cline)
                cwin = "\n".join(f.lines[cstart - 1:cline])
                if not (JS_SOURCE.search(cwin) or (f.rel, cstart) in js_seeds):
                    continue
                ctaint = _js_tainted(cwin) | js_seeds.get((f.rel, cstart), set())
                arg_text = _balanced(txt, m.end(), bare=bare)
                arg_bare = bare[m.end():m.end() + len(arg_text)]
                call_args = _js_call_args_split(arg_text, arg_bare)
                caller_has_identity = bool(IDENTITY.search(arg_text) or USER_KEY.search(arg_text) or JS_CALLER_ARG.search(arg_text))
                reg = "\n".join(f.lines[max(0, cstart - 7):cstart])
                caller_guarded = bool(ADMIN_ONLY.search(cwin + reg) or GUARD_CALL.search(cwin) or API_KEY.search(reg))
                for cf, hs, _he, hparams in cands[:3]:
                    if cf is f and hs == cstart:
                        continue
                    for idx_a, aval in enumerate(call_args):
                        if idx_a >= len(hparams):
                            break
                        awords = set(re.findall(r"\w+", aval))
                        if not (JS_SOURCE.search(aval) or (awords & ctaint)):
                            continue
                        if caller_has_identity and any(USER_KEY.search(hp) or SCOPE_PARAM.match(hp) for hp in hparams):
                            js_caller_guards[(cf.rel, hs)].append(True)
                            continue
                        js_caller_guards[(cf.rel, hs)].append(caller_guarded)
                        js_seeds[(cf.rel, hs)].add(hparams[idx_a])
    calls: List[Tuple[SourceFile, re.Match, str]] = []
    scoped: Set[str] = set()
    for f in files:
        txt = f.text or ""
        bare = bare_map[f.rel]
        for m in JS_QUERY.finditer(bare):
            arg = _balanced(txt, m.end(), bare=bare)
            calls.append((f, m, arg))
            if USER_KEY.search(arg) and IDENTITY.search(arg + " " + txt[max(0, m.start() - 400):m.start()]):
                scoped.add(_js_model(m, f))
        for m in JS_THIS_QUERY.finditer(bare):
            arg = _balanced(txt, m.end(), bare=bare)
            calls.append((f, m, arg))
    seen: Set[Tuple[str, int]] = set()
    for f, m, arg in calls:
        line = f.line_at(m.start())
        start, header = _js_enclosing(f.lines, line)
        window = "\n".join(f.lines[start - 1:line - 1])
        tail: List[str] = []
        for i, ln in enumerate(f.lines[line - 1:line + 14]):
            if i and JS_FUNC_START.search(ln):
                break  # the next handler or function is not this one's check
            tail.append(ln)
        after = "\n".join(tail)
        helper_seeded = js_seeds.get((f.rel, start), set())
        tainted = _js_tainted(window) | helper_seeded
        if helper_seeded and (guards := js_caller_guards.get((f.rel, start))) and all(guards):
            continue  # every caller verified auth or supplied caller identity to a scoped helper
        arg_names = set(re.findall(r"\w+", arg))
        model = _js_model(m, f)
        params = re.findall(r"\w+", header.split("(", 1)[1]) if "(" in header else []
        if not (JS_SOURCE.search(arg) or arg_names & tainted):
            # a helper inside a model or service: an id parameter, and a scope parameter the query ignores
            scope = [p for p in params if SCOPE_PARAM.match(p)]
            ids = [p for p in params if ID_NAME.search(p) and p in arg_names]
            other_keys = set(re.findall(r"(\w+)\s*:", arg)) - {"id", "where", "_id"}
            if scope and ids and not any(s in arg_names for s in scope) and not (USER_KEY.search(arg) or TENANT_KEY.search(arg)) \
                    and not other_keys and (f.rel, line) not in seen:
                seen.add((f.rel, line))
                add(f.rel, line, "AUTH028",
                    f"{model} is loaded by `{ids[0]}` without the `{scope[0]}` this function receives, so a record of "
                    "another workspace or tenant is reachable by its id.")
            continue
        if m.re is JS_THIS_QUERY:
            continue
        if USER_KEY.search(arg) or JS_CALLER_ARG.search(arg):
            continue
        registration = "\n".join(f.lines[max(0, start - 7):start])  # the route line and its middleware list
        if ADMIN_ONLY.search(window + registration) or GUARD_CALL.search(window.split("\n", 1)[-1] if window else "") \
                or API_KEY.search(registration):
            continue  # admin-only, already access-checked, or a service API key (acts for the whole instance)
        hits = arg_names & tainted
        if (hits and all(CAPABILITY.search(t) for t in hits)) or JS_SECRET_ARG.search(arg):
            continue  # a lookup by a secret value is a capability check, not an IDOR
        # the key must be an id: a lookup by email, username or name is a login or search, not an object reference
        if not any(ID_NAME.search(k) for k in hits | set(JS_SOURCE_KEY.findall(arg))):
            continue
        # an earlier lookup of the same id that includes the caller (`ownsPreset = await X.get({ userId, id })`)
        if any(g is f and _js_model(gm) == model and start <= f.line_at(gm.start()) < line and USER_KEY.search(garg)
               and any(re.search(r"\b" + re.escape(h) + r"\b", garg) for h in hits) for g, gm, garg in calls):
            continue
        # a comparison of the loaded record with the caller right after the query
        if JS_OWNER_AFTER.search(after) or GUARD_CALL.search(after.split("\n", 1)[-1]):
            continue
        if model not in scoped or (f.rel, line) in seen:
            continue
        seen.add((f.rel, line))
        src = JS_SOURCE.search(arg)
        what = next(iter(sorted(hits)), src.group(0) if src else "an id")
        add(f.rel, line, "AUTH027",
            f"{model} is read or changed by `{what}` from the request with no user or owner condition, while other "
            f"queries on {model} in the project filter by the user: a signed-in user reaches another user's record by its id.")


# =================================================================================================== AUTH029
JS_APP = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:express\s*\(\s*\)|express\s*\.\s*Router\s*\(|Router\s*\(\s*\)|new\s+Hono\s*\()")
JS_ROUTE_DEF = re.compile(r"\b(\w+)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*['\"`]")
IMPORT_NAMES = re.compile(r"import\s*\{([^}]{1,400})\}\s*from\s*['\"]([^'\"]{1,200})['\"]")
GUARD_ARGS = re.compile(r"\b(\w{3,60})\s*\(([^()\n]{0,160})\)")


def _subapp_without_auth(project: Project, add: Add) -> None:
    """Sibling sub-apps use an auth middleware from a shared module; this one imports that module and never uses it."""
    apps: List[Tuple[SourceFile, re.Match, Set[str], Set[str]]] = []
    for f in project.files:
        if f.kind != "js" or f.is_test or f.is_example or not f.text:
            continue
        m = JS_APP.search(f.text)
        if not m:
            continue
        mods: Set[str] = set()
        used: Set[str] = set()
        for im in IMPORT_NAMES.finditer(f.text):
            mod = PurePosixPath(im.group(2)).name.split(".")[0]
            mods.add(mod)
            for n in (x.split(" as ")[-1].strip() for x in im.group(1).split(",")):
                if H.AUTH_MIDDLEWARE.search(n) and re.search(r"\b" + re.escape(n) + r"\b\s*[,)]", f.text):
                    used.add(f"{mod}:{n}")
        apps.append((f, m, used, mods))
    shared: Dict[str, int] = defaultdict(int)
    for _f, _m, used, _mods in apps:
        for u in used:
            shared[u] += 1
    for f, m, used, mods in apps:
        common = [u.split(":", 1)[1] for u, n in shared.items() if n >= 2 and u.split(":", 1)[0] in mods]
        if not common or used:
            continue
        text = f.text or ""
        writes = [r for r in JS_ROUTE_DEF.finditer(text) if r.group(1) == m.group(1) and r.group(2) != "get"]
        if not writes or H.AUTH_EVIDENCE.search(text):
            continue
        add(f, f.line_at(m.start()), "AUTH029",
            f"This router registers {len(writes)} state-changing route(s) without `{common[0]}`, which its sibling "
            "routers in this package use for authentication: anyone can call them.")


def _route_skips_sibling_guard(routes: List[Route], add: Add) -> None:
    by_file: Dict[str, List[Route]] = defaultdict(list)
    for r in routes:
        if r.lang in ("py", "js"):  # a PHP or Ruby route file lists routes; the checks live in controllers
            by_file[r.file].append(r)
    for rel, rs in by_file.items():
        guard_of: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))  # param -> guard fn -> routes
        for r in rs:
            for p in r.params:
                for g in GUARD_ARGS.finditer(r.body):
                    if GUARD_CALL.match(g.group(1) + "(") and re.search(r"\b" + re.escape(p) + r"\b", g.group(2)):
                        guard_of[p][g.group(1)] += 1
        for r in rs:
            for p in r.params:
                guards = [g for g, n in guard_of[p].items() if n >= 2]
                if not guards or any(re.search(r"\b" + re.escape(g) + r"\s*\(", r.body) for g in guards):
                    continue
                if H.ADMIN_ROLE_EVIDENCE.search(r.body) or H.PUBLIC_PATH.search(r.path):
                    continue
                if not re.search(r"\b" + re.escape(p) + r"\b", r.body.split("\n", 1)[-1]):
                    continue
                add(rel, r.line, "AUTH029",
                    f"{'/'.join(r.methods)} {r.path} uses `{p}` without calling `{guards[0]}`, which the other routes "
                    f"taking `{p}` call to check the caller may access it.")
                break


NOT_APP = re.compile(r"(?:^|/)(?:benchmarks?|examples?|docs?|samples?|scripts)/")
FAIL_OPEN_IF = re.compile(r"(?m)^[ \t]{0,40}if[ \t]{1,8}([A-Za-z_]{0,30}(?:secret|token|api_?key|password)[A-Za-z_]{0,30})[ \t]{0,8}:")
PY_ROUTE_MOUNT = re.compile(r"\bRoute\s*\(\s*f?['\"]([^'\"]{1,200})['\"]\s*,\s*(\w+)\s*,\s*methods\s*=\s*\[([^\]]{1,80})\]"
                            r"|\.\s*custom_route\s*\(\s*f?['\"]([^'\"]{1,200})['\"]\s*,\s*methods\s*=\s*(\w+|\[[^\]]{1,80}\])\s*\)"
                            r"\s*\(\s*([\w\[\]'\"]{1,80})\s*\)")
PY_AUTH_CONFIG = re.compile(r"\bauth\s*=|AuthMiddleware|BearerAuth|RequireAuthMiddleware|OAuth")
MOUNT_SKIP = re.compile(r"(?i)health|metrics|well-known|callback|login|oauth|static")
WRITE_METHODS = re.compile(r"POST|PUT|PATCH|DELETE")
HANDLER_AUTH = re.compile(r"(?i)verify|signature|hmac|secret|token|authori[sz]|\w{0,30}auth\w{0,30}\s*\(")
NEXT_DEF = re.compile(r"(?m)^(?:async\s+)?def\s|^class\s")


def _handler_body(project: Project, f: SourceFile, handler: str) -> str:
    """The handler's own code, in this file or another module of the project ("" if not found)."""
    pattern = re.compile(r"(?m)^[ \t]*(?:async\s+)?def\s+" + re.escape(handler) + r"\s*\(")
    for g in [f] + [g for g in project.files if g is not f and g.kind == "py" and not g.is_test]:
        text = g.text or ""
        hm = pattern.search(text) if handler in text else None
        if hm:
            body = text[hm.start():hm.start() + 6000]
            nxt = NEXT_DEF.search(body[10:])
            return body[:nxt.start() + 10] if nxt else body
    return ""


def _unauthenticated_mounts(project: Project, add: Add) -> None:
    """Starlette `Route(path, handler, methods=["POST"])` and FastMCP `custom_route` bypass the server's auth layer."""
    if not any(f.kind == "py" and not f.is_test and f.text and PY_AUTH_CONFIG.search(f.text) for f in project.files):
        return
    for f in project.files:
        if f.kind != "py" or f.context != "production" or not f.text or NOT_APP.search(f.rel) \
                or not PY_ROUTE_MOUNT.search(f.text):
            continue
        for m in PY_ROUTE_MOUNT.finditer(f.text):
            path = m.group(1) or m.group(4) or ""
            if H.PUBLIC_PATH.search(path) or MOUNT_SKIP.search(path):
                continue
            if m.group(3) is not None and not WRITE_METHODS.search(m.group(3)):
                continue
            if m.group(5) is not None and not re.search(r"POST|PUT|PATCH|DELETE|methods", m.group(5)):
                continue
            handler = m.group(2) or ""
            body = ""
            if handler:
                body = _handler_body(project, f, handler)
                if not body:
                    continue  # not found: nothing to judge
            elif "handlers[" not in (m.group(6) or ""):
                continue
            # `secret = settings.webhook_secret` / `if secret:` around the check: no secret configured, no check
            fail_open = FAIL_OPEN_IF.search(body)
            if fail_open:
                add(f, f.line_at(m.start()), "AUTH029",
                    f"{path} is mounted as a raw route and its handler checks the credential only `if "
                    f"{fail_open.group(1)}:` is configured: with the default (empty) setting anyone can call it.")
                continue
            if body and (H.AUTH_EVIDENCE.search(body) or HANDLER_AUTH.search(body)):
                continue
            add(f, f.line_at(m.start()), "AUTH029",
                f"{path or 'this route'} is mounted as a raw Starlette or FastMCP custom route, which skips the server's "
                "authentication, and its handler checks no credential: anyone who can reach the port can call it.")


# =================================================================================================== MCP007
MCP_SERVER = re.compile(r"\bFastMCP\s*\(\s*[^)\n]{0,200}\bauth\s*=\s*(\w+)")
ALL_INTERFACES = "0.0.0.0"  # noqa: S104 - the value looked for, not a bind
JS_MCP_HTTP = re.compile(r"\b(?:StreamableHTTPServerTransport|SSEServerTransport)\b")
JS_LISTEN_ALL = re.compile(r"\.\s*listen\s*\([^()\n]{0,120}['\"]0\.0\.0\.0['\"]")
JS_MCP_AUTH = re.compile(
    r"(?i)\bheaders\s*(?:\.\s*authorization|\[\s*['\"]authorization['\"]\s*\]|\.\s*get\s*\(\s*['\"]authorization['\"]\s*\))"
    r"|\bx-api-key\b|\bapi_?key\b|\brequireAuth\b|\bauthenticate\b|\bverifyToken\b|\bbasicAuth\b|\boauth\b")


PY_MCP_REMOTE_RUN = re.compile(
    r"\.\s*run\s*\([^)\n]{0,160}['\"](?:sse|streamable-http|http)['\"]"
    r"|\buvicorn\s*\.\s*run\s*\([^)\n]{0,160}(?:sse_app|streamable_http_app|http_app)\s*\("
)
PY_MCP_ANY_AUTH = re.compile(r"\b(?:auth|token_verifier|auth_server_provider)\s*=\s*(?!None\b)\w|\bAuthMiddleware\b|\bBearerAuth\b|\bRequireAuthMiddleware\b")
PY_MCP_BIND_ALL = re.compile(r"""\bhost\s*=\s*['"]0\.0\.0\.0['"]""")


def _py_mcp_auth_optional(project: Project, f: SourceFile, add: Add) -> None:
    text = f.text or ""
    m = MCP_SERVER.search(text)
    if m and m.group(1) != "None":
        var = m.group(1)
        if re.search(r"(?m)^\s*" + re.escape(var) + r"\s*(?::\s*[^=\n]{1,60})?=\s*None\b", text) \
                and any(g.text and ALL_INTERFACES in g.text and not g.is_test for g in project.files):
            add(f, f.line_at(m.start()), "MCP007",
                f"The MCP server's `auth` is `{var}`, which stays None unless OAuth is configured, and the server binds to "
                "0.0.0.0: by default any host on the network can call its tools without credentials.")
            return
    if f.context == "production" and ("FastMCP" in text or "mcp.server" in text):
        rm = PY_MCP_REMOTE_RUN.search(text)
        if rm and not PY_MCP_ANY_AUTH.search(text) and (
            PY_MCP_BIND_ALL.search(text) or ALL_INTERFACES in text
        ):
            add(f, f.line_at(rm.start()), "MCP007",
                "This Python HTTP MCP server binds to 0.0.0.0 with no authentication configured: any host on the network can call its tools.")


def _mcp_auth_optional(project: Project, add: Add) -> None:
    for f in project.files:
        if f.is_test or f.is_example or not f.text:
            continue
        if f.kind == "js" and f.context == "production" and JS_MCP_HTTP.search(f.text):
            lm = JS_LISTEN_ALL.search(f.text)
            if lm and not H.AUTH_EVIDENCE.search(f.text) and not JS_MCP_AUTH.search(f.text):
                add(f, f.line_at(lm.start()), "MCP007",
                    "This HTTP MCP server binds to 0.0.0.0 with no authentication check: any host on the network can call its tools.")
            continue
        if f.kind == "py":
            _py_mcp_auth_optional(project, f, add)


_CUSTOM_STORE_ATTR = re.compile(
    r"(?i)^_?(?:branches|runs|sessions|stages|tasks|jobs|tokens|candidates|records|executions|pipelines|leases|entries)$"
)
_ANCESTOR_PARAM = re.compile(r"(?i)^(?:parent|ancestor|source_stage|prev_stage|upstream)_?id$")
_RUN_SCOPE_PARAM = re.compile(r"(?i)^(?:run|session|tenant|org|workspace|pipeline)_?id$")


def _check_cross_run_ancestry(idx: _PyIndex, add: Add) -> None:
    """AUTH028: function accepts run/tenant scope + parent/ancestor id and loads parent without checking scope match."""
    for rel, tree in idx.trees.items():
        for fn in (n for n in walk(tree) if isinstance(n, FN)):
            pnames = [a.arg for a in (*fn.args.args, *fn.args.kwonlyargs) if a.arg not in ("self", "cls")]
            scopes = [p for p in pnames if _RUN_SCOPE_PARAM.match(p)]
            ancestors = [p for p in pnames if _ANCESTOR_PARAM.match(p)]
            if not scopes or not ancestors:
                continue
            scope, anc = scopes[0], ancestors[0]
            fn_src = _src(fn)
            # If the function compares loaded ancestor's scope attr against active scope, it is guarded.
            if re.search(rf"\.\s*{re.escape(scope)}\s*[!=]=|{re.escape(scope)}\s*[!=]=\s*[\w.]+\.{re.escape(scope)}", fn_src):
                continue
            for n in _own(fn):
                if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Attribute) and _CUSTOM_STORE_ATTR.match(n.value.attr):
                    if anc in _names(n.slice):
                        add(rel, n.lineno, "AUTH028",
                            f"Ancestor `{anc}` is loaded from `{n.value.attr}` without verifying its `{scope}` matches "
                            f"the caller's active `{scope}` (cross-run ancestry bypass).")
                        break
                elif isinstance(n, ast.Call) and _name_of(n.func) in ("get", "get_stage", "get_node", "get_ancestor", "get_run"):
                    if any(anc in _names(a) for a in (*n.args, *(k.value for k in n.keywords))):
                        add(rel, n.lineno, "AUTH028",
                            f"Ancestor `{anc}` is loaded via `{_name_of(n.func)}()` without verifying its `{scope}` matches "
                            f"the caller's active `{scope}` (cross-run ancestry bypass).")
                        break


def run(project: Project, routes: List[Route], add: Add) -> None:
    from . import authzmodel

    flow: Set[Tuple[str, int]] = set()  # AUTH027/AUTH028 locations: the authorization model does not repeat them

    def tracked(f, line: int, rule: str, *a, **k) -> None:
        flow.add((getattr(f, "rel", f), line))
        add(f, line, rule, *a, **k)

    idx = _PyIndex(project)
    _py_scan(project, routes, tracked, idx)
    _check_cross_run_ancestry(idx, tracked)
    _js_scan(project, tracked)
    authzmodel.run(project, routes, add, flow)
    _subapp_without_auth(project, add)
    _route_skips_sibling_guard(routes, add)
    _unauthenticated_mounts(project, add)
    _mcp_auth_optional(project, add)
