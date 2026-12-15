"""The route authorization matrix behind `vibeaudit routes` and the Studio routes view.

For every route found by the framework scanners: the auth guard, rate limit, input validation and owner check
visible in its code, and the anomalies, chiefly a guard that most routes of the same file have and this one lacks.
With a project, each row also carries `authz` (authzmodel.py): the records the route loads or changes by a request id,
with their scope, and the role and ownership checks that guard them.
It reports what the code shows and finds nothing new: the detection rules (AUTH*, REL007, ...) still decide findings.

Each control is in one of four states (or n/a where it does not apply), never a bare yes or no:

- present: a guard the matrix recognises: on the route (decorator, `Depends`, Express middleware, the handler), on
  its router or app (nested routers and mounted middleware, resolved by the scanners), in a Next.js middleware whose
  matcher covers the path, or in a project function the route uses whose body shows the check (an imported guard);
- missing: no guard, and no call that looks like one;
- unknown: no recognised guard, but a custom helper whose name looks like a guard (`@team_guard`, `ensureMember`):
  the matrix cannot tell what it checks, so it does not claim the check is missing;
- conflicting: signals that disagree, such as an auth guard next to an opt-out marker (`AllowAny`, `@Public()`), or
  an owner comparison whose result does not stop the request.

An owner check carries its evidence: the expression, the identity source, the resource identifier from the path,
the ownership field, and whether the comparison restricts the query (a scoped query, or a deny on mismatch).
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from . import heuristics as H
from .files import Project, SourceFile
from .model import Route
from .reviewgaps import GLOBAL_LIMIT, LIMIT_NAME, _limiters

CHECKS = ("auth", "rate_limit", "validation", "owner_check")
STATES = ("present", "missing", "unknown", "conflicting")
LABEL = {"auth": "an auth guard", "rate_limit": "a rate limit", "validation": "input validation",
         "owner_check": "an owner check"}
# the opening bracket is excluded inside too, so a run of `{{{{` fails at once instead of rescanning (linear)
PATH_PARAM = re.compile(r"\{[^{}/]+\}|<[^<>/]+>|:\w+|\[[^\[\]/]+\]")
# schema checks in the handler: zod/joi/yup parse, a pydantic or DRF model, express-validator, a typed FastAPI body
VALIDATION = re.compile(
    r"(?i)\.(?:safe)?parse(?:Async)?\s*\(|\.validate\w*\s*\(|\bvalidat\w*\s*\(|validationResult\s*\(|\bis_valid\s*\("
    r"|\b\w+Serializer\s*\(|\b\w+Form\s*\(\s*(?:request|data)|\bmodel_validate\w*\s*\(|parse_obj\s*\(|\bSchema\s*\("
    r"|\b(?:body|check|param|query)\s*\(\s*['\"]\w+['\"]\s*\)\s*\.\s*(?:is|not|trim|escape|optional)"
    r"|\bzValidator\s*\(|\bcelebrate\s*\(|\bBody\s*\(|\bForm\s*\(\s*\.\.\.")
# a FastAPI/Flask handler parameter typed with a model class: `def create(item: ItemCreate)`
TYPED_BODY = re.compile(r"(?:def|async\s+def)\s+\w+\s*\([^)]*?\b\w+\s*:\s*(?!Request\b|Response\b|Session\b|AsyncSession\b"
                        r"|BackgroundTasks\b|UploadFile\b|WebSocket\b|HTTPConnection\b|Depends\b|Optional\b|List\b|Dict\b)"
                        r"[A-Z]\w*\s*[,)=]", re.S)
# a raw body field read next to a schema check: the handler validated, then used the unvalidated input
RAW_FIELD = re.compile(r"\b(?:req|request)\s*\.\s*body\s*\.\s*\w|\brequest\s*\.\s*(?:json|form|args)\s*(?:\[|\.\s*get\s*\()")
# an auth opt-out next to an auth guard
AUTH_OPT_OUT = re.compile(r"\bAllowAny\b|@\s*[Pp]ublic\b|\bskip_?[Aa]uth\b|\bauth\s*[:=]\s*(?:false|False)\b|\bpermitAll\b"
                          r"|@\s*PermitAll\b|\bAllowAnonymous\b|\ballow_anonymous\b|\blogin_exempt\b|\bIsPublic\b")
LIMIT_OPT_OUT = re.compile(r"\blimiter\s*\.\s*exempt\b|@\s*exempt\b|\bskip_?[Rr]ate_?[Ll]imit\b|\bSkipThrottle\b")
# who the caller is: req.user.id, current_user.id, session.user.id, auth.uid, get_jwt_identity()
IDENTITY = re.compile(
    r"\b(?:req|request|ctx|context|event|g|locals)\s*\.\s*(?:state\s*\.\s*|locals\s*\.\s*|session\s*\.\s*)?"
    r"(?:user|auth|currentUser|principal|claims)\b(?:\s*[?!]?\.\s*\w+)?"
    r"|\bcurrent_?[uU]ser\b(?:\s*(?:\(\))?\s*[?!]?\.\s*\w+)?|\bauth\s*\.\s*uid\b|\bget_jwt_identity\s*\(\)"
    r"|\b(?:user|me|viewer|principal|session|claims|token)\s*[?!]?\.\s*(?:id|_id|sub|uid|user_?[iI]d|userId"
    r"|tenant_?[iI]d|org_?[iI]d|account_?[iI]d|workspace_?[iI]d)\b")
OWN_FIELD = re.compile(r"(?i)\b\w{0,30}(?:owner|user|author|tenant|org|organization|account|workspace|team|creator"
                       r"|created_?by)\w{0,30}")
OWN_KEY = re.compile(r"(?i)\b\w{0,30}(?:owner|user|author|tenant|org|account|workspace|team|creator)\w{0,30}\s*[=:]")
QUERY_CALL = re.compile(r"(?i)\b(?:filter|filter_by|where|find\w{0,12}|get_or_404|first_or_404|select|query|update\w{0,6}"
                        r"|delete\w{0,6}|eq|match|get)\s*\(|\bwhere\s*:|\.objects\s*\.\s*get\s*\(")
COMPARE = re.compile(r"!==?|===?|\bis\s+not\b|\bnot\s+in\b")
NEGATED = re.compile(r"!==?|\bis\s+not\b|\bnot\s+in\b")
GATE = re.compile(r"^[ \t]*(?:\}[ \t]*)?(?:if|elif|unless|assert|else[ \t]+if)\b")
DENY = re.compile(r"(?i)\braise\b|\babort\s*\(|\bthrow\b|status\s*\(\s*40[134]|\b40[134]\b|Forbidden|PermissionDenied"
                  r"|Unauthorized|notFound\s*\(|redirect\s*\(|\breturn\b")
# a recognised ownership helper or a lookup through the caller's association, among OWNERSHIP_EVIDENCE's forms
OWN_HELPER = re.compile(r"\(|\bauthorize\b|\bpolicy_scope\b|\bload_and_authorize_resource\b|\bCurrent\s*\.|\.\s*(?:find|where)")
# Next.js middleware: the file, and its `config.matcher`
NEXT_MIDDLEWARE = re.compile(r"(?:^|/)(?:src/)?middleware\.[cm]?[jt]sx?$")
MATCHER = re.compile(r"\bmatcher\s*:\s*(\[[^\]\n]{1,300}\]|['\"`][^'\"`\n]{1,200}['\"`])")
NEXT_MW_AUTH = re.compile(r"\b(?:clerkMiddleware|authMiddleware|withAuth|getToken|getSession|getUser|createMiddlewareClient)\b"
                          r"|\bexport\s+default\s+auth\b|\bauth\s+as\s+middleware\b")
# function definitions, for helpers the route uses (an imported guard): Python def, JS function or arrow
DEF = re.compile(r"^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:async[ \t]+)?(?:def|function)[ \t]*\*?[ \t]*([A-Za-z_$][\w$]*)[ \t]*\("
                 r"|^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*(?:async[ \t]+)?(?:function\b|\(|[A-Za-z_$][\w$]*[ \t]*=>)",
                 re.M)
TOP_LEVEL = re.compile(r"^(?:export\s|async\s|def\s|function\s|class\s|const\s|let\s|var\s|@)", re.M)
CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
DECORATOR = re.compile(r"^[ \t]*@[ \t]*([\w.]+)", re.M)
DEPENDS = re.compile(r"\b(?:Depends|Security)\s*\(\s*([\w.]+)")
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
# a helper whose name reads like a guard, and which control its name points at
GUARD_VERBS = {"require", "ensure", "check", "verify", "assert", "authorize", "authorise", "authenticate", "protect",
               "guard", "restrict", "allow", "permit", "enforce", "must", "only", "deny", "can"}
KIND_WORDS = {
    "rate_limit": {"limit", "limiter", "throttle", "throttled", "quota", "ratelimit"},
    "validation": {"valid", "validate", "validator", "schema", "sanitize", "sanitise"},
    "owner_check": {"owner", "ownership", "own", "owns", "member", "membership", "tenant", "belongs", "access", "can"},
    "auth": {"auth", "authz", "authn", "role", "roles", "admin", "login", "logged", "scope", "scopes", "token", "captcha"},
}
# a guard of unknown kind: it may check who the caller is or whether they may touch this record
GENERIC_WORDS = {"guard", "protect", "protected", "perm", "permission", "permissions", "policy", "acl"}
# words that keep a path segment private even next to a public word: `/public-admin`
PRIVATE_WORDS = {"admin", "internal", "private", "manage", "management", "staff", "superuser", "root", "console",
                 "dashboard", "settings", "billing", "users", "user", "account", "accounts"}
PUBLIC_WORD = re.compile(
    r"login|logout|signin|signup|register|auth|oauth|token|refresh|sessions?|health|healthz|ready|readyz|live|livez"
    r"|ping|status|version|webhooks?|callback|public|forgot|reset|verify|confirm|resets|passwordresets?|csrf|contact"
    r"|subscribe|unsubscribe|newsletter|waitlist|feedback|track|analytics|og|robots|sitemap|metrics|nextauth|saml|acs")


# ------------------------------------------------------------------ paths
def canonical(path: str) -> str:
    """A route path for matching: one leading slash, no empty, `.` or `..` segments, no trailing slash, no query,
    and every parameter style (`{id}`, `<int:id>`, `:id`, `[id]`) written `{}`."""
    p = path.split("?", 1)[0].split("#", 1)[0].replace("\\", "/").strip()
    p = posixpath.normpath("/" + PATH_PARAM.sub("{}", p).lstrip("/"))
    return "/" if p in ("/", "//") else p.rstrip("/")


def covers(prefix: str, path: str) -> bool:
    """True when the configured public path `prefix` covers route `path` on whole segments: `/public` covers
    `/public` and `/public/x` but not `/public-admin`. A pattern with `*` or `?` is a glob over the canonical path.
    Matching ignores case, as Express does by default."""
    if not prefix or not prefix.strip():
        return False
    p, r = canonical(prefix).casefold(), canonical(path).casefold()
    if "*" in p or "?" in p:
        return fnmatch.fnmatchcase(r, p) or (p.endswith("/**") and (r == p[:-3] or r.startswith(p[:-2])))
    ps, rs = [s for s in p.split("/") if s], [s for s in r.split("/") if s]
    return len(ps) <= len(rs) and all(a == b or a == "{}" for a, b in zip(ps, rs[:len(ps)], strict=True))


def public_path(path: str) -> bool:
    """A login, health, webhook or similar path, judged per canonical segment: a segment with a public word is public
    unless the path also names something private (`/public-admin`, `/auth/admin-users`)."""
    segs = [s for s in canonical(path).casefold().split("/") if s and s != "{}"]
    words = [{w for w in re.split(r"[-_.\s]+", s) if w} for s in segs]
    if any(w & PRIVATE_WORDS for w in words):
        return False
    return any(PUBLIC_WORD.fullmatch(x) for w in words for x in w) or any("webhook" in s for s in segs)


# ------------------------------------------------------------------ helpers the routes use
def guard_kinds(name: str) -> Set[str]:
    """Which controls a helper's name points at, or the empty set when it does not read like a guard."""
    words = [w.lower() for w in WORD.findall(name.split(".")[-1].replace("$", ""))]
    if not words:
        return set()
    if words[0] in ("validate", "sanitize", "sanitise") or "schema" in words:
        return {"validation"}
    kinds = {k for k, ws in KIND_WORDS.items() if any(w in ws for w in words)}
    if any(w in GENERIC_WORDS for w in words):
        kinds |= {"auth", "owner_check"}
    if not kinds and words[0] in GUARD_VERBS and len(words) > 1:
        kinds = {"auth", "owner_check"}  # `require_x`, `ensureX`: some guard, the name does not say which
    return kinds


def _block(text: str, start: int) -> str:
    """The definition starting at `start`, up to the next top-level definition, at most 60 lines."""
    nxt = TOP_LEVEL.search(text, text.find("\n", start) + 1 if "\n" in text[start:] else len(text))
    return "\n".join(text[start:nxt.start() if nxt else len(text)].split("\n")[:60])


def body_kinds(body: str) -> Set[str]:
    """What a helper's body shows it checks."""
    out = set()
    if H.AUTH_EVIDENCE.search(body) or re.search(r"\b40[13]\b|Unauthorized|Forbidden", body):
        out.add("auth")
    if H.RATE_LIMIT_EVIDENCE.search(body):
        out.add("rate_limit")
    if VALIDATION.search(body):
        out.add("validation")
    ev = owner_evidence(body, [])
    if ev and ev["restricts"]:
        out.add("owner_check")
    return out


def helper_index(project: Optional[Project]) -> Dict[str, Tuple[str, Set[str], str]]:
    """Guard-like project functions by name: (file, what the body checks, body). Imported guards resolve here."""
    out: Dict[str, Tuple[str, Set[str], str]] = {}
    if project is None:
        return out
    for f in project.files:
        if f.kind not in ("py", "js") or f.is_test or not f.text:
            continue
        for m in DEF.finditer(f.text):
            name = m.group(1) or m.group(2)
            if name and name not in out and guard_kinds(name):
                block = _block(f.text, m.start())
                out[name] = (f.rel, body_kinds(block), block)
    return out


def route_helpers(r: Route) -> List[str]:
    """Names the route runs before or inside its handler: decorators, `Depends` targets, Express middleware, calls."""
    names = [x.split(".")[-1] for x in DECORATOR.findall(r.body) + DEPENDS.findall(r.body)]
    if r.lang == "js" and "\n" in r.body:
        names += IDENT.findall(r.body.split("\n", 1)[0])  # the middleware list rides on the first line
    return list(dict.fromkeys(names + CALL.findall(r.body)))


# ------------------------------------------------------------------ owner checks
def _ids(r: Route) -> List[str]:
    tokens = [m.group(0).strip("{}<>[]:.").split(":")[-1] for m in PATH_PARAM.finditer(r.path)] + list(r.params)
    return [n for n in dict.fromkeys(tokens) if re.fullmatch(r"\w+", n)]


def _without_params(handler: str, names: List[str]) -> str:
    """The handler without the route's own id parameters: `/users/<user_id>` reading `user_id` is not an owner check."""
    return re.sub(r"\b(?:" + "|".join(map(re.escape, names)) + r")\b", "", handler) if names else handler


def owner_evidence(handler: str, ids: List[str]) -> Optional[Dict[str, Any]]:
    """The first line that ties the caller's identity to the record: a scoped query, or a comparison. `restricts` is
    True for a scoped query, a deny on mismatch or an allow on match; False for a comparison that stops nothing."""
    lines = handler.split("\n")
    for i, line in enumerate(lines):
        idm = IDENTITY.search(line)
        if not idm:
            continue
        rest = line[:idm.start()] + " " + line[idm.end():]
        fields = [m.group(0) for m in OWN_FIELD.finditer(rest)]
        fields = [x for x in fields if re.search(r"(?i)id$|by$", x)] or fields
        scoped = bool(QUERY_CALL.search(line)) and (bool(fields) or bool(OWN_KEY.search(rest)))
        if not scoped and not (COMPARE.search(line) and fields):
            continue
        if scoped:
            restricts = True
        else:
            gate = bool(GATE.match(line)) or "?" in line.replace("?.", "")
            denies = any(DENY.search(x) for x in [line[idm.end():]] + lines[i + 1:i + 4])
            restricts = gate and (denies if NEGATED.search(line) else True)
        return {"expression": " ".join(line.split())[:160], "identity": " ".join(idm.group(0).split()),
                "resource": ids[0] if ids else None, "field": fields[0].strip() if fields else None, "restricts": restricts}
    return None


# ------------------------------------------------------------------ Next.js middleware
def next_middleware(project: Optional[Project], only: Optional[SourceFile] = None) -> Optional[List[Tuple[str, Any]]]:
    """The matchers of an authenticating Next.js middleware, as ("all", None), ("prefix", "/x") or
    ("except", ["api", "_next"]); None when there is no such middleware."""
    if project is None:
        return None
    for f in [only] if only is not None else project.files:
        if f.kind != "js" or f.is_test or not f.text or (only is None and not NEXT_MIDDLEWARE.search(f.rel)):
            continue
        if not (H.AUTH_EVIDENCE.search(f.text) or NEXT_MW_AUTH.search(f.text)):
            continue
        mm = MATCHER.search(f.text)
        if not mm:
            return [("all", None)]
        out: List[Tuple[str, Any]] = []
        for s in re.findall(r"""['"`]([^'"`\n]+)['"`]""", mm.group(1)):
            neg = re.search(r"\(\?!([^)\n]{0,200})\)", s)
            if neg:
                out.append(("except", [x.strip().lstrip("/").replace(".*", "").rstrip("/") for x in neg.group(1).split("|")]))
            else:
                out.append(("prefix", re.sub(r"/:\w+[*+?]?$|/\(\.\*\)$|/\*$", "", s) or "/"))
        return out
    return None


def middleware_covers(matchers: List[Tuple[str, Any]], path: str) -> bool:
    p = canonical(path)
    for kind, arg in matchers:
        if kind == "all" or (kind == "prefix" and covers(arg, p)):
            return True
        if kind == "except" and not any(x and p.lstrip("/").startswith(x) for x in arg):
            return True
    return False


# ------------------------------------------------------------------ the row
def _limits(project: Optional[Project]) -> tuple:
    """(every route is limited, files whose router applies a limiter to all of its routes)."""
    if project is None:
        return False, set()
    code = [f for f in project.files if f.kind in ("py", "js") and not f.is_test and f.text]
    every = any(GLOBAL_LIMIT.search(f.text or "") for f in code)
    routers = {f.rel for f in code if re.search(r"(?:APIRouter|include_router|Blueprint)\s*\([^)]*dependencies\s*=\s*\[[^\]]*"
                                                + LIMIT_NAME, f.text or "", re.I)}
    return every, routers


def _route_limited(r: Route) -> bool:
    return bool(_limiters(r.body)) or bool(H.RATE_LIMIT_EVIDENCE.search(r.body))


def _control(state: str, via: Optional[str] = None, evidence: Any = None) -> Dict[str, Any]:
    return {"state": state, "via": via, "evidence": evidence}


def _helper_state(check: str, helpers: List[str], index: dict) -> Optional[Dict[str, Any]]:
    """present when a project helper the route uses shows the check in its body; unknown when only its name does."""
    unknown = None
    for n in helpers:
        if n in index and check in index[n][1]:
            ev = owner_evidence(index[n][2], []) if check == "owner_check" else None
            return _control("present", f"helper {n} ({index[n][0]})", ev or n)
        if unknown is None and check in guard_kinds(n):
            where = f" ({index[n][0]})" if n in index else ""
            unknown = _control("unknown", f"custom helper {n}{where}", f"`{n}` looks like a guard, but its check is not recognised")
    return unknown


def _auth_via(r: Route, handler: str) -> str:
    if any(H.AUTH_EVIDENCE.search(f"Depends({t})") for t in DEPENDS.findall(r.body)):
        return "dependency"
    if H.AUTH_EVIDENCE.search("\n".join(x for x in r.body.split("\n") if x.lstrip().startswith("@"))):
        return "decorator"
    if r.lang == "js" and "\n" in r.body and H.AUTH_MIDDLEWARE.search(r.body.split("\n", 1)[0]):
        return "middleware"
    if H.AUTH_EVIDENCE.search(handler) or H.CUSTOM.is_auth(handler):
        return "handler"
    return "inherited (router, app or mounted middleware)"


def row(r: Route, global_limit: bool = False, router_limited: bool = False, public_paths=(),
        index: Optional[dict] = None, next_mw: Optional[list] = None) -> Dict[str, Any]:
    index = index or {}
    d = r.to_dict()
    public = public_path(r.path) or any(covers(p, r.path) for p in public_paths if p)
    handler = r.body.split("\n", 1)[-1] if "\n" in r.body else r.body
    helpers = route_helpers(r)
    takes_input = r.reads_body or any(m in ("POST", "PUT", "PATCH") for m in r.methods)
    ids = _ids(r)
    c: Dict[str, Dict[str, Any]] = {}

    if r.has_auth:
        c["auth"] = _control("present", _auth_via(r, handler), d.get("auth_evidence"))
        opt = AUTH_OPT_OUT.search(r.body)
        if opt:
            c["auth"] = _control("conflicting", c["auth"]["via"], f"an auth guard next to the opt-out `{opt.group(0)}`")
    elif next_mw is not None and r.framework.startswith("next") and middleware_covers(next_mw, r.path):
        c["auth"] = _control("present", "Next.js middleware", "the middleware matcher covers this path")
    else:
        c["auth"] = _helper_state("auth", helpers, index) or _control("missing")
        if public:
            c["auth"] = _control("n/a", "public path")

    if _route_limited(r):
        c["rate_limit"] = _control("present", "route", ", ".join(sorted(_limiters(r.body))) or None)
    elif router_limited or global_limit:
        c["rate_limit"] = _control("present", "router" if router_limited else "app")
    else:
        c["rate_limit"] = _helper_state("rate_limit", helpers, index) or _control("missing")
    opt = LIMIT_OPT_OUT.search(r.body)
    if c["rate_limit"]["state"] == "present" and opt:
        c["rate_limit"] = _control("conflicting", c["rate_limit"]["via"], f"a rate limit next to `{opt.group(0)}`")

    vm = VALIDATION.search(r.body) or TYPED_BODY.search(r.body)
    raw = RAW_FIELD.search(handler)
    if not takes_input:
        c["validation"] = _control("n/a")
    elif vm and raw and not TYPED_BODY.search(r.body):
        c["validation"] = _control("conflicting", "handler",
                                   f"a schema check (`{' '.join(vm.group(0).split())}`), but raw input `{raw.group(0)}` is read too")
    elif vm:
        c["validation"] = _control("present", "handler", " ".join(vm.group(0).split())[:60])
    else:
        c["validation"] = _helper_state("validation", helpers, index) or _control("missing")

    if not (PATH_PARAM.search(r.path) or r.params) or public:
        c["owner_check"] = _control("n/a")
    else:
        scoped = _without_params(handler, ids)
        ev = owner_evidence(scoped, ids)
        om = H.OWNERSHIP_EVIDENCE.search(scoped)
        idm = IDENTITY.search(scoped)
        mention = {"expression": " ".join(om.group(0).split()) if om else None, "identity": idm.group(0) if idm else None,
                   "resource": ids[0] if ids else None, "field": None, "restricts": None}
        if ev:
            c["owner_check"] = _control("present" if ev["restricts"] else "conflicting", "handler", ev)
        elif om and OWN_HELPER.search(om.group(0)):  # a recognised ownership helper, or a lookup through the caller
            c["owner_check"] = _control("present", "handler", mention)
        else:
            c["owner_check"] = _helper_state("owner_check", helpers, index) or (
                _control("unknown", "handler", dict(mention, restricts=False)) if om else _control("missing"))

    d.update({"public": public, "authenticated": c["auth"]["state"] == "present",
              **{k: c[k]["state"] for k in CHECKS}, "controls": c, "anomalies": []})
    return d


def _has(d: Dict[str, Any], check: str) -> Optional[bool]:
    """True when present, False when missing, None when it does not apply or the matrix cannot tell."""
    return True if d[check] == "present" else False if d[check] == "missing" else None


def anomalies(rows: List[Dict[str, Any]]) -> None:
    """Fill each row's `anomalies`: exposed writes or AI calls, conflicting signals, and a guard most sibling routes
    (same file) have."""
    by_file: Dict[Any, List[Dict[str, Any]]] = {}
    for d in rows:
        by_file.setdefault(d["file"], []).append(d)
    for d in rows:
        out: List[str] = d["anomalies"]
        if d["auth"] == "missing" and (d["writes_data"] or d["calls_llm"]):
            out.append("no auth guard on a route that " + ("calls a paid AI API" if d["calls_llm"] else "writes data"))
        for check in CHECKS:
            if d[check] == "conflicting":
                ev = d["controls"][check]["evidence"]
                why = ev if isinstance(ev, str) else f"`{ev['expression']}` does not stop a caller who is not the owner"
                out.append(f"conflicting {LABEL[check].split(' ', 1)[1]}: {why}")
        siblings = [s for s in by_file[d["file"]] if s is not d]
        for check in CHECKS:
            if _has(d, check) is not False:
                continue
            applicable = [s for s in siblings if _has(s, check) is not None]
            have = sum(1 for s in applicable if _has(s, check))
            # siblings are the routes of one file, the usual router unit; mixed files can blur the majority
            if have >= 2 and have * 2 > len(applicable):
                out.append(f"no {LABEL[check].split(' ', 1)[1]}, but {have} of {len(applicable)} sibling routes in "
                           f"{d['file']} have {LABEL[check]}")


def build(routes: List[Route], project: Optional[Project] = None, public_paths=()) -> List[Dict[str, Any]]:
    every, routers = _limits(project)
    index, mw = helper_index(project), next_middleware(project)
    rows = [row(r, every, r.file in routers, public_paths, index, mw) for r in sorted(routes, key=lambda r: (r.file, r.line))]
    anomalies(rows)
    if project is not None:  # the authorization model: resources each route touches and the checks that guard them
        from . import authzmodel

        model = {(h.file, h.line): h.to_dict() for h in authzmodel.handlers(project, routes) if h.route is not None}
        for d in rows:
            d["authz"] = model.get((d["file"], d["line"]), {"resources": [], "roles": [], "owner_checks": []})
    return rows


def sarif(rows: List[Dict[str, Any]]) -> dict:
    """SARIF 2.1.0: one result per anomaly; the whole matrix rides along in the run's properties."""
    from . import __version__
    from .report import TOOL_URL

    results = [{
        "ruleId": "route-matrix", "level": "warning",
        "message": {"text": f"{'/'.join(d['methods'])} {d['path']}: {a}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": d["file"]}, "region": {"startLine": max(1, int(d["line"]))}}}],
    } for d in rows for a in d["anomalies"]]
    rule = {"id": "route-matrix", "name": "RouteMatrixAnomaly",
            "shortDescription": {"text": "A route lacks a guard its sibling routes have, writes data without auth, or has "
                                         "conflicting guard signals"}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "vibeaudit", "version": __version__, "informationUri": TOOL_URL, "rules": [rule]}},
        "results": results, "properties": {"routes": rows}}]}
