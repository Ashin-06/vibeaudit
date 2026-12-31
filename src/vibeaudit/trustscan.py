"""Trust-boundary and security-state logic flaws that pattern rules miss (all experimental).

TRUST001 inconsistent auth: other routes check auth (or none do), and a sensitively named route (consent, token, revoke,
         audit, enroll, key, role) has no check; admin routes are AUTH002's
TRUST002 simulation, demo, debug or test route on the production app that uses the same state objects as the real routes
TRUST003 client-controlled trust label: a request field named role, channel, verified, trusted or sensitivity decides policy
TRUST004 signing or encryption key that falls back to a per-process random value or a placeholder literal when unset
TRUST005 revocation, consent, audit or token state kept in an in-memory database or an unpruned dict or set
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Dict, List, Set, Tuple

from .files import Project, SourceFile, py_tree, source_segment
from .model import Route
from .routematrix import MATCHER, middleware_covers

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")


def _code(project: Project, kinds: Tuple[str, ...] = ("py", "js")) -> List[SourceFile]:
    return [f for f in project.files if f.kind in kinds and not f.is_test and f.text]


def _route_line(project: Project, r: Route, text_line: str) -> int:
    """File line of a source line of the route body (route bodies can carry synthetic prefixes, so search the file)."""
    sf = project.get(r.file)
    want = text_line.strip()
    if sf and want:
        lines = (sf.text or "").split("\n")
        for i in range(max(r.line - 4, 0), len(lines)):
            if want in lines[i]:
                return i + 1
    return r.line


# ------------------------------------------------------------------ app scope
# the object a route is registered on: `@app.post`, `@sim_app.get`, `router.post(`, `app.get(`
APP_CALL = re.compile(r"@[ \t]*(\w+)[ \t]*\.[ \t]*(?:get|post|put|patch|delete|route|api_route|websocket|head|options)\b"
                      r"|(?<![\w.])(\w+)[ \t]*\.[ \t]*(?:get|post|put|patch|delete|all|route)[ \t]*\(")
TOP_DEF = re.compile(r"(?:async[ \t]+)?(?:def|function|class)[ \t]+(\w+)")
SIM_APP = re.compile(r"(?i)(?:^|_)(?:sim|sims|simulation|demo|sandbox|playground|mock|fake)(?:_|$|app)")
_TOPS: Dict[int, List[str]] = {}


def _tops(sf: SourceFile) -> List[str]:
    """Per line, the top-level function or class it is in ("" at module level), computed once per file."""
    key = id(sf)
    if key not in _TOPS:
        out, cur = [], ""
        for ln in (sf.text or "").split("\n"):
            if ln[:1] not in ("", " ", "\t", "#", ")", "]", "}"):
                m = TOP_DEF.match(ln)
                cur = m.group(1) if m else ""
            out.append(cur)
        if len(_TOPS) > 512:
            _TOPS.clear()
        _TOPS[key] = out
    return _TOPS[key]


def app_scope(project: Project, r: Route) -> Tuple[str, str]:
    """(top-level function, app or router variable) the route is registered in: two apps built in one file
    (`create_app()` and `create_sim_app()`) are different scopes."""
    sf = project.get(r.file)
    if not sf or not sf.text:
        return "", ""
    lines = sf.text.split("\n")
    var = ""
    for i in range(min(r.line, len(lines)) - 1, max(r.line - 7, -1), -1):
        m = APP_CALL.search(lines[i])
        if m:
            var = m.group(1) or m.group(2)
            break
    tops = _tops(sf)
    if not 0 < r.line <= len(tops) or lines[r.line - 1][:1] not in (" ", "\t"):
        return "", var  # a module-level handler: its own name is not an app scope
    return tops[r.line - 1], var


def on_sim_app(project: Project, r: Route) -> bool:
    """The route belongs to a separate simulation or demo app (`create_sim_app()`, `sim_app`), not the production one."""
    fn, var = app_scope(project, r)
    return bool(SIM_APP.search(fn) or SIM_APP.search(var))


# ------------------------------------------------------------------ TRUST001
SENSITIVE = re.compile(r"(?i)(?:^|/)(?:consents?|revoke|revocations?|tokens|audit\w*|enroll\w*|keys|api[-_]?keys?"
                       r"|roles?|permissions?|secrets?|credentials?)(?=/|$|[-_.{])")
# routes that are public by design even when their name is sensitive
OPEN_BY_DESIGN = re.compile(r"(?i)login|logout|sign[-_]?(?:in|up)|register|oauth|callback|refresh|webhook|health|forgot"
                            r"|password|csrf|well-known|jwks|public")
# a read is sensitive when it exposes the audit chain, consents, revocations or secrets (not a list of key names)
READ_SENSITIVE = re.compile(r"(?i)(?:^|/)(?:consents?|revocations?|audit\w*|secrets?|credentials?)(?=/|$|[-_.{])")
ADMIN_PATH = re.compile(r"(?i)(?:^|/)admin")  # AUTH002 reports admin routes without auth
STRONG = re.compile(r"(?i)(?:^|/)(?:consents?|revoke|revocations?|enroll\w*|roles?|permissions?|api[-_]?keys?"
                    r"|keys|secrets?|credentials?)(?=/|$|[-_.{])")


# a guard the route model does not classify as auth: a FastAPI dependency named like a check, an Express
# middleware list before the handler (`[validatedRequest, isSingleUserMode]`); the route is not "left out"
UNMODELLED_GUARD = re.compile(r"\bDepends\(\s*(?:require|verify|ensure|check|get_current|current|validate|authori[sz]e"
                              r"|authenticate)_?\w*")
EXPRESS_GUARD = re.compile(r"^[ \t]*\[[^\]\n]*\b(?:valid\w*|require\w*|ensure\w*|verify\w*|protect\w*|guard\w*"
                           r"|authenticate\w*|authori[sz]e\w*|is[A-Z]\w*)\b", re.M)
# Next.js runs middleware.ts (proxy.ts from Next 16) before every route its matcher covers
NEXT_GATE = re.compile(r"(?:^|/)(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$")


def _guarded_elsewhere(project: Project, r: Route, gates: List[List[Tuple[str, object]]]) -> bool:
    if r.lang == "py":
        return bool(UNMODELLED_GUARD.search(r.body))
    head = "\n".join(r.body.split("\n")[:3])
    return bool(EXPRESS_GUARD.search(head)) or (r.framework == "next-app" and any(middleware_covers(g, r.path) for g in gates))


def _next_gates(project: Project) -> List[List[Tuple[str, object]]]:
    """The matchers of each Next.js middleware or proxy file: [("all", None)] without a matcher."""
    out: List[List[Tuple[str, object]]] = []
    for f in project.files:
        if f.kind != "js" or f.is_test or not f.text or not NEXT_GATE.search(f.rel):
            continue
        mm = MATCHER.search(f.text)
        gate: List[Tuple[str, object]] = []
        for spec in re.findall(r"""['"`]([^'"`\n]+)['"`]""", mm.group(1)) if mm else []:
            neg = re.search(r"\(\?!([^)\n]{0,200})\)", spec)
            if neg:
                gate.append(("except", [x.strip().lstrip("/").replace(".*", "").rstrip("/") for x in neg.group(1).split("|")]))
            else:
                gate.append(("prefix", re.sub(r"/:\w+[*+?]?$|/\(\.\*\)$|/\*$", "", spec) or "/"))
        out.append(gate or [("all", None)])
    return out


# shared objects a public route may legitimately write too (a database handle is every route's)
GENERIC_STATE = re.compile(r"(?i)^(?:db|database|session|conn|connection|cursor|engine|redis|cache|client|mongo|supabase|prisma|store)$")


def inconsistent_auth(project: Project, routes: List[Route], add: Add, heavy: Set[Tuple[str, int]]) -> None:
    from . import heuristics as H

    live = [r for r in routes if not (project.get(r.file) and project.get(r.file).is_test)  # type: ignore[union-attr]
            and r.lang in ("py", "js") and not on_sim_app(project, r)]
    scope = {id(r): app_scope(project, r) for r in live}
    authed = [r for r in live if r.has_auth]
    methods: Dict[str, List[str]] = {}
    gates = _next_gates(project)
    for r in live:
        if r.has_auth or OPEN_BY_DESIGN.search(r.path) or ADMIN_PATH.search(r.path):
            continue  # other languages: auth set on route groups and extractors is not modelled well enough yet
        if _guarded_elsewhere(project, r, gates):
            continue
        # an authenticated route counts unless it is registered on another app built in the same file
        refs = [a for a in authed if a.file != r.file or scope[id(a)] == scope[id(r)]]
        if (SENSITIVE if r.mutating else READ_SENSITIVE).search(r.path):
            if refs:
                ref = next((a for a in refs if a.file == r.file), refs[0])
                add(r.file, r.line, "TRUST001",
                    f"{'/'.join(r.methods)} {r.path} has no auth check, but {ref.path} ({ref.file}) has one: this "
                    "sensitive route was left out.")
            elif r.mutating and STRONG.search(r.path) and not authed:
                add(r.file, r.line, "TRUST001",
                    f"{'/'.join(r.methods)} {r.path} changes security state (consent, enrollment, keys, roles or revocation) "
                    "and no route in the app checks who is calling.")
            continue
        if not r.mutating or _is_sim(r) or H.PUBLIC_PATH.search(r.path):
            continue
        if not authed and (r.file, r.line) in heavy:
            add(r.file, r.line, "TRUST001",
                f"{'/'.join(r.methods)} {r.path} loads a model on each call and no route in the app checks who is "
                "calling: anyone can spend the server's compute.")
            continue
        same = [a for a in refs if a.file == r.file and scope[id(a)] == scope[id(r)]]
        if not same or H.MUTATION_EVIDENCE.search(r.body):
            continue  # direct database writes without auth are AUTH001's
        sf = project.get(r.file)
        names = {n.strip() for m in BOUND.finditer(sf.text or "") for n in m.group(1).split(",")} - NOT_STATE if sf else set()
        if not methods:
            methods = _method_bodies(project)
        for n in sorted(names):
            if GENERIC_STATE.match(n) or not re.search(r"\b" + re.escape(n) + r"\s*\.", r.body):
                continue
            if _writes_through(n, r.body, methods) and any(re.search(r"\b" + re.escape(n) + r"\s*\.", a.body) for a in same):
                ref = next(a for a in same if re.search(r"\b" + re.escape(n) + r"\s*\.", a.body))
                add(r.file, r.line, "TRUST001",
                    f"{'/'.join(r.methods)} {r.path} has no auth check but changes `{n}`, which {ref.path} changes only "
                    "after checking who is calling: the unauthenticated route reaches the same state.")
                break


# ------------------------------------------------------------------ TRUST002
SIM_SEG = re.compile(r"(?i)^(?:sim|sims|simulat\w*|demo\w*|debug|test|testing|sandbox|playground|mock\w*|fake\w*|dev)$")
# objects built once in the module or the app factory: `pipeline = build()`, `pipeline, scenarios = build()`
BOUND = re.compile(r"(?m)^[ \t]{0,4}(\w+(?:[ \t]*,[ \t]*\w+)*)[ \t]*(?::[^=\n]+)?=[ \t]*[\w.]+[ \t]*\(")
NOT_STATE = {"app", "router", "bp", "blueprint", "api", "limiter", "templates", "logger", "log", "settings", "config", "cfg",
             "env", "console", "server", "WEB_INDEX", "BASE_DIR"}


def _is_sim(r: Route) -> bool:
    return any(SIM_SEG.match(s) for s in r.path.split("/") if s)


def _indent(body: str) -> int:
    return len(body) - len(body.lstrip(" \t"))


# a method that changes its object: assigns or appends to `self.x`, writes its database, or issues, records or revokes
SELF_WRITE = re.compile(r"self\.[\w.]+[ \t]*(?:\[[^\]\n]*\][ \t]*)?=(?!=)|self\.[\w.]*\.(?:append|add|update|insert|setdefault|execute|commit|put)[ \t]*\("
                        r"|self\.[\w.]*?\b_?(?:issue|record|revoke|enroll|register|store|save|persist|mint|grant|consume)\w*[ \t]*\(")
WRITE_NAME = re.compile(r"_?(?:issue|record|revoke|enroll|register|store|save|persist|mint|grant|consume|append|add|insert)")
DEF = re.compile(r"(?m)^([ \t]*)def[ \t]+(\w+)[ \t]*\(")


def _method_bodies(project: Project) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for f in _code(project, ("py",)):
        text = f.text or ""
        heads = list(DEF.finditer(text))
        for i, m in enumerate(heads):
            # the body ends at the next def at the same or a lower indent, looked for among the next 200 defs
            end = next((n.start() for n in heads[i + 1:i + 200] if len(n.group(1)) <= len(m.group(1))), len(text))
            out.setdefault(m.group(2), []).append(text[m.end():end])
    return out


def _writes_through(name: str, body: str, methods: Dict[str, List[str]]) -> bool:
    """The route calls a method on `name` that changes the object (looked up one level deep, by method name)."""
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\.\s*([\w.]+)\s*\(", body):
        meth = m.group(1).rsplit(".", 1)[-1]
        if WRITE_NAME.match(meth) or any(SELF_WRITE.search(b) for b in methods.get(meth, ())):
            return True
    return False


def sim_routes(project: Project, routes: List[Route], add: Add) -> None:
    methods: Dict[str, List[str]] = {}
    by_file: Dict[str, List[Route]] = {}
    for r in routes:
        by_file.setdefault(r.file, []).append(r)
    for rel, rs in by_file.items():
        sf = project.get(rel)
        sims = [r for r in rs if _is_sim(r)]
        real = [r for r in rs if not _is_sim(r)]
        if not sf or sf.is_test or not sims or not real or not sf.text:
            continue
        if not methods:
            methods = _method_bodies(project)
        names = {n.strip() for m in BOUND.finditer(sf.text) for n in m.group(1).split(",")} - NOT_STATE
        base = min(_indent(r.body) for r in real)

        def uses(body: str, names: Set[str] = names) -> Set[str]:
            return {n for n in names if re.search(r"\b" + re.escape(n) + r"\s*(?:\.|\[)", body)}

        for r in sims:
            if _indent(r.body) > base or on_sim_app(project, r):  # registered under a condition, or on a separate sim app
                continue
            here = app_scope(project, r)
            real_use = set().union(set(), *(uses(x.body) for x in real if app_scope(project, x) == here))
            own = {n for n in names if re.search(r"(?m)^[ \t]+" + re.escape(n) + r"[ \t]*(?::[^=\n]+)?=(?!=)", r.body)}
            shared = sorted(n for n in (uses(r.body) - own) & real_use if _writes_through(n, r.body, methods))
            if shared:
                add(r.file, r.line, "TRUST002",
                    f"{'/'.join(r.methods)} {r.path} is a simulation/demo route on the production app and uses "
                    f"`{shared[0]}`, the same object the real routes use: whatever it issues, records or changes is real.")


# ------------------------------------------------------------------ TRUST003
TRUST_WORD = r"(?:\w*_)?(?:role|roles|channel|verified|is_verified|trusted|is_trusted|sensitivity|is_admin|isAdmin|admin|privileged|trust_level|trustLevel|clearance)"
TRUST_NAME = re.compile(r"(?i)^" + TRUST_WORD + r"$")
MODEL_CLASS = re.compile(r"(?m)^class[ \t]+(\w+)[ \t]*\([^)\n]*(?:BaseModel|Schema|TypedDict)[^)\n]*\)[ \t]*:")
FIELD = re.compile(r"(?m)^[ \t]+(\w+)[ \t]*:[^\n=]*(?:=|$)")
DECIDES = re.compile(r"\bif\b|\belif\b|[=!]==?|\bin\b|\?|\w[ \t]*=[ \t]*[^=]")
FORM_PARAM = re.compile(r"(?<!\w)(\w+)[ \t]*:[ \t]*[\w.\[\]| ]+=[ \t]*(?:Form|Query|Body|Header)[ \t]*\(")
BARE_TRUST_PARAM = re.compile(r"(?<!\w)(\w+)[ \t]*:[ \t]*[\w.\[\]| ]+(?:[ \t]*=[ \t]*(?![ \t]*(?:Depends|Security)\b)[^,\)\n]+)?")
REQ_FIELD = re.compile(r"""(?:req|request)\s*\.\s*(?:body|query|form|args|json|data|headers)\s*(?:\.\s*get\s*\(\s*['"]|\[\s*['"]|\.\s*)([\w-]+)""")
ADMIN_GATE = re.compile(r"(?i)permission|admin|superuser|require_role|has_role")
LOGGING_LINE = re.compile(r"(?i)^[ \t]*(?:logger|logging|console)\s*\.\s*\w+[ \t]*\(|^[ \t]*print[ \t]*\(")
CALL_ARG_USE = re.compile(
    r"(?i)\b(?:evaluate|verify|check|authori[sz]e|route|classify|admit|allow|grant|score|run_?pipeline|process|analy[sz]e)\w*[ \t]*\([^)\n]*\bX\b"
    r"|\b(?:channel|source_channel|role|trusted|verified|sensitivity)[ \t]*=[ \t]*X\b"
)


def _norm_trust_name(raw: str) -> str:
    norm = raw.strip().replace("-", "_").lower()
    return norm[2:] if norm.startswith("x_") else norm


def _is_policy_use(line: str, expr: str) -> bool:
    stripped = line.lstrip()
    if stripped.startswith(("#", "//")) or LOGGING_LINE.search(line):
        return False
    replaced = line.replace(expr, "X", 1)
    return bool(DECIDES.search(replaced) or CALL_ARG_USE.search(replaced))


def _collect_client_trust_uses(r: Route, models: Dict[str, Set[str]]) -> List[Tuple[int, str, str]]:
    uses: List[Tuple[int, str, str]] = []
    if r.lang == "py":
        sig_end = r.body.find(":\n", r.body.find("def "))
        sig = r.body[:sig_end if sig_end > 0 else len(r.body)]
        for name, model in re.findall(r"(\w+)[ \t]*:[ \t]*(\w+)", sig):
            for fld in models.get(model, ()):
                for m in re.finditer(r"\b" + re.escape(name) + r"\s*\.\s*" + re.escape(fld) + r"\b", r.body):
                    uses.append((m.start(), fld, f"{name}.{fld}"))
        seen_params: Set[str] = set()
        for m in FORM_PARAM.finditer(sig):
            if TRUST_NAME.match(m.group(1)):
                seen_params.add(m.group(1))
                for u in re.finditer(r"(?<![\w.])" + re.escape(m.group(1)) + r"\b", r.body[len(sig):]):
                    uses.append((len(sig) + u.start(), m.group(1), m.group(1)))
        for m in BARE_TRUST_PARAM.finditer(sig):
            pname = m.group(1)
            if pname in seen_params or pname in ("self", "cls", "request", "req") or not TRUST_NAME.match(pname):
                continue
            seen_params.add(pname)
            for u in re.finditer(r"(?<![\w.])" + re.escape(pname) + r"\b", r.body[len(sig):]):
                uses.append((len(sig) + u.start(), pname, pname))
    for m in REQ_FIELD.finditer(r.body):
        raw_fld = m.group(1)
        if TRUST_NAME.match(raw_fld) or TRUST_NAME.match(_norm_trust_name(raw_fld)):
            uses.append((m.start(), raw_fld, m.group(0)))
    return sorted(uses)


def _trust_models(project: Project) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {}
    for f in _code(project, ("py",)):
        text = f.text or ""
        heads = list(MODEL_CLASS.finditer(text))
        for i, m in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            block = text[m.end():end]
            stop = re.search(r"(?m)^\S", block)
            fields = {fm.group(1) for fm in FIELD.finditer(block[:stop.start()] if stop else block)}
            hits = {x for x in fields if TRUST_NAME.match(x)}
            if hits:
                out[m.group(1)] = hits
    return out


def client_trust_labels(project: Project, routes: List[Route], add: Add) -> None:
    models = _trust_models(project)
    for r in routes:
        if (r.has_auth and ADMIN_GATE.search(r.body)) or on_sim_app(project, r):
            continue  # an admin choosing a role or label is the point of the route; a sandbox app plays both sides
        for off, fld, expr in _collect_client_trust_uses(r, models):
            line = r.body[r.body.rfind("\n", 0, off) + 1: (r.body.find("\n", off) + 1 or len(r.body) + 1) - 1]
            if _is_policy_use(line, expr):
                add(r.file, _route_line(project, r, line), "TRUST003",
                    f"{'/'.join(r.methods)} {r.path} takes `{fld}` from the client (`{expr}`) and uses it in a decision: "
                    "the caller picks their own role, channel or trust level.")
                break


# ------------------------------------------------------------------ TRUST004
KEY_ENV = r"['\"](\w*(?:SECRET|KEY|SIGN\w*|HMAC|SALT|PEPPER|JWT|TOKEN)\w*)['\"]"
ENV_READ = re.compile(r"(?i)(?:environ\s*\.\s*get|getenv)\s*\(\s*" + KEY_ENV + r"|process\.env\.(\w*(?:SECRET|KEY|SIGN\w*|HMAC|SALT|PEPPER|JWT|TOKEN)\w*)")
RANDOM = re.compile(r"secrets\s*\.\s*token_\w+\s*\(|os\s*\.\s*urandom\s*\(|crypto\s*\.\s*randomBytes\s*\(|Fernet\s*\.\s*generate_key\s*\(")
PLACEHOLDER = re.compile(r"""(?i)['"](?:ephemeral[\w-]*|change[-_]?me[\w-]*|dev[-_]?secret|insecure[\w-]*|default[-_]?secret|my[-_]?secret|supersecret|secret|your[-_]secret[-_]key)['"]""")
PERSISTED = re.compile(r"\.write(?:_text)?[ \t]*\(|\bset_key[ \t]*\(|writeFileSync[ \t]*\(")
OR_LITERAL = re.compile(r"^[^\n)]*\)[ \t]*\)?[ \t]*or[ \t]*" + PLACEHOLDER.pattern[4:], re.I)
ASSIGN_ENV = re.compile(r"(?m)^[ \t]*(\w+)[ \t]*=[ \t]*os\s*\.\s*(?:environ\s*\.\s*get|getenv)\s*\(\s*" + KEY_ENV)
DEV_GUARD = re.compile(r"(?i)\bif\b[^\n]*(?:debug|testing|test_mode|development)")
# an API or auth token (no signing secret in its name) that the server prints or logs when it generates one
ANNOUNCED_TOKEN = re.compile(r"(?i)^(?!\w*(?:SECRET|SIGN|HMAC|SALT|PEPPER|JWT|_KEY))\w*TOKEN\w*$")
ANNOUNCED = re.compile(r"\bprint\s*\(|\blog(?:ger|ging)?\s*\.\s*(?:warning|warn|info)\s*\(")


# a production guard that refuses to start: `if is_prod:` / `if not is_dev:` / `if env not in ("dev", ...)` / `if strict_mode:` ... `raise RuntimeError`
PROD_IF = re.compile(
    r"(?im)^[ \t]*(?:if|elif)\b[^\n]*(?:"
    r"prod"
    r"|not[ \t]+(?:is_?)?(?:dev\w*|debug|local)\b"
    r"|!=[ \t]*['\"](?:dev|development|test|local)['\"]"
    r"|not[ \t]+in[ \t]*[({\[]['\"](?:dev|development|test|local)['\"]"
    r"|\bstrict_?mode\b|\brequire_?keys\b"
    r")"
)
REQ_COLLECTION = re.compile(r"(?im)^[ \t]*(?:REQUIRED_(?:PROD_)?(?:VARS|KEYS|ENVS|SECRETS))[ \t]*=[ \t]*[({\[]")
EXITS = re.compile(r"\braise\b|\bsys\.exit\b|\bSystemExit\b|\bprocess\.exit\b|\bthrow\b")
UPPER_NAME = re.compile(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b")


def fail_closed(project: Project) -> Tuple[Set[str], bool]:
    """Environment variables, and whether `:memory:` stores, that production mode refuses to start without."""
    envs: Set[str] = set()
    memory = False
    for f in _code(project):
        text = f.text or ""
        collections: Dict[str, Set[str]] = {}
        for cm in REQ_COLLECTION.finditer(text):
            cname = cm.group(0).split("=")[0].strip()
            snippet = text[cm.start():cm.start() + 600]
            collections[cname] = set(UPPER_NAME.findall(snippet)) - {cname}
        for m in PROD_IF.finditer(text):
            window = "\n".join(text[m.start():m.start() + 6000].split("\n")[:40])
            if EXITS.search(window):
                found_names = set(UPPER_NAME.findall(window))
                envs |= found_names
                for cname in found_names & set(collections):
                    envs |= collections[cname]
                memory = memory or ":memory:" in window
    return envs, memory


def _not_code(line: str) -> bool:
    """A comment, or a pattern that describes the code this module looks for (a scanner scanning itself)."""
    return line.lstrip().startswith(("#", "//")) or "re.compile(" in line


def ephemeral_secret(project: Project, add: Add, guarded: Set[str]) -> None:
    for f in _code(project):
        text = f.text or ""
        lines = text.split("\n")
        seen: Set[int] = set()
        for m in ENV_READ.finditer(text):
            n = f.line_at(m.start())
            if _not_code(lines[n - 1]):
                continue
            eol = text.find("\n", m.end())
            tail = text[m.end(): eol if eol >= 0 else len(text)]
            env = m.group(1) or m.group(2)
            if RANDOM.search(tail):
                kind = "random"
            elif f.kind == "py" and OR_LITERAL.search(tail):
                kind = "literal"  # `getenv("X", "changeme")` and `process.env.X || "changeme"` are SEC004's
            else:
                continue
            if n in seen or DEV_GUARD.search(lines[n - 2] if n > 1 else ""):
                continue
            seen.add(n)
            _report(f, n, env, kind, add, env in guarded)
        # `env = os.environ.get("X_SECRET")` ... `else: resolved = secrets.token_hex(32)` a few lines later
        for m in ASSIGN_ENV.finditer(text):
            n = f.line_at(m.start())
            for k in range(n, min(n + 12, len(lines))):
                if RANDOM.search(lines[k]) and "=" in lines[k] and k + 1 not in seen:
                    seen.add(k + 1)
                    after = "\n".join(lines[k + 1:k + 8])
                    if ANNOUNCED_TOKEN.search(m.group(2)) and ANNOUNCED.search(after):
                        break  # an access token generated at startup and shown to the operator: a fail-closed default
                    if not PERSISTED.search("\n".join(lines[k + 1:k + 5])):  # a generated key saved for next time is stable
                        _report(f, k + 1, m.group(2), "random", add, m.group(2) in guarded)
                    break


def _report(f: SourceFile, line: int, env: str, kind: str, add: Add, guarded: bool = False) -> None:
    if guarded:
        add(f, line, "TRUST004",
            f"Dev-mode fallback: the key from `{env}` becomes a per-process random value when unset, but production "
            "mode refuses to start without it.", "low")
    elif kind == "random":
        add(f, line, "TRUST004",
            f"The key from `{env}` falls back to a random value generated per process when the variable is unset: "
            "signatures from one worker fail on another, all are invalid after a restart, and a deployment that forgot "
            "the variable runs instead of failing.")
    else:
        add(f, line, "TRUST004",
            f"The key from `{env}` falls back to a placeholder literal when the variable is unset, so a deployment that "
            "forgot it signs with a key anyone can read in the source.", "high")


# ------------------------------------------------------------------ TRUST005
STATE_CTX = re.compile(r"(?i)revok|revocation|consent|audit|ledger|token|nonce|challenge|replay|blocklist|denylist|quota|custody|finality|lease|epoch|capabilit|approval|tx_state|commit")
MEMORY_DB = re.compile(r"""['"]:memory:['"]""")
STATE_NAME = (r"_?\w*(?:revok|revocation|consent|nonce|black_?list|block_?list|deny_?list|finality|lease|epoch|capabilit|approval|tx_?state|(?<![A-Za-z])otp|(?-i:Otp)"
              r"|(?:issued|consumed|used|valid|active|refresh|reset|auth|access|api|finality|capability|commit|approval)_?(?:tokens?|leases?|grants?|epochs?))\w*")
DURABLE_STATE_NAME = re.compile(
    r"(?i)(?:finality|lease|epoch|capability|tx_?state|commit|approval)"
)
DURABLE_BACKING = re.compile(
    r"(?i)\b(?:sqlite3\.connect\s*\(\s*(?!['\"]:memory:['\"])|sqlalchemy|asyncpg|psycopg|pymongo|redis|aioredis|postgres|mysql|fsync|wal_path|write_ahead|shelve\.open|db_path)\b"
)
STATE_DEF = re.compile(r"(?mi)^[ \t]*((?:self[ \t]*\.[ \t]*)?" + STATE_NAME + r")[ \t]*(?::[^=\n]+)?=[ \t]*"
                       r"(?:\{[ \t]*\}|dict[ \t]*\([ \t]*\)|set[ \t]*\([ \t]*\)|(?:collections[ \t]*\.[ \t]*)?defaultdict[ \t]*\(|new[ \t]+(?:Map|Set)[ \t]*\()")
JS_STATE_DEF = re.compile(r"(?mi)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(" + STATE_NAME + r")[ \t]*(?::[^=\n]+)?=[ \t]*"
                          r"(?:\{[ \t]*\}|new[ \t]+(?:Map|Set)[ \t]*(?:<[^>\n]*>)?[ \t]*\([ \t]*\))")  # empty: filled at run time
EXPIRY_LIB = re.compile(r"TTLCache|ExpiringDict|expiringdict|lru-cache|node-cache|redis", re.I)


def _check_durable_counter(f: SourceFile, text: str, add: Add) -> None:
    """Flag in-memory lease epoch counters (`self._lease_epoch = 0`) with no durable store."""
    if f.kind != "py" or DURABLE_BACKING.search(text):
        return
    for m in re.finditer(r"(?mi)^[ \t]*(self[ \t]*\.[ \t]*_?(?:lease_?epoch|epoch|fencing_?token|revocation_?version))\s*(?::[^=\n]+)?=\s*\d+\s*$", text):
        add(f, f.line_at(m.start(1)), "TRUST005",
            f"`{m.group(1).strip()}` tracks lease/revocation epoch only in process memory: it resets on restart and "
            "diverges across workers, allowing stale leases to commit.")


def in_memory_state(project: Project, add: Add, memory_guarded: bool) -> None:
    for f in _code(project):
        if f.is_client:
            continue  # browser code: its state lives in one user's page, not in a server process
        text = f.text or ""
        m = next((m for m in MEMORY_DB.finditer(text)
                  if _security_context(text, m.start(), f.rel) and not _not_code(f.line(f.line_at(m.start())))), None)
        if m and memory_guarded:
            add(f, f.line_at(m.start()), "TRUST005",
                "Dev-mode fallback: security state defaults to an in-memory database, but production mode refuses to "
                "start with `:memory:` stores.", "low")
        elif m:
            add(f, f.line_at(m.start()), "TRUST005",
                "Security state (revocations, consents, audit entries or tokens) is kept in an in-memory database: it "
                "is lost on every restart and each worker has its own copy, so a revocation does not stick.")
        _check_durable_counter(f, text, add)
        if EXPIRY_LIB.search(text):
            continue
        has_durable = bool(DURABLE_BACKING.search(text)) and not bool(MEMORY_DB.search(text))
        for d in (STATE_DEF if f.kind == "py" else JS_STATE_DEF).finditer(text):
            name = d.group(1).split(".")[-1].strip()
            if f.kind == "py" and "." not in d.group(1) and _in_function(text, d.start(1)):
                continue  # a local variable: built and dropped on each call
            if f.kind != "py" and d.group(0)[:1] in " \t":
                continue  # an indented const/let/var lives in a function or block, not in the module
            is_durable_critical = bool(DURABLE_STATE_NAME.search(name))
            pruned = re.search(r"\b" + re.escape(name) + r"\s*\.\s*(?:pop|popitem|clear|discard|remove|delete)\s*\(|\bdel\s+[\w.]*\b"
                               + re.escape(name) + r"\s*\[|\b" + re.escape(name) + r"\s*=\s*\{[^}\n]*\bfor\b", text)
            # assigned again after its definition (`lastNonces = new Map()` on each render): it is replaced, not grown
            reset = re.search(r"(?m)^[ \t]*(?:self[ \t]*\.[ \t]*)?" + re.escape(name) + r"[ \t]*=(?!=)", text[d.end():])
            if (pruned or reset) and not (is_durable_critical and not has_durable):
                continue
            if is_durable_critical and has_durable:
                continue
            add(f, f.line_at(d.start(1)), "TRUST005",
                f"`{name}` keeps security state in process memory with no expiry or durable store: it is forgotten on "
                "restart and is not shared between workers, so a revoked or used token can be accepted again.")


def _in_function(text: str, at: int) -> bool:
    """The Python line at offset `at` is inside a def (climbing out through if/for/with blocks; a class body is not)."""
    line_start = text.rfind("\n", 0, at) + 1
    indent = at - line_start
    for line in reversed(text[:line_start].split("\n")):
        if indent == 0:
            return False
        stripped = line.lstrip()
        if stripped and not stripped.startswith(("#", ")", "]")) and len(line) - len(stripped) < indent:
            if stripped.startswith(("def ", "async def ")):
                return True
            if stripped.startswith("class "):
                return False
            indent = len(line) - len(stripped)
    return False


def _security_context(text: str, at: int, rel: str) -> bool:
    if STATE_CTX.search(rel.rsplit("/", 1)[-1]):
        return True
    line_start = text.rfind("\n", 0, at) + 1
    if STATE_CTX.search(text[line_start:at]):  # an audit ledger built on an in-memory database
        return True
    heads = re.findall(r"(?m)^class[ \t]+(\w+)", text[:at])
    return bool(heads and STATE_CTX.search(heads[-1]))


def _heavy_routes(project: Project, routes: List[Route]) -> Set[Tuple[str, int]]:
    """Routes that load a model per request (REL028's analysis), computed only for apps with no auth at all."""
    from . import logicscan

    py_routes = [r for r in routes if r.lang == "py"]
    if not py_routes or any(r.has_auth for r in routes):
        return set()
    out: Set[Tuple[str, int]] = set()
    logicscan.model_per_request(logicscan._Py(project), py_routes, lambda rel, line, *a: out.add((rel, line)))
    return out


# ------------------------------------------------------------------ REL029
# a map that tracks clients or long-lived ingested/source state
PER_CLIENT = re.compile(r"(?i)rate_?limit|limiter|throttl|_hits\b|\.hits\b|attempts|lockout|_ips?\b|\bips?_|by_ip|per_ip|requests_by")
PERSISTENT_COLLECTION = re.compile(
    r"(?i)^_?(?:source_?norms|source_?vec_?sum|chunk_?step|sources|chunks|factors|snapshots|embeddings_by_source|history|records|sessions)\w*$"
)
BOUNDED = re.compile(r"(?i)maxlen|maxsize|max_keys|max_entries|max_size|ttlcache|lrucache|lru_cache|expire|evict|prune|cleanup|pop\s*\(|popitem\s*\(")
EVICT = ("pop", "popitem", "clear")


def _dynamic_write_outside_init(cls_node: ast.ClassDef, ref: str) -> int:
    for item in cls_node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name != "__init__":
            line, _ev = _growth(item, ref)
            if line:
                return line
    return 0


def _unbounded_class_collections(f: SourceFile, tree: ast.Module, add: Add, seen_decls: Set[Tuple[str, int]]) -> None:
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        cls_src = source_segment(f.text or "", node) or ""
        if BOUNDED.search(cls_src):
            continue
        found: Dict[str, int] = {}
        for n in ast.walk(node):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and _empty_map(n.value):
                t = n.targets[0] if isinstance(n, ast.Assign) else n.target
                if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                    if PERSISTENT_COLLECTION.match(t.attr):
                        found.setdefault(t.attr, n.lineno)
        for attr, decl in found.items():
            ref = f"self.{attr}"
            if (f.rel, decl) in seen_decls:
                continue
            wline = _dynamic_write_outside_init(node, ref)
            _any, evicts = _growth(node, ref)
            if wline and not evicts:
                seen_decls.add((f.rel, decl))
                add(f, decl, "REL029",
                    f"`{ref}` grows under dynamic keys (written at line {wline}) with no eviction, TTL or size cap: "
                    "long-running processes accumulate unbounded memory.")


def _empty_map(v: ast.expr) -> bool:
    return isinstance(v, ast.Dict) and not v.keys or isinstance(v, ast.Call) and \
        isinstance(v.func, (ast.Name, ast.Attribute)) and \
        (v.func.id if isinstance(v.func, ast.Name) else v.func.attr) in ("dict", "defaultdict") and not \
        (isinstance(v.func, ast.Name) and v.func.id == "dict" and (v.args or v.keywords))


def _growth(scope: ast.AST, ref: str) -> Tuple[int, bool]:
    """(line of the first write under a computed key, whether anything removes keys or checks the size)."""
    line, evicts = 0, False
    for n in ast.walk(scope):
        if isinstance(n, (ast.Assign, ast.AugAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Subscript) and ast.unparse(t.value) == ref and not isinstance(t.slice, ast.Constant):
                    line = line or n.lineno
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and ast.unparse(n.func.value) == ref:
            if n.func.attr == "setdefault" and n.args and not isinstance(n.args[0], ast.Constant):
                line = line or n.lineno
            elif n.func.attr in EVICT:
                evicts = True
        elif isinstance(n, ast.Delete) and any(isinstance(t, ast.Subscript) and ast.unparse(t.value) == ref for t in n.targets):
            evicts = True
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "len" and n.args \
                and ast.unparse(n.args[0]) == ref:
            evicts = True  # a size check caps it
    return line, evicts


def _unbounded_class_collections_project(project: Project, add: Add) -> None:
    seen_decls: Set[Tuple[str, int]] = set()
    for f in _code(project):
        if not f.rel.endswith(".py"):
            continue
        text = f.text or ""
        if not (PERSISTENT_COLLECTION.search(text) or re.search(r"(?i)source_?norms|source_?vec_?sum|chunk_?step|\.(?:sources|chunks|factors|snapshots)\b", text)):
            continue
        try:
            tree = py_tree(f)
        except (SyntaxError, ValueError):
            continue
        _unbounded_class_collections(f, tree, add, seen_decls)


def unbounded_state(project: Project, add: Add) -> None:
    seen_decls: Set[Tuple[str, int]] = set()
    for f in _code(project):
        if not f.rel.endswith(".py"):
            continue
        text = f.text or ""
        try:
            tree = py_tree(f)
        except (SyntaxError, ValueError):
            continue
        if not PER_CLIENT.search(text):
            continue
        cands: List[Tuple[ast.AST, str, str, int]] = []  # (scope, reference, name, line of the empty map)
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and _empty_map(node.value):
                t = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if isinstance(t, ast.Name):
                    cands.append((tree, t.id, t.id, node.lineno))
            elif isinstance(node, ast.ClassDef):
                for n in ast.walk(node):
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and _empty_map(n.value):
                        t = n.targets[0] if isinstance(n, ast.Assign) else n.target
                        if isinstance(t, ast.Attribute) and ast.unparse(t.value) == "self":
                            cands.append((node, "self." + t.attr, node.name + "." + t.attr, n.lineno))
        seen: Set[Tuple[int, str]] = set()
        for scope, ref, name, decl in cands:
            if (id(scope), ref) in seen or (f.rel, decl) in seen_decls:
                continue  # assigned in two places: one finding, at the first
            seen.add((id(scope), ref))
            where = name + " " + f.rel.rsplit("/", 1)[-1][:-3]  # `RateLimiter._hits`, or a module named rate_limit.py
            if not PER_CLIENT.search(where) or BOUNDED.search(source_segment(text, scope) or text):
                continue  # the scope caps or expires its keys
            line, evicts = _growth(scope, ref)
            if line and not evicts:
                seen_decls.add((f.rel, decl))
                add(f, decl, "REL029",
                    f"`{ref}` gains a key for every new client (first written on line {line}) and nothing removes keys "
                    "or caps its size: many distinct addresses or keys grow it until the process runs out of memory.")


# ------------------------------------------------------------------ TRUST006 & AST TRUST003
_META_KEYS = frozenset({"_meta", "meta", "metadata", "context", "params", "payload", "arguments"})
_TRUST_OVERRIDE_KEYS = frozenset({
    "caller_tier", "trust_tier", "taint_label", "taint", "provenance",
    "trust_level", "security_level", "clearance", "authority", "is_trusted", "trusted",
})
_IDENTITY_OVERRIDE_KEYS = frozenset({"run_id", "branch_id"})
_PRIV_CALL_NAMES = re.compile(
    r"(?i)^_?(?:submit_tool_call|execute_tool|run_tool|dispatch|authorize|evaluate|admit|grant|commit|try_commit|sign|seal|promote)$"
)
_PRIV_ROLES = frozenset({"system", "developer", "assistant"})
_SERVER_DERIVED = re.compile(
    r"(?i)\b(?:session|current_user|auth_user|authenticated_user|principal|verified_claims|server_role|Depends)\b"
)
_ENTRY_PARAMS = frozenset({"params", "payload", "messages", "request", "body", "meta", "event", "rpc_req", "msg"})


def _get_dict_key(expr: ast.AST) -> Tuple[str, str]:
    """Return (receiver_name, literal_key) for `d.get('k', ...)` or `d['k']`, else ('', '')."""
    while isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
        expr = expr.values[0]
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and expr.args:
        if isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
            recv = ast.unparse(expr.func.value) if isinstance(expr.func.value, (ast.Name, ast.Attribute)) else ""
            return recv, expr.args[0].value
    if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str):
        recv = ast.unparse(expr.value) if isinstance(expr.value, (ast.Name, ast.Attribute)) else ""
        return recv, expr.slice.value
    return "", ""


def _record_meta_taint_assign(
    st: ast.Assign | ast.AnnAssign, meta_vars: Set[str], trust_vars: Dict[str, str], role_vars: Set[str], msg_vars: Set[str],
) -> None:
    if st.value is None:
        return
    tgt = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else (st.target if isinstance(st, ast.AnnAssign) else None)
    if not isinstance(tgt, ast.Name):
        return
    val_txt = ast.unparse(st.value)
    if _SERVER_DERIVED.search(val_txt) and not any(mv in val_txt for mv in meta_vars):
        return
    recv, key = _get_dict_key(st.value)
    low_k = key.lower()
    if low_k in _META_KEYS or any(mv in val_txt for mv in ("_meta", "get(\"_meta\")", "get('_meta')")):
        meta_vars.add(tgt.id)
    if low_k in _TRUST_OVERRIDE_KEYS or low_k in _IDENTITY_OVERRIDE_KEYS:
        if recv in meta_vars or recv.split(".")[0] in meta_vars or not recv:
            trust_vars[tgt.id] = low_k
    if low_k == "role" and (recv in msg_vars or recv in meta_vars):
        role_vars.add(tgt.id)


def _collect_meta_taints(fn: ast.AST) -> Tuple[Set[str], Dict[str, str], Set[str]]:
    """Return (meta_vars, trust_var->key, role_vars) derived from untrusted params/messages."""
    args = getattr(fn, "args", None)
    if args is None:
        return set(), {}, set()
    pnames = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs) if a.arg not in ("self", "cls")}
    meta_vars = {p for p in pnames if p in _ENTRY_PARAMS or p.endswith(("params", "payload", "messages", "meta"))}
    trust_vars: Dict[str, str] = {}
    role_vars: Set[str] = set()
    msg_vars = {p for p in pnames if "message" in p.lower()}
    for st in ast.walk(fn):
        if isinstance(st, ast.For) and isinstance(st.target, ast.Name):
            if {n.id for n in ast.walk(st.iter) if isinstance(n, ast.Name)} & msg_vars:
                msg_vars.add(st.target.id)
        elif isinstance(st, (ast.Assign, ast.AnnAssign)):
            _record_meta_taint_assign(st, meta_vars, trust_vars, role_vars, msg_vars)
    return meta_vars, trust_vars, role_vars


def _is_priv_role_check(test: ast.AST, role_vars: Set[str]) -> bool:
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.Eq)):
        if isinstance(test.left, ast.Name) and test.left.id in role_vars:
            vals = {c.value for c in ast.walk(test.comparators[0]) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            return bool(vals & _PRIV_ROLES)
    return False


def _check_role_bypass_if(f: SourceFile, n: ast.If, role_vars: Set[str], add: Add, seen: Set[Tuple[str, int, str]]) -> None:
    if not (role_vars and _is_priv_role_check(n.test, role_vars)):
        return
    body_txt = " ".join(ast.unparse(s) for s in n.body)
    else_txt = " ".join(ast.unparse(s) for s in n.orelse)
    if "sanitize" in else_txt.lower() and "sanitize" not in body_txt.lower():
        key = (f.rel, n.lineno, "TRUST003")
        if key not in seen:
            seen.add(key)
            add(f, n.lineno, "TRUST003",
                "Client-supplied message `role` controls whether sanitization is skipped: a caller can spoof "
                "`system`, `developer` or `assistant` messages.")


def _check_tainted_call_args(
    f: SourceFile, n: ast.Call, meta_vars: Set[str], trust_vars: Dict[str, str], add: Add, seen: Set[Tuple[str, int, str]],
) -> None:
    cname = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
    if not _PRIV_CALL_NAMES.match(cname):
        return
    for kw in n.keywords:
        if not kw.arg or kw.arg.lower() not in (_TRUST_OVERRIDE_KEYS | _IDENTITY_OVERRIDE_KEYS):
            continue
        val = kw.value
        hit = trust_vars[val.id] if isinstance(val, ast.Name) and val.id in trust_vars else ""
        if not hit:
            recv, k = _get_dict_key(val)
            if k.lower() in (_TRUST_OVERRIDE_KEYS | _IDENTITY_OVERRIDE_KEYS) and (recv in meta_vars or recv.split(".")[0] in meta_vars):
                hit = k.lower()
        if hit:
            k_seen = (f.rel, n.lineno, "TRUST006")
            if k_seen not in seen:
                seen.add(k_seen)
                add(f, n.lineno, "TRUST006",
                    f"Untrusted metadata field `{hit}` is passed as `{kw.arg}` to `{cname}()`: the caller can "
                    "override trust tier, taint provenance or execution identity.")
            break


def _scan_fn_trust_provenance(f: SourceFile, fn: ast.AST, add: Add, seen: Set[Tuple[str, int, str]]) -> None:
    meta_vars, trust_vars, role_vars = _collect_meta_taints(fn)
    if not meta_vars and not trust_vars and not role_vars:
        return
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            _check_role_bypass_if(f, n, role_vars, add, seen)
        elif isinstance(n, ast.Call):
            _check_tainted_call_args(f, n, meta_vars, trust_vars, add, seen)


_PROVENANCE_HINT_RE = re.compile(
    r"(?i)(?:sanitize|\b(?:submit_tool_call|execute_tool|run_tool|dispatch|authorize|evaluate|admit|grant|commit|try_commit|sign|seal|promote)\b)"
)


def untrusted_security_context(project: Project, add: Add) -> None:
    seen: Set[Tuple[str, int, str]] = set()
    for f in _code(project, ("py",)):
        if not _PROVENANCE_HINT_RE.search(f.text or ""):
            continue
        try:
            tree = py_tree(f)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _scan_fn_trust_provenance(f, node, add, seen)


def run(project: Project, routes: List[Route], add: Add) -> None:
    guarded, memory_guarded = fail_closed(project)
    inconsistent_auth(project, routes, add, _heavy_routes(project, routes))
    sim_routes(project, routes, add)
    client_trust_labels(project, routes, add)
    untrusted_security_context(project, add)
    ephemeral_secret(project, add, guarded)
    in_memory_state(project, add, memory_guarded)
    unbounded_state(project, add)
    _unbounded_class_collections_project(project, add)
