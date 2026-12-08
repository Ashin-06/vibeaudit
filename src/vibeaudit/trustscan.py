"""Trust-boundary and security-state logic flaws that pattern rules miss (all experimental).

TRUST001 inconsistent auth: other routes check auth (or none do), and a sensitively named route (consent, token, revoke,
         audit, enroll, key, role) has no check; admin routes are AUTH002's
TRUST002 simulation, demo, debug or test route on the production app that uses the same state objects as the real routes
TRUST003 client-controlled trust label: a request field named role, channel, verified, trusted or sensitivity decides policy
TRUST004 signing or encryption key that falls back to a per-process random value or a placeholder literal when unset
TRUST005 revocation, consent, audit or token state kept in an in-memory database or an unpruned dict or set
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Set, Tuple

from .files import Project, SourceFile
from .model import Route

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


def inconsistent_auth(project: Project, routes: List[Route], add: Add) -> None:
    live = [r for r in routes if not (project.get(r.file) and project.get(r.file).is_test)]  # type: ignore[union-attr]
    authed = [r for r in live if r.has_auth]
    for r in live:
        if r.has_auth or r.lang not in ("py", "js") or OPEN_BY_DESIGN.search(r.path) or ADMIN_PATH.search(r.path):
            continue  # other languages: auth set on route groups and extractors is not modelled well enough yet
        if not (SENSITIVE if r.mutating else READ_SENSITIVE).search(r.path):
            continue
        if authed:
            ref = next((a for a in authed if a.file == r.file), authed[0])
            add(r.file, r.line, "TRUST001",
                f"{'/'.join(r.methods)} {r.path} has no auth check, but {ref.path} ({ref.file}) has one: this "
                "sensitive route was left out.")
        elif r.mutating and STRONG.search(r.path):
            add(r.file, r.line, "TRUST001",
                f"{'/'.join(r.methods)} {r.path} changes security state (consent, enrollment, keys, roles or revocation) "
                "and no route in the app checks who is calling.")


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

        real_use = set().union(*(uses(r.body) for r in real))
        for r in sims:
            if _indent(r.body) > base:  # registered under a condition (`if settings.debug:`)
                continue
            shared = sorted(n for n in uses(r.body) & real_use if _writes_through(n, r.body, methods))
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
REQ_FIELD = re.compile(r"""(?:req|request)\s*\.\s*(?:body|query|form|args|json|data)\s*(?:\.\s*get\s*\(\s*['"]|\[\s*['"]|\.\s*)(\w+)""")
ADMIN_GATE = re.compile(r"(?i)permission|admin|superuser|require_role|has_role")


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
        if r.has_auth and ADMIN_GATE.search(r.body):
            continue  # an admin choosing a role or label is the point of the route
        # (offset in body, field) of each use of a client-supplied trust field
        uses: List[Tuple[int, str, str]] = []
        sig = ""
        if r.lang == "py":
            sig_end = r.body.find(":\n", r.body.find("def "))
            sig = r.body[:sig_end if sig_end > 0 else len(r.body)]
            for name, model in re.findall(r"(\w+)[ \t]*:[ \t]*(\w+)", sig):
                for fld in models.get(model, ()):
                    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\.\s*" + re.escape(fld) + r"\b", r.body):
                        uses.append((m.start(), fld, f"{name}.{fld}"))
            for m in FORM_PARAM.finditer(sig):
                if TRUST_NAME.match(m.group(1)):
                    for u in re.finditer(r"(?<![\w.])" + re.escape(m.group(1)) + r"\b", r.body[len(sig):]):
                        uses.append((len(sig) + u.start(), m.group(1), m.group(1)))
        for m in REQ_FIELD.finditer(r.body):
            if TRUST_NAME.match(m.group(1)):
                uses.append((m.start(), m.group(1), m.group(0)))
        for off, fld, expr in sorted(uses):
            line = r.body[r.body.rfind("\n", 0, off) + 1: (r.body.find("\n", off) + 1 or len(r.body) + 1) - 1]
            if DECIDES.search(line.replace(expr, "X", 1)) and not line.lstrip().startswith(("#", "//")):
                add(r.file, _route_line(project, r, line), "TRUST003",
                    f"{'/'.join(r.methods)} {r.path} takes `{fld}` from the client (`{expr}`) and uses it in a decision: "
                    "the caller picks their own role, channel or trust level.")
                break


# ------------------------------------------------------------------ TRUST004
KEY_ENV = r"['\"](\w*(?:SECRET|KEY|SIGN\w*|HMAC|SALT|PEPPER|JWT)\w*)['\"]"
ENV_READ = re.compile(r"(?i)(?:environ\s*\.\s*get|getenv)\s*\(\s*" + KEY_ENV + r"|process\.env\.(\w*(?:SECRET|KEY|SIGN\w*|HMAC|SALT|PEPPER|JWT)\w*)")
RANDOM = re.compile(r"secrets\s*\.\s*token_\w+\s*\(|os\s*\.\s*urandom\s*\(|crypto\s*\.\s*randomBytes\s*\(|Fernet\s*\.\s*generate_key\s*\(")
PLACEHOLDER = re.compile(r"""(?i)['"](?:ephemeral[\w-]*|change[-_]?me[\w-]*|dev[-_]?secret|insecure[\w-]*|default[-_]?secret|my[-_]?secret|supersecret|secret|your[-_]secret[-_]key)['"]""")
PERSISTED = re.compile(r"\.write(?:_text)?[ \t]*\(|\bset_key[ \t]*\(|writeFileSync[ \t]*\(")
OR_LITERAL = re.compile(r"^[^\n)]*\)[ \t]*\)?[ \t]*or[ \t]*" + PLACEHOLDER.pattern[4:], re.I)
ASSIGN_ENV = re.compile(r"(?m)^[ \t]*(\w+)[ \t]*=[ \t]*os\s*\.\s*(?:environ\s*\.\s*get|getenv)\s*\(\s*" + KEY_ENV)
DEV_GUARD = re.compile(r"(?i)\bif\b[^\n]*(?:debug|testing|test_mode|development)")


def _not_code(line: str) -> bool:
    """A comment, or a pattern that describes the code this module looks for (a scanner scanning itself)."""
    return line.lstrip().startswith(("#", "//")) or "re.compile(" in line


def ephemeral_secret(project: Project, add: Add) -> None:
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
            _report(f, n, env, kind, add)
        # `env = os.environ.get("X_SECRET")` ... `else: resolved = secrets.token_hex(32)` a few lines later
        for m in ASSIGN_ENV.finditer(text):
            n = f.line_at(m.start())
            for k in range(n, min(n + 12, len(lines))):
                if RANDOM.search(lines[k]) and "=" in lines[k] and k + 1 not in seen:
                    seen.add(k + 1)
                    if not PERSISTED.search("\n".join(lines[k + 1:k + 5])):  # a generated key saved for next time is stable
                        _report(f, k + 1, m.group(2), "random", add)
                    break


def _report(f: SourceFile, line: int, env: str, kind: str, add: Add) -> None:
    if kind == "random":
        add(f, line, "TRUST004",
            f"The key from `{env}` falls back to a random value generated per process when the variable is unset: "
            "signatures from one worker fail on another, all are invalid after a restart, and a deployment that forgot "
            "the variable runs instead of failing.")
    else:
        add(f, line, "TRUST004",
            f"The key from `{env}` falls back to a placeholder literal when the variable is unset, so a deployment that "
            "forgot it signs with a key anyone can read in the source.", "high")


# ------------------------------------------------------------------ TRUST005
STATE_CTX = re.compile(r"(?i)revok|revocation|consent|audit|ledger|token|nonce|challenge|replay|blocklist|denylist|quota|custody")
MEMORY_DB = re.compile(r"""['"]:memory:['"]""")
STATE_NAME = (r"_?\w*(?:revok|revocation|consent|nonce|black_?list|block_?list|deny_?list|otp"
              r"|(?:issued|consumed|used|valid|active|refresh|reset|auth|access|api)_?tokens?)\w*")
STATE_DEF = re.compile(r"(?mi)^[ \t]*((?:self[ \t]*\.[ \t]*)?" + STATE_NAME + r")[ \t]*(?::[^=\n]+)?=[ \t]*"
                       r"(?:\{[ \t]*\}|dict[ \t]*\([ \t]*\)|set[ \t]*\([ \t]*\)|(?:collections[ \t]*\.[ \t]*)?defaultdict[ \t]*\(|new[ \t]+(?:Map|Set)[ \t]*\()")
JS_STATE_DEF = re.compile(r"(?mi)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(" + STATE_NAME + r")[ \t]*(?::[^=\n]+)?=[ \t]*(?:\{[ \t]*\}|new[ \t]+(?:Map|Set)[ \t]*\()")
EXPIRY_LIB = re.compile(r"TTLCache|ExpiringDict|expiringdict|lru-cache|node-cache|redis", re.I)


def in_memory_state(project: Project, add: Add) -> None:
    for f in _code(project):
        text = f.text or ""
        m = next((m for m in MEMORY_DB.finditer(text)
                  if _security_context(text, m.start(), f.rel) and not _not_code(f.line(f.line_at(m.start())))), None)
        if m:
            add(f, f.line_at(m.start()), "TRUST005",
                "Security state (revocations, consents, audit entries or tokens) is kept in an in-memory database: it "
                "is lost on every restart and each worker has its own copy, so a revocation does not stick.")
        if EXPIRY_LIB.search(text):
            continue
        for d in (STATE_DEF if f.kind == "py" else JS_STATE_DEF).finditer(text):
            name = d.group(1).split(".")[-1].strip()
            pruned = re.search(r"\b" + re.escape(name) + r"\s*\.\s*(?:pop|popitem|clear|discard|remove|delete)\s*\(|\bdel\s+[\w.]*\b"
                               + re.escape(name) + r"\s*\[|\b" + re.escape(name) + r"\s*=\s*\{[^}\n]*\bfor\b", text)
            if pruned:
                continue
            add(f, f.line_at(d.start(1)), "TRUST005",
                f"`{name}` keeps security state in process memory with no expiry: it grows without bound, is forgotten on "
                "restart and is not shared between workers, so a revoked or used token can be accepted again.")


def _security_context(text: str, at: int, rel: str) -> bool:
    if STATE_CTX.search(rel.rsplit("/", 1)[-1]):
        return True
    line_start = text.rfind("\n", 0, at) + 1
    if STATE_CTX.search(text[line_start:at]):  # an audit ledger built on an in-memory database
        return True
    heads = re.findall(r"(?m)^class[ \t]+(\w+)", text[:at])
    return bool(heads and STATE_CTX.search(heads[-1]))


def run(project: Project, routes: List[Route], add: Add) -> None:
    inconsistent_auth(project, routes, add)
    sim_routes(project, routes, add)
    client_trust_labels(project, routes, add)
    ephemeral_secret(project, add)
    in_memory_state(project, add)
