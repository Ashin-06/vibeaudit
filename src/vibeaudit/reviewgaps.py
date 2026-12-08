"""Checks for gaps a manual review of a FastAPI + React agent app found after a clean scan (all preview).

REL007  rate limit missing on a sibling route: a limiter guards some chat, payment or create routes but not others
REL008  process-local rate limiter (module-level dict, list, Counter, Map) while the app runs several workers or
        replicas, or while another limiter in the project already uses Redis
DATA017 soft-delete bypass: a route loads a model that has deleted_at / is_deleted by id, checks the owner, and never
        checks the soft-delete flag
API003  duplicate API surface (info): one resource served by two route groups under different prefixes
CFG021  session cookie not Secure: COOKIE_SECURE=false, a settings default of False, or secure=False on a cookie
AUTH020 payment confirmed without the provider: a route marks an order paid with no signed webhook or provider lookup
QA015   integration tests never run by CI (info): a tests/integration or e2e folder that CI ignores or never names
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import heuristics as H
from .files import Project
from .model import Route

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

# ------------------------------------------------------------------ REL007
# a limiter applied to one route: `Depends(limit_ai_calls)`, `@limiter.limit("5/minute")`, `@rate_limit(...)`,
# express `router.post("/x", aiLimiter, handler)`
LIMIT_NAME = r"\w*(?:limit|throttl)\w*"
LIMIT_USE = re.compile(r"(?i)Depends\s*\(\s*(" + LIMIT_NAME + r")|@\s*(\w+\s*\.\s*limit)\s*\(|@\s*(" + LIMIT_NAME + r")\b"
                       r"|\.\s*(?:post|put|patch|delete|all)\s*\(\s*['\"`][^'\"`]*['\"`]\s*,\s*(?:\w+\s*,\s*)*?(" + LIMIT_NAME + r")\s*,")
# a limiter on every route: slowapi default_limits, a middleware, express app.use(limiter)
GLOBAL_LIMIT = re.compile(r"(?i)default_limits\s*=|SlowAPIMiddleware|add_middleware\s*\(\s*\w*(?:limit|throttl)\w*"
                          r"|app\s*\.\s*use\s*\(\s*(?:['\"`][^'\"`]*['\"`]\s*,\s*)?\w*(?:limit|throttl)\w*")
PAY_PATH = re.compile(r"(?i)checkout|payment|\bpay\b|/pay(?:/|$)|billing|subscri|/orders?(?:/|$)|purchase|refund")
LLM_PATH = re.compile(r"(?i)(?:^|/)(?:chat|messages?|completions?|ask|generate|prompt|assistant|agents?)(?:/|$)")
PARAM_TAIL = re.compile(r"[{<:][^/]*[}>]?/?$")


def _limiters(body: str) -> Set[str]:
    return {next(g for g in m.groups() if g).replace(" ", "") for m in LIMIT_USE.finditer(body)}


def _kind(r: Route) -> Optional[str]:
    if not r.mutating:
        return None
    if PAY_PATH.search(r.path):
        return "payment"
    if r.calls_llm or LLM_PATH.search(r.path):
        return "llm"
    if r.methods == ["POST"] and not PARAM_TAIL.search(r.path.rstrip("/")):
        return "create"
    return None


def rate_limit_siblings(project: Project, routes: List[Route], add: Add) -> None:
    groups: Dict[Tuple[str, str], List[Tuple[Route, Set[str]]]] = defaultdict(list)
    for r in routes:
        k = _kind(r)
        if k and not H.WEBHOOK_PATH.search(r.path):
            # create routes are siblings only within one router file; chat and payment routes across the project
            groups[(k, r.file if k == "create" else "")].append((r, _limiters(r.body)))
    groups = {g: rs for g, rs in groups.items() if any(n for _, n in rs) and not all(n for _, n in rs)}
    if not groups:
        return
    code = [f for f in project.files if f.kind in ("py", "js") and not f.is_test and f.text]
    if any(GLOBAL_LIMIT.search(f.text or "") for f in code):
        return
    # a router built with `dependencies=[Depends(limit_x)]` limits every route in its file
    router_limited = {f.rel for f in code if re.search(r"(?:APIRouter|include_router)\s*\([^)]*dependencies\s*=\s*\[[^\]]*"
                                                       + LIMIT_NAME, f.text or "", re.I)}
    label = {"llm": "model-calling", "payment": "payment", "create": "create"}
    for (k, _), rs in groups.items():
        ref, names = next((r, n) for r, n in rs if n)
        for r, n in rs:
            if not n and r.file not in router_limited:
                add(r.file, r.line, "REL007",
                    f"{'/'.join(r.methods)} {r.path} has no rate limit, but the {label[k]} route {ref.path} uses "
                    f"`{sorted(names)[0]}`.")


# ------------------------------------------------------------------ REL008
STATE = r"\w*(?:rate|limit|attempt|hits|bucket|window|request|call|usage|quota)\w*"
PY_STATE = re.compile(r"(?mi)^(" + STATE + r")\s*(?::[^=\n]+)?=\s*(?:\{\s*\}|\[\s*\]|dict\s*\(\s*\)|(?:collections\s*\.\s*)?"
                      r"(?:defaultdict|Counter|deque|OrderedDict)\s*\()")
JS_STATE = re.compile(r"(?mi)^(?:export\s+)?(?:const|let|var)\s+(" + STATE + r")\s*(?::[^=\n]+)?=\s*(?:new\s+Map\s*(?:<[^>\n]*>)?\s*\(|\{\s*\}|\[\s*\])")
LIMITER_FN = re.compile(r"(?i)(?:def|function|const|let)\s+\w*(?:limit|throttl)\w*")
_N = r"(?:[2-9]|[1-9]\d+)"
MULTI_WORKER = re.compile(r"(?i)--workers['\"]?[ \t,=]{1,8}['\"]?" + _N + r"\b|\bworkers[ \t]*=[ \t]*" + _N + r"\b|\bgunicorn\b[^\n]{0,300}?[\s\"']-w['\"]?[ \t,=]{0,8}['\"]?" + _N + r"\b"
                          r"|WEB_CONCURRENCY[ \t]*[=:][ \t]*['\"]?" + _N + r"\b|^[ \t]*replicas[ \t]*:[ \t]*" + _N + r"\b"
                          r"|\bmultiprocessing\.cpu_count[ \t]*\(|\bnum_workers[ \t]*=[ \t]*" + _N + r"\b", re.M)
REDIS_LIMIT = re.compile(r"(?i)storage_uri\s*=\s*['\"]?redis|redis[^\n]{0,80}(?:limit|throttl)|(?:limit|throttl)[^\n]{0,80}redis"
                         r"|@upstash/ratelimit|rate-limit-redis|RedisStore")


def process_local_limiter(project: Project, add: Add) -> None:
    candidates = [f for f in project.files if f.kind in ("py", "js") and not f.is_test and f.text and LIMITER_FN.search(f.text)]
    if not candidates:
        return
    deploy = [f for f in project.files if not f.is_test and f.text and f.kind in ("docker", "compose", "yaml", "other", "py", "json", "env")]
    workers = next((f.rel for f in deploy if MULTI_WORKER.search(f.text or "")), None)
    redis = next((f.rel for f in project.files if f.kind in ("py", "js") and not f.is_test and f.text and REDIS_LIMIT.search(f.text)), None)
    if not workers and not redis:
        return
    why = f"the app runs several workers or replicas ({workers})" if workers else f"another limiter already uses Redis ({redis})"
    for f in candidates:
        text = f.text or ""
        if f.rel == redis:
            continue
        for m in (PY_STATE if f.kind == "py" else JS_STATE).finditer(text):
            if re.search(r"\b" + re.escape(m.group(1)) + r"\b", text[m.end():]):  # used after it is defined
                add(f, f.line_at(m.start()), "REL008",
                    f"Rate limiter state `{m.group(1)}` lives in process memory, but {why}: each process counts "
                    "separately, so the real limit is the configured one times the number of processes.")
                break


# ------------------------------------------------------------------ DATA017
SOFT_FIELD = re.compile(r"\b(?:deleted_at|is_deleted|deletedAt|isDeleted)\b")
PY_CLASS = re.compile(r"(?m)^class\s+(\w+)\s*\(([^)]*)\)\s*:")
PRISMA_MODEL = re.compile(r"(?m)^model\s+(\w+)\s*\{([^}]*)\}")
GLOBAL_SOFT = re.compile(r"with_loader_criteria|do_orm_execute|\$extends\s*\(|\buse\s*\(\s*['\"]find|SoftDelete\w*Manager|paranoid\s*:\s*true")


def soft_delete(project: Project, routes: List[Route], add: Add) -> None:
    models: Set[str] = set()
    for f in project.files:
        if not f.text or f.is_test:
            continue
        if f.kind == "py":
            heads = list(PY_CLASS.finditer(f.text))
            for i, m in enumerate(heads):
                end = heads[i + 1].start() if i + 1 < len(heads) else len(f.text)
                if re.search(r"\b(?:deleted_at|is_deleted)\b\s*[:=]", f.text[m.end():end]):
                    models.add(m.group(1))
        elif f.rel.endswith(".prisma"):
            models |= {m.group(1) for m in PRISMA_MODEL.finditer(f.text) if SOFT_FIELD.search(m.group(2))}
        if GLOBAL_SOFT.search(f.text) and SOFT_FIELD.search(f.text):
            return  # deleted rows are filtered once for every query
    if not models:
        return
    for r in routes:
        if not r.params or SOFT_FIELD.search(r.body) or not r.has_auth:
            continue
        for name in sorted(models):
            n, low = re.escape(name), re.escape(name[:1].lower() + name[1:])
            load = re.search(r"\.\s*get\s*\(\s*" + n + r"\s*,|query\s*\(\s*" + n + r"\s*\)[^\n]*\.\s*(?:get|filter(?:_by)?)\s*\("
                             r"|select\s*\(\s*" + n + r"\s*\)[^\n]*\.\s*where\s*\(|\b" + n + r"\s*\.\s*(?:query\s*\.\s*get|objects\s*\.\s*get|get|find_by_id)\s*\("
                             r"|\.\s*" + low + r"\s*\.\s*find(?:Unique|First)(?:OrThrow)?\s*\(", r.body)
            if load and H.OWNERSHIP_EVIDENCE.search(r.body.split("\n", 1)[-1]):
                add(r.file, r.line, "DATA017",
                    f"{'/'.join(r.methods)} {r.path} loads a {name} by id and checks the owner, but not the soft-delete "
                    f"flag, so a deleted {name} is still served.")
                break


# ------------------------------------------------------------------ API003
PREFIX_SEG = re.compile(r"(?i)^(?:api|v\d+|rest|public|internal|app|web|backend)$")


def duplicate_surfaces(routes: List[Route], add: Add) -> None:
    by_res: Dict[str, Dict[str, Tuple[str, Route]]] = defaultdict(dict)  # resource -> file -> (prefix, first route)
    for r in sorted(routes, key=lambda r: (r.file, r.line)):
        if not r.mutating or re.search(r"(?i)(?:^|/)admin", r.path + "/" + r.file) or r.file.split("/")[0] in ("tests", "test"):
            continue
        segs = [s for s in r.path.split("/") if s]
        i = 0
        while i < len(segs) and PREFIX_SEG.match(segs[i]):
            i += 1
        if i >= len(segs) or re.match(r"[{<:]", segs[i]):
            continue
        res = segs[i].lower().rstrip("s")
        by_res[res].setdefault(r.file, ("/" + "/".join(segs[:i]), r))
    for res, files in sorted(by_res.items()):
        if len(files) > 1 and len({p for p, _ in files.values()}) > 1:
            (pa, ra), (pb, rb) = list(files.values())[:2]
            add(rb.file, rb.line, "API003",
                f"`{res}` is served twice: {rb.path} here and {ra.path} in {ra.file}. Two implementations of one "
                "resource drift apart (one gets the fix, the other keeps the bug); keep one.", "info")


# ------------------------------------------------------------------ CFG021
DEV_ENV = re.compile(r"(?i)(?:^|[./_-])(?:dev|development|local|test|testing|example|sample|ci)(?:[._-]|$)")
ENV_FALSE = re.compile(r"(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?\w*COOKIE_?SECURE\w*[ \t]*[=:][ \t]*['\"]?(?:false|0|no|off)['\"]?[ \t]*(?:#.*)?$")
SETTING_FALSE = re.compile(r"(?im)^[ \t]*\w*cookie_?secure\w*[ \t]*(?::[ \t]*bool)?[ \t]*=[ \t]*False\b"
                           r"|^[ \t]*(?:SESSION|CSRF)_COOKIE_SECURE[ \t]*=[ \t]*False\b")
COOKIE_CALL = re.compile(r"(?:set_cookie|\.cookie|cookies\s*\.\s*set)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", re.S)
SECURE_FALSE = re.compile(r"\bsecure\s*[=:]\s*(?:False|false)\b")


def insecure_cookie(project: Project, add: Add) -> None:
    for f in project.files:
        if not f.text or f.is_test or DEV_ENV.search(f.rel.rsplit("/", 1)[-1]):
            continue
        if f.kind in ("env", "compose", "yaml", "docker"):
            m = ENV_FALSE.search(f.text)
        elif f.kind == "py":
            m = SETTING_FALSE.search(f.text)
        else:
            m = None
        if m:
            add(f, f.line_at(m.start()), "CFG021", "Session cookies are configured without the Secure flag.")
            continue
        if f.kind in ("py", "js"):
            for c in COOKIE_CALL.finditer(f.text):
                s = SECURE_FALSE.search(c.group(1))
                if s:
                    add(f, f.line_at(c.start(1) + s.start()), "CFG021",
                        "Cookie set with secure=False and no environment switch, so it is sent over plain HTTP in production.")


# ------------------------------------------------------------------ AUTH020
MARKS_PAID = re.compile(r"""(?i)\b(?:payment_?)?status\s*[=:]\s*\w*\.?['"]?(?:paid|succeeded|completed?)['"]?\b"""
                        r"""|\b(?:is_?paid|paid)\s*[=:]\s*(?:True|true)\b|\bpaid_?at\s*[=:]""")
PAY_CONFIRM = re.compile(r"(?i)(?:pay|checkout|order|billing|purchase)\w*/(?:.*/)?(?:confirm|verify|complete|success|capture|callback|return)"
                         r"|(?:confirm|verify|complete|capture)\w*[-_/]?(?:pay|payment|order|checkout)")
PROVIDER_CHECK = re.compile(r"(?i)verify_payment_signature|validatePaymentVerification|\.\s*(?:PaymentIntent|Session|Charge|Order)\s*\.\s*retrieve\s*\("
                            r"|paymentIntents\s*\.\s*retrieve|sessions\s*\.\s*retrieve|payments\s*\.\s*fetch\s*\(|orders\s*\.\s*(?:get|capture)\s*\(")


def payment_confirm(routes: List[Route], add: Add) -> None:
    for r in routes:
        if not r.mutating or H.WEBHOOK_PATH.search(r.path) or not MARKS_PAID.search(r.body):
            continue
        if not PAY_CONFIRM.search(r.path) or H.WEBHOOK_VERIFY.search(r.body) or PROVIDER_CHECK.search(r.body):
            continue
        add(r.file, r.line, "AUTH020",
            f"{'/'.join(r.methods)} {r.path} marks the order paid on the client's word: no signed provider webhook "
            "(Stripe or Razorpay signature) and no lookup of the payment at the provider.")


# ------------------------------------------------------------------ QA015
INTEG_DIR = re.compile(r"(?i)^((?:[\w.-]+/)*?(?:integration[_-]?tests?|e2e|tests?/(?:integration|e2e|functional|system)))/")
CI_NAME = re.compile(r"(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml"
                     r"|bitbucket-pipelines\.ya?ml|Jenkinsfile|\.travis\.ya?ml)$")
RUNS_ALL = re.compile(r"(?m)\b(?:pytest|py\.test)\b(?:[ \t]+-[^\s]+(?:[ \t]+\d+)?)*[ \t]*(?:#.*)?$|\b(?:npm|yarn|pnpm|bun)[ \t]+(?:run[ \t]+)?test\b"
                      r"|\bmake[ \t]+test\b|\btox\b|\bnox\b")


def integration_tests_not_in_ci(project: Project, add: Add) -> None:
    ci = [f for f in project.files if CI_NAME.search(f.rel) and f.text]
    if not ci:
        return  # QA002 covers a project without CI
    cfgs = [f for f in project.files if f.rel.rsplit("/", 1)[-1] in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini") and f.text]
    testpaths = next((m for f in cfgs for m in [re.search(r"(?m)^\s*testpaths\s*=\s*(.+)$", f.text or "")] if m), None)
    dirs: Set[str] = set()
    for f in project.files:
        m = INTEG_DIR.match(f.rel)
        if m and f.is_test and f.kind in ("py", "js"):
            dirs.add(m.group(1))
    workflows = "\n".join(f.text or "" for f in ci)
    for d in sorted(dirs):
        leaf = d.rsplit("/", 1)[-1].split("_")[0].split("-")[0]
        skip = re.compile(r"--ignore(?:-glob)?[= ]['\"]?" + re.escape(d) + r"|-m\s*['\"]?not\s+" + re.escape(leaf))
        # findings in test files are dropped, so the note points at the CI or config line that skips the tests
        where = next(((f, f.line_at(m.start())) for f in ci + cfgs for m in [skip.search(f.text or "")] if m), None)
        if where is None and testpaths and not any(d.startswith(p.strip("/")) for p in re.findall(r"[\w./-]+", testpaths.group(1))):
            where = next((f, f.line_at(testpaths.start(1))) for f in cfgs if testpaths.string is f.text)
        named = d in workflows or re.search(r"\b" + re.escape(leaf) + r"\b", workflows) or (
            leaf == "e2e" and re.search(r"(?i)playwright|cypress", workflows))
        if where is not None:
            add(where[0], where[1], "QA015", f"Integration tests in {d}/ are excluded here, so CI passes without running them.", "info")
        elif not (named or RUNS_ALL.search(workflows)):
            add(ci[0], 1, "QA015", f"Integration tests in {d}/ are never run by a CI job.", "info")


def run(project: Project, routes: List[Route], add: Add) -> None:
    rate_limit_siblings(project, routes, add)
    process_local_limiter(project, add)
    soft_delete(project, routes, add)
    duplicate_surfaces(routes, add)
    insecure_cookie(project, add)
    payment_confirm(routes, add)
    integration_tests_not_in_ci(project, add)
