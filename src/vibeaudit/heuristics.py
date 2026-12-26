"""Patterns shared by the language scanners: what counts as auth, an LLM call, a public path, and so on.

These are deliberately conservative. When in doubt a pattern counts as *evidence of protection*,
because a scanner that cries wolf gets switched off.
"""
from __future__ import annotations

import base64
import math
import re
from typing import List, Tuple

# Anything that suggests the handler checks who the caller is.
AUTH_EVIDENCE = re.compile(
    r"""
    \b(?:req|request|ctx|c|event|context)\s*\.\s*(?:user|auth|session\s*\.\s*user|locals\s*\.\s*user|state\s*\.\s*user)\b
    | \b(?:getServerSession|getSession|unstable_getServerSession|currentUser|getAuth|clerkClient|auth|getUser|getToken
        |verifyToken|verifyIdToken|verifyJwt|jwtVerify|requireAuth|requireUser|requireSession|requireAdmin|requireRole
        |withAuth|withApiAuthRequired|isAuthenticated|ensureAuthenticated|authenticate|authorize|validateRequest
        |validateSession|getCurrentUser|get_current_user|get_current_active_user|get_jwt_identity
        |verify_jwt_in_request|verify_token|decode_token|verify_id_token|authenticate_user|get_user_from_token
        |getKindeServerSession|getUserFromRequest|lucia\.validateSession)\s*\(
    | \bget_?(?:current_?|logged_?in_?|authenticated_?|authed_?)?(?:user|session|auth)(?:_?or_?\w+)?\s*\(
    | \b(?:require|ensure|check|verify|validate|assert|authenticate|authorize|with|has)_?\w*?(?:user|auth|session|admin|token|role|permission)\w*\s*\(
    | \bjwt\s*\.\s*(?:verify|decode)\s*\(
    | \bauth\s*\.\s*(?:getUser|getSession|uid|currentUser|verifyIdToken)\b
    | \bcurrent_user\b | \brequest\s*\.\s*user\b | \bg\s*\.\s*user\b
    | session\s*\[\s*['"]user | session\s*\.\s*get\s*\(\s*['"]user
    | \bstatus(?:_code)?\s*[=(:]\s*(?:status\.HTTP_)?401\b | \babort\s*\(\s*40[13] | \bUnauthorized\b
    | \bHTTP_40[13]
    | @\s*(?:\w+\s*\.\s*)?(?:login_required|jwt_required|auth_required|token_required|requires_auth|admin_required
        |roles_required|roles_accepted|permission_required|fresh_jwt_required|user_required|staff_member_required
        |permission_classes|authentication_classes|permission\s*\()
    | @\s*method_decorator\s*\(\s*(?:\w+\s*\.\s*)?(?:login_required|permission_required|staff_member_required
        |user_passes_test|superuser_required|auth_required)
    | Depends\s*\(\s*[\w.]*(?:user|auth|token|verify|current|admin|security|session|api_key|apikey|scheme|perm|role|guard|principal)
    # an RBAC dependency factory: `Depends(ops.require("score"))`, `Depends(requires("admin"))`
    | Depends\s*\(\s*(?:\w+\s*\.\s*)?requires?\s*\(\s*['"]
    | \bSecurity\s*\(
    | \bpassport\s*\.\s*authenticate\b
    | \bIsAuthenticated\b
    """,
    re.X | re.I,
)

# Middleware argument names that look like auth (Express style `app.post('/x', requireAuth, handler)`).
# guards named for what they do, which the patterns above miss: a FastAPI dependency (`Depends(require_member)`,
# `Depends(verify_api_key)`, `Depends(current_active_user)`) and an Express middleware (`validatedRequest`,
# `requireWorkspace`, `protectRoute`). Shared by the route model, so AUTH, TRUST and the authorization model agree.
NAMED_GUARD_DEP = re.compile(r"\b(?:Depends|Security)\(\s*(?:[\w]+\.)?(?:require|verify|ensure|get_current|current"
                             r"|authori[sz]e|authenticate)_?\w*")
NAMED_GUARD_MW = re.compile(r"(?<![\w$.])(?:validatedRequest|require[A-Z]\w*|protect\w*)\b")

AUTH_MIDDLEWARE = re.compile(
    r"(?i)\b[\w$]*(?:auth|protect|requireuser|require_user|loggedin|logged_in|jwt|verify|ensure|guard|clerk|passport"
    r"|session|isadmin|requirerole|permission|token|secured?|private|apikey|api_key)[\w$]*\b"
)

ADMIN_ROLE_EVIDENCE = re.compile(
    r"(?i)(?:get_current_active_superuser|require_superuser)|\b(?:is_?admin|is_staff|is_superuser|superuser|roles?\b|permissions?|has_?role|require_?role|require_?admin"
    r"|admin_required|check_?role|authorize\s*\(|ability|can\s*\(|isStaff|staff_member_required|scopes?\b"
    r"|\.\s*admin\?|authorize_admin|ensure_admin|authenticate_admin"  # Rails: current_user.admin?, :authenticate_admin_user!
    # Spring and Jakarta: @PreAuthorize("hasAuthority(...)"), @Secured, @RolesAllowed
    r"|has_?(?:any_?)?authority|has_?any_?role|secured|roles_?allowed"
    # Symfony: #[IsGranted('ROLE_ADMIN')], #[IsGranted('edit', 'activity')], $this->denyAccessUnlessGranted(...)
    r"|is_?granted|denyAccessUnlessGranted|can:|check_?permissions?\w*\s*\("
    # an extractor or guard type that only admits admins: Axum `user: AdminUser`, `RequireAdmin`
    r"|admin_?(?:user|only|guard|context|session|claims)\b|require_?admin)"
    # Laravel `'middleware' => 'admin'`, `$user->role === 'admin'`: the admin role named as a string
    r"""|['"](?:super_?)?admin['"]"""
    # Rust and PHP enum paths: `ctx.require(OrgPermission::ManageOrganization)`, `UserRole::Admin`
    r"|\b[A-Z]\w*(?:Permission|Role)\s*::"
)
# role evidence anywhere in the project; not a path such as Actix's `web::scope`
ANY_ROLE = re.compile(r"(?i)(?<!::)(?:" + ADMIN_ROLE_EVIDENCE.pattern.replace("(?i)", "", 1) + ")")

OWNERSHIP_EVIDENCE = re.compile(
    r"(?i)(?:\buser_?id\b|\bowner(?:_?id)?\b|\bauthor(?:_?id)?\b|\bcreated_?by\b|current_user\s*(?:\(\s*\))?\s*\.\s*id"
    r"|\.user\s*[?!]?\s*\.\s*(?:id|_id|sub)\b|session\s*\.\s*user|auth\s*\.\s*uid|\buid\b|\btenant|\borg_?id\b"
    r"|\baccount_?id\b|\bsub\b"
    # Java and Kotlin: user.getId(), principal.getName(), jwtPayload.getUserId(), userService.currentUser(), canWriteArticle(user, a)
    r"|\b(?:user|principal|currentUser|authentication)\s*\.\s*get(?:Id|Name|Username)\s*\(|\.\s*(?:getUserId|currentUser|getApi[Kk]ey)\s*\(|\bcan(?:Write|Edit|Delete|Modify|Update|Access)\w{0,30}\s*\("
    r"|\bis_?owner\w{0,20}\s*\("
    # PHP: BookStack's findVisibleByIdOrFail() / deleteForCurrentUser() scope the record to what the caller may see
    r"|\bfind_?visible\w*\s*\(|for_?current_?user\w*\s*\(|for_?user\s*\(\s*(?:\$?(?:current_?)?user\b|auth\s*\()"
    # a dependency that checks the caller may change this record: `Depends(check_article_modification_permissions)`
    r"|\bcheck_\w{0,60}?(?:permissions?|owner(?:ship)?)\b"
    # Rails: a record found through the caller's association, a Pundit `authorize @post`, CanCan's resource loading
    r"|\bcurrent_user\s*\.\s*\w{1,60}\s*\.\s*(?:find|find_by|find_by!|where)\b|\bauthorize\s+@?\w"
    r"|\bload_and_authorize_resource\b|\bpolicy_scope\s*\("
    # Rails CurrentAttributes (`Current.family.imports.find`); the caller handed to the write (`user=user`)
    r"|\bCurrent\s*\.\s*(?:user|family|account|organization|session)\b|[(,]\s*user\s*=\s*(?:current_)?user\s*[,)]"
    # `@message.author_user_id == @user.id`, `@story.is_editable_by_user?(@user)`
    r"|\b\w{1,40}_user_id\s*[!=]=|\b\w{0,40}(?:editable|deletable|owned|accessible|viewable|modifiable)_by\w{0,20}\?"
    # Rails filters that stop a caller who may not change the record: `before_action :ensure_editable`
    r"|\bensure_(?:editable|current_user|owner\w{0,20}|can_\w{1,40}|access\w{0,20})\b|\bbefore_action\s+:authorize_\w+|\.\s*editable\?)"
)
# a reset that needs a signed, emailed token, or a route that takes no credential: nothing to guess or rate-limit
TOKEN_RESET = re.compile(r"(?i)verify\w*token\w*\s*\(|[<{:]token\b")
CREDENTIAL_PATH = re.compile(r"(?i)(?:^|[/_.\-])(?:login|signin|sign-in|sign_in|password|forgot|otp|magic-link)(?:$|[/_.\-])")
CREDENTIAL_INPUT = re.compile(r"(?i)password|passwd|\botp\b|\bcode\b|e-?mail|username|credential|form_data|sign_?in")

PUBLIC_PATH = re.compile(
    r"(?i)(?:^|[/_.\-\s])(?:login|logout|signin|sign-in|sign_in|signup|sign-up|sign_up|register|auth|oauth|token|refresh"
    r"|sessions?|health|healthz|ready|readyz|live|livez|ping|status|version|webhooks?|callback|public|forgot(?:pw|pass(?:word)?)?|reset(?:pw|pass(?:word)?)?|first[-_]?runs?"
    r"|verify|confirm|resets|passwordresets?|csrf|contact|subscribe|unsubscribe|newsletter|waitlist|feedback|track|analytics|og|robots"
    r"|sitemap|metrics|nextauth|saml|acs)(?:$|[/_.\-\s\[{<:])"
)

LOGIN_PATH = re.compile(
    r"(?i)(?:^|[/_.\-])(?:login|signin|sign-in|sign_in|token|forgot|reset|otp|verify-otp|password|magic-link)(?:$|[/_.\-])"
)

WEBHOOK_PATH = re.compile(r"(?i)webhook")
WEBHOOK_VERIFY = re.compile(
    r"(?i)constructEvent|construct_event|webhooks\s*\.\s*verify|verifyWebhook|verify_webhook|validateWebhook"
    r"|Webhook\s*\(|svix|hmac|compare_digest|timingSafeEqual|verify_?signature|validate_?signature"
    r"|x-hub-signature|stripe-signature|x-signature|svix-signature|WebhookSignature|verify_header|verifyHeader"
    r"|constant_?time_?(?:equals?|compare)|safe_?compare|secure_?compare"
)

RATE_LIMIT_EVIDENCE = re.compile(
    r"(?i)rate.?limit|ratelimit|throttl|slowapi|flask_limiter|flask-limiter|\blimiter\b|express-slow-down"
    r"|rate-limiter-flexible|@upstash/ratelimit|django_ratelimit|@nestjs/throttler|arcjet|bottleneck|\bLimiter\b|rack.attack"
)

SERVER_VALIDATION_EVIDENCE = re.compile(
    r"""(?x)
    (?:from|require\s*\(|import)\s*['"](?:npm:|jsr:)?(?:zod|joi|yup|valibot|express-validator|class-validator|ajv|superstruct
        |@sinclair/typebox|@hapi/joi|arktype|io-ts|typia|@vinejs/vine|celebrate|fastest-validator)['"/@]
    | \bfrom\s+(?:pydantic|marshmallow|wtforms|flask_wtf|cerberus|voluptuous|jsonschema|rest_framework|django\s+import\s+forms|msgspec|attrs)\b
    | \bimport\s+(?:pydantic|marshmallow|cerberus|voluptuous|jsonschema)\b
    | \bforms\s*\.\s*(?:Form|ModelForm)\b | \bserializers\s*\.\s*\w*Serializer\b
    | \b(?:binding|validate):"[^"]*\b(?:required|min|max|len|email|oneof|gte|lte|url|uuid)
    | go-playground/validator | go-ozzo/ozzo-validation
    | \bimport\s+(?:jakarta|javax)\.validation\b | @\s*(?:Valid|Validated)\b
    """
)
CLIENT_VALIDATION = re.compile(r"""(?:from|require\s*\()\s*['"](?:zod|yup|valibot|react-hook-form|joi|vee-validate)['"]""")

MUTATION_EVIDENCE = re.compile(
    r"(?i)\.\s*(?:insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|remove"
    r"|create|createMany|destroy|save|rpc|bulkCreate|findOneAndUpdate|findByIdAndUpdate|findByIdAndDelete"
    r"|saveAll|saveAndFlush|saveAllAndFlush|deleteById|deleteAll|deleteAllById|deleteAllInBatch|persist|persistAndFlush)\s*\("  # JPA
    r"|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b"
    r"|\bnew\s+(?:PutObject|DeleteObjects?|CopyObject|CreateMultipartUpload|CompleteMultipartUpload)Command\s*\("  # AWS S3
)

LLM_CALL_JS = re.compile(
    r"\.\s*(?:chat\s*\.\s*completions\s*\.\s*(?:create|parse|stream)|completions\s*\.\s*create|responses\s*\.\s*(?:create|stream|parse)"
    r"|messages\s*\.\s*(?:create|stream)|generateContent(?:Stream)?|sendMessage(?:Stream)?)\s*\("
    r"|\b(?:generateText|streamText|generateObject|streamObject)\s*\("
    r"|\bnew\s+(?:Chat[A-Z]\w*|[A-Z]\w*Embeddings)\s*\("  # LangChain JS: new ChatOpenAI(...), new OpenAIEmbeddings()
    r"|\b(?:llm|chain|agent|chatModel|model|executor|graph|runnable)\w*\s*\.\s*(?:invoke|stream|batch)\s*\("
    r"|https?://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com"
    r"|api\.mistral\.ai|openrouter\.ai/api|api\.deepseek\.com|api\.x\.ai|api\.together\.xyz|api\.cohere\.(?:ai|com)"
    r"|api\.replicate\.com|api\.elevenlabs\.io|api\.perplexity\.ai|api\.fireworks\.ai)"
)

LLM_HOSTS = re.compile(
    r"https?://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com"
    r"|api\.mistral\.ai|openrouter\.ai/api|api\.deepseek\.com|api\.x\.ai|api\.together\.xyz|api\.cohere\.(?:ai|com)"
    r"|api\.replicate\.com|api\.elevenlabs\.io|api\.perplexity\.ai|api\.fireworks\.ai)"
)

DANGEROUS_AGENT_OPTIONS = re.compile(
    r"\ballow_dangerous_code\s*=\s*True|\ballow_dangerous_requests\s*=\s*True|\ballowDangerousCode\s*:\s*true"
    r"|\b(?:PythonREPLTool|PythonAstREPLTool|PythonREPL|ShellTool|BashProcess|PALChain|create_python_agent)\b"
    r"|\bload_tools\s*\([^)]*['\"](?:terminal|python_repl|requests_all|requests_post)['\"]"
    r"|\bLocalCommandLineCodeExecutor\b|\bcode_execution_config\s*=\s*\{[^}]*['\"]use_docker['\"]\s*:\s*False"
)

USERISH_NAME = re.compile(
    r"(?i)^(?:user_?input|user_?message|user_?msg|message|msg|question|query|prompt|user_?prompt|text|input|content"
    r"|comment|body|instruction|instructions|user_?query|q|user_?text|user_?content|search|feedback)$"
)

SECRET_NAME = re.compile(
    r"(?i)(?:api_?key|apikey|secret|passw(?:or)?d|pwd|token|private_?key|access_?key|client_?secret|auth_?key"
    r"|credential|service_?role)"
)

# the model call asked for JSON mode or a schema, so the output parses (LLM011)
JSON_MODE = re.compile(
    r"response_format|json_object|json_schema|response_mime_type|responseMimeType|with_structured_output"
    r"|generateObject|streamObject|\bformat\s*[=:]\s*['\"]json['\"]"
)

PLACEHOLDER = re.compile(
    r"(?i)your|example|xxx|\*\*\*|placeholder|changeme|change_me|change[-_]?this|replace[-_]?with|someRandomString|replace|dummy|fake|sample|redacted|insert|todo"
    r"|<[^<>]{0,100}>|<%[=\-]?|\$\{|\{\{|%\(|^\$|process\.env|import\.meta|os\.environ|getenv|0000000000|1234567890|123456789|abcdef"
    r"|lorem|test_?key|demo_?key|mock|not.?real|my_?(?:api|secret)|_here\b|\.\.\.|^sk-\.+$|^none$|^null$|^env\(|^\$\(|^vault:|changethis"
    r"|honeytoken|canarytoken"  # bait planted on purpose to catch exfiltration
)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _has_monotonic_run(s: str, min_len: int = 6) -> bool:
    run = 1
    direction = 0
    for i in range(1, len(s)):
        a, b = s[i - 1], s[i]
        diff = ord(b) - ord(a) if a.isalnum() and b.isalnum() else 0
        if diff in (1, -1) and ((a.isdigit() and b.isdigit()) or (a.isalpha() and b.isalpha())):
            if diff == direction:
                run += 1
            else:
                direction = diff
                run = 2
            if run >= min_len:
                return True
        else:
            direction = 0
            run = 1
    return False


def _is_strict_monotonic(s: str) -> bool:
    if len(s) < 5:
        return False
    step = 0
    for i in range(1, len(s)):
        a, b = s[i - 1], s[i]
        if not ((a.isdigit() and b.isdigit()) or (a.isalpha() and b.isalpha())):
            return False
        diff = ord(b) - ord(a)
        if diff not in (1, -1) or (step and diff != step):
            return False
        step = diff
    return True


def _has_alternating_seq(s: str, min_len: int = 10) -> bool:
    for part in re.split(r"[^a-z0-9]+", s):
        if len(part) >= min_len and len(part) % 2 == 0 and _is_strict_monotonic(part[0::2]) and _is_strict_monotonic(part[1::2]):
            return True
    return False


def _has_synthetic_sequence(value: str) -> bool:
    low = value.lower()
    return _has_monotonic_run(low, 6) or _has_alternating_seq(low, 10)


_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _is_trivial_base64(value: str) -> bool:
    if len(value) < 12 or len(value) % 4 != 0 or not _B64_CANDIDATE_RE.fullmatch(value):
        return False
    if "=" not in value and len(value) < 16:
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return False
    if not raw or not all(32 <= b < 127 for b in raw):
        return False
    dec = raw.decode("ascii")
    return bool(PLACEHOLDER.search(dec) or _has_synthetic_sequence(dec) or entropy(dec) < 3.4)


def looks_random(value: str) -> bool:
    """A string that looks like a generated credential rather than a word, path or identifier."""
    if len(value) < 12 or PLACEHOLDER.search(value):
        return False
    if "://" in value or value.startswith(("/", "./", "../", "~")) or " " in value:
        return False
    if re.fullmatch(r"[A-Z0-9_]+", value) and "_" in value:
        return False  # an env var name, not a value
    if re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+){2,}", value) and \
            sum(1 for seg in re.split(r"[._-]", value) if seg.isalpha() and len(seg) >= 3) >= 2:
        return False  # support.constant.color.w3c-standard-name
    if re.fullmatch(r"[a-z]+(?:[._-][a-z]+)+", value):
        return False  # dotted.or-dashed words
    if re.fullmatch(r"\d+(?:\.\d+)*", value):
        return False
    if _has_synthetic_sequence(value) or _is_trivial_base64(value):
        return False
    has_alpha = bool(re.search(r"[A-Za-z]", value))
    has_digit = bool(re.search(r"\d", value))
    e = entropy(value)
    if has_alpha and has_digit and e >= 3.3:
        return True
    return len(value) >= 24 and e >= 4.0


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * min(12, len(secret) - 6) + secret[-2:]


class Custom:
    """Project knowledge from the config file: the project's own auth helpers, sanitizers and public paths."""

    def __init__(self) -> None:
        self.reset()

    def reset(self, auth_helpers=(), sanitizers=(), public_paths=()) -> None:
        self.auth_rx = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, auth_helpers)) + r")(?![\w$])") if auth_helpers else None
        self.sanitizers = set(sanitizers)
        self.sanitizer_rx = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, sanitizers)) + r")\s*\(") if sanitizers else None
        self.public_paths = list(public_paths)

    def signature(self) -> tuple:
        """What the configuration contributes, for caches that must not outlive a configuration change."""
        return (self.auth_rx.pattern if self.auth_rx else "", tuple(sorted(self.sanitizers)), tuple(self.public_paths))

    def is_auth(self, text: str) -> bool:
        return bool(self.auth_rx and self.auth_rx.search(text))

    def is_sanitizer(self, text: str) -> bool:
        return bool(self.sanitizer_rx and self.sanitizer_rx.search(text))

    def is_public(self, path: str) -> bool:
        import fnmatch

        return any(fnmatch.fnmatchcase(path, p) for p in self.public_paths)


CUSTOM = Custom()


def _skip_quantifier(pattern: str, pos: int) -> Tuple[bool, bool, int]:
    """If pattern[pos:] opens a quantifier, return (has_quantifier, allows_multiple, end_pos)."""
    n = len(pattern)
    if pos >= n:
        return False, False, pos
    ch = pattern[pos]
    if ch in ("+", "*"):
        nxt = pos + 1
        if nxt < n and pattern[nxt] in ("?", "+"):
            nxt += 1
        return True, True, nxt
    if ch == "?":
        nxt = pos + 1
        if nxt < n and pattern[nxt] in ("?", "+"):
            nxt += 1
        return True, False, nxt
    if ch == "{":
        close = pattern.find("}", pos + 1)
        if close > pos + 1 and pattern[pos + 1:close].replace(",", "").strip().isdigit():
            body = pattern[pos + 1:close]
            mult = False
            if "," in body:
                lo, hi = body.split(",", 1)
                mult = not hi.strip() or (hi.strip().isdigit() and int(hi.strip()) > max(1, int(lo.strip() or "0")))
            nxt = close + 1
            if nxt < n and pattern[nxt] in ("?", "+"):
                nxt += 1
            return True, mult, nxt
    return False, False, pos


def _quantifier_repeats_multiple(pattern: str, start: int, end: int, has_q: bool, mult: bool) -> bool:
    if mult:
        return True
    if not has_q:
        return False
    seg = pattern[start:end].rstrip("?+").strip()
    if seg.startswith("{") and seg.endswith("}"):
        body = seg[1:-1].strip()
        return body.isdigit() and int(body) > 1
    return False


def _apply_atom_quantifier(frame: List[bool], pattern: str, atom_end: int) -> int:
    has_q, mult, end_q = _skip_quantifier(pattern, atom_end)
    if not has_q:
        frame[1] = True
        return atom_end
    if mult:
        frame[0] = True
    elif pattern[atom_end:atom_end + 1] == "{":
        frame[1] = True
    return end_q


def has_nested_quantifier(pattern: str) -> bool:
    """Linear-time O(n) check for catastrophic-backtracking nested quantifiers such as `([0-9]+)+` or `(\\w+)*`."""
    if not pattern or len(pattern) > 2000:
        return False
    n = len(pattern)
    # Each stack frame: [branch_has_quant, branch_has_mandatory_atom, any_ambiguous_branch_seen]
    stack: List[List[bool]] = [[False, False, False]]
    i = 0
    while i < n:
        ch = pattern[i]
        if ch == "(":
            stack.append([False, False, False])
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern[i + 1:i + 3] in ("?:", "?=", "?!"):
                    i += 3
                    continue
                if pattern[i + 1:i + 4] in ("?<=", "?<!"):
                    i += 4
                    continue
            i += 1
            continue
        if ch == "|":
            cur = stack[-1]
            if cur[0] and not cur[1]:
                cur[2] = True
            cur[0] = False
            cur[1] = False
            i += 1
            continue
        if ch == ")":
            if len(stack) > 1:
                cur = stack.pop()
                ambiguous = cur[2] or (cur[0] and not cur[1])
                has_any_quant = ambiguous or cur[0]
                has_q, mult, end_q = _skip_quantifier(pattern, i + 1)
                if _quantifier_repeats_multiple(pattern, i + 1, end_q, has_q, mult) and ambiguous:
                    return True
                if has_any_quant or mult:
                    stack[-1][0] = True
                if not has_q:
                    stack[-1][1] = True
                i = end_q if has_q else i + 1
                continue
            i += 1
            continue
        if ch in ("^", "$"):
            i += 1
            continue
        if ch == "\\":
            atom_end = min(n, i + 2)
        elif ch == "[":
            j = i + 1
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "]" and j > i + 1:
                    j += 1
                    break
                j += 1
            atom_end = j
        else:
            atom_end = i + 1
        i = _apply_atom_quantifier(stack[-1], pattern, atom_end)
    return False
