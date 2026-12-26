"""Secret detection over raw file text (comments included: a key in a comment is still leaked)."""
from __future__ import annotations

import ast
import base64
import re
from typing import Any, Callable, Dict, List, Optional, Pattern, Tuple, cast

from . import heuristics as H
from .guard import GUARD, finditer
from .files import ENV_EXAMPLE_RE, Project, SourceFile, production_overrides, py_tree, walk
from .lexer import blank_html_code_blocks, js_views, py_views
from .model import Finding
from .store import loads_json

Emit = Callable[[Finding], None]


def _blank_docstrings(sf: SourceFile, code: str) -> str:
    """`code` with module, class and function docstrings replaced by spaces (offsets and newlines kept)."""
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError, RecursionError):
        return code
    lines = code.split("\n")
    for node in walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                for i in range(first.lineno - 1, min(len(lines), (first.end_lineno or first.lineno))):
                    lines[i] = " " * len(lines[i])
    return "\n".join(lines)

PROVIDER_KEYS: List[Tuple[str, Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}")),
    ("OpenAI API key", re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b")),
    ("OpenAI API key", re.compile(r"\bsk-[A-Za-z0-9]{48}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}")),
    ("OpenRouter API key", re.compile(r"\bsk-or-v1-[a-f0-9]{64}\b")),
    ("OpenAI-compatible API key (DeepSeek and others)", re.compile(r"\bsk-[a-f0-9]{32}\b")),
    ("Google API key (Gemini, Maps, Firebase)", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{48,}\b")),
    ("xAI API key", re.compile(r"\bxai-[A-Za-z0-9]{70,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("Replicate API token", re.compile(r"\br8_[A-Za-z0-9]{37,}\b")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS secret access key", re.compile(r"(?i)aws_?secret_?access_?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Slack webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}")),
    ("Discord webhook URL", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("Resend API key", re.compile(r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b")),
    ("Twilio API key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("Mailgun API key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("Pinecone API key", re.compile(r"\bpcsk_[A-Za-z0-9_]{50,}\b")),
    ("Supabase personal access token", re.compile(r"\bsbp_[a-f0-9]{40}\b")),
    ("Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}\b")),
    ("Clerk secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{40,}\b")),
]
# A secret key value (not just the setting name), used to rate a lone access key id.
AWS_SECRET = next(rx for label, rx in PROVIDER_KEYS if label == "AWS secret access key")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")
DB_URL = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://([^:/\s'\"@]+):([^@\s'\"/]+)@([^/\s'\":?]+)"
)
GENERIC_ASSIGN = re.compile(
    r"""(?i)["']?(?<![\w.-])([\w.-]{0,40}?(?:api[_-]?key|apikey|secret|token|passwd|password|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key|credentials?)[\w.-]{0,40})(?![\w.-])["']?[ \t]*(?:[:=]|:=|=>)[ \t]*["'`]([^"'`\s]{12,})["'`]"""
)
ENV_LINE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?(?<![A-Za-z0-9_])([A-Za-z0-9_]{0,60}?(?:KEY|SECRET|TOKEN|PASSWORD|PASS|CREDENTIALS?|PRIVATE)[A-Za-z0-9_]{0,60})(?![A-Za-z0-9_])[ \t]*=[ \t]*['\"]?([^\s'\"#]{12,})", re.M
)
# Values that are labels, input types or the stock local-development defaults of database images.
STATUS_WORD = re.compile(r"(?i)(?:fail(?:ed|ure)?|warn(?:ing)?|error|skip(?:ped)?|unresolved|pending|blocked|reject(?:ed)?"
                         r"|step_up|ok|success|danger|info|muted|green|red|orange|yellow|amber|gr[ae]y)$")
DEFAULT_PASSWORD_VALUES = {
    "password", "passwd", "pwd", "pass", "required", "text", "string", "hidden", "new-password", "current-password",
    "postgres", "mysql", "root", "test", "user", "dev", "local", "example", "guest", "demo",
}
PASSWORD_ASSIGN = re.compile(
    r"""(?i)\b((?:[a-z_]*_)?(?:password|passwd|pwd|pass)|(?:admin|db|root|master|default)_?pass(?:word)?)["']?\s*(?:[:=]|=>)\s*["'`]([^"'`\n]{4,64})["'`]"""
)
SESSION_CALL = re.compile(
    r"""(?<!\.)\b(?:session|expressSession|cookieSession|cookieParser)\s*\(\s*(?:\{[^}]*?\bsecret\s*:\s*)?["'`]([^"'`$]+)["'`]""")
SIGNING_LITERAL = [
    # Go: `var JwtSigKey = []byte("...")`, `jwtSecret := []byte("...")` (KubePi)
    re.compile(r"""(?i)\b\w{0,30}(?:jwt|sig|signing|hmac|token|session)\w{0,20}(?:key|secret)\w{0,10}\s*:?=\s*\[\]byte\(\s*"([^"$]{4,})"\s*\)"""),
    re.compile(r"""\b(?:app\s*\.\s*)?(?:secret_key|SECRET_KEY|JWT_SECRET(?:_KEY)?|jwt_secret(?:_key)?|SESSION_SECRET|session_secret|SIGNING_KEY|TOKEN_SECRET|COOKIE_SECRET|AUTH_SECRET|NEXTAUTH_SECRET)\s*=\s*["']([^"']+)["']"""),
    re.compile(r"""\bconfig\s*\[\s*["'](?:SECRET_KEY|JWT_SECRET_KEY|SESSION_SECRET)["']\s*\]\s*=\s*["']([^"']+)["']"""),
    re.compile(r"""\bjwt\s*\.\s*sign\s*\([^;]*?,\s*["'`]([^"'`$]+)["'`]"""),
    # not a method (`synth.session("genuine", ...)`): express-session and cookie-parser are called bare
    SESSION_CALL,
    re.compile(r"""\b(?:const|let|var)\s+(?:JWT_SECRET|jwtSecret|SECRET_KEY|secretKey|SESSION_SECRET|sessionSecret)\s*=\s*["'`]([^"'`$]+)["'`]"""),
]
# not a setting about secrets (SECRETS_PROVIDER, SECRET_STORE_PATH, SIGNING_KEY_ID): those defaults are not keys
_SECRET_SETTING = r"(?<!PROVIDER)(?<!BACKEND)(?<!MANAGER)(?<!STORE)(?<!PATH)(?<!FILE)(?<!DIR)(?<!URL)(?<!NAME)(?<!_ID)(?<!ARN)(?<!REGION)(?<!TYPE)(?<!MODE)"  # noqa: S105 - regex fragment
SIGNING_FALLBACK = [
    re.compile(r"""(?:getenv|environ\s*\.\s*get)\s*\(\s*["']\w*(?:SECRET|SIGNING)\w*""" + _SECRET_SETTING
               + r"""["']\s*,\s*["']([^"']+)["']"""),
    re.compile(r"""process\s*\.\s*env\s*\.\s*\w*(?:SECRET|SIGNING)\w*""" + _SECRET_SETTING
               + r"""\s*(?:\|\||\?\?)\s*["'`]([^"'`]+)["'`]"""),
]
FIREBASE_CONTEXT = re.compile(r"authDomain|projectId|messagingSenderId|storageBucket|firebase|appId|measurementId|maps\.googleapis|google\.maps|GOOGLE_MAPS|MAPS_API|places\.googleapis|placesLibrary|libraries=places", re.I)
DOC_EXTS = (".md", ".mdx", ".rst", ".txt", ".adoc", ".ipynb")


def _jwt_role(payload: str) -> Optional[str]:
    try:
        data = loads_json(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("iss") == "supabase-demo":
        return None  # the Supabase CLI's well-known local development keys
    return data.get("role")


REDACTOR = re.compile(r"(?i)\bredact|\bscrub|sanitiz|secret[_ ]?(?:scan|detect)|\bmask_?secret")
RUST_CFG_TEST = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def test_vector(sf: SourceFile, text: str, off: int) -> bool:
    """A key in the test code of a file that redacts or detects secrets: a known sample, not a leaked credential.
    Rust tests are inline: a `#[cfg(test)]` module, or a `#[cfg(test)]` item up to two lines above."""
    if not REDACTOR.search(text):
        return False
    if sf.is_test:
        return True
    if not sf.rel.endswith(".rs"):
        return False
    start = text.rfind("\n", 0, off)
    for _ in range(2):
        start = text.rfind("\n", 0, max(0, start))
    if RUST_CFG_TEST.search(text, max(0, start), off):
        return True
    blank = sf.cache.get("rs_no_tests")
    if not isinstance(blank, str):
        from .rustscan import rust_views, without_test_modules
        bare = rust_views(text).bare
        blank = sf.cache["rs_no_tests"] = without_test_modules(text, bare)
    return len(blank) == len(text) and not blank[off].strip()


_BARE_PUBLIC_CONFIG = re.compile(r"(?:^|/)(?:svelte|astro)\.config\.[cm]?[jt]s$")
E2E_CONFIG_RE = re.compile(r"(?i)(?:^|/)(?:cypress|playwright|wdio)\.config\.[cm]?[jt]s$")
OPENAPI_SPEC_RE = re.compile(r"(?i)(?:^|/)(?:openapi|swagger)[\w.-]*\.(?:json|ya?ml)$")
_SERVER_JS_RE = re.compile(
    r"(?i)(?:^|/)(?:api[-_]?server|server)\.[cm]?js$"
    r"|\brequire\s*\(\s*['\"](?:express|fastify|koa|http|https)['\"]\s*\)"
    r"|\bfrom\s+['\"](?:express|fastify|koa|node:http|node:https)['\"]"
)


def _is_server_only_code(sf: SourceFile, text: str) -> bool:
    if sf.kind == "py":
        return True
    if sf.kind != "js":
        return False
    if re.search(r"^\s*['\"]use client['\"]", text[:600], re.M):
        return False
    if re.search(r"^\s*['\"]use server['\"]", text[:600], re.M):
        return True
    return bool(_SERVER_JS_RE.search(sf.rel) or _SERVER_JS_RE.search(text))


_NON_SECRET_METRIC_NAME_RE = re.compile(r"(?i)tokens?_?per_?(?:sec|min|s)\b")
_DOC_PATH_VAL_RE = re.compile(r"\.(?:md|mdx|rst|adoc)$", re.I)
_CLARK_QNAME_RE = re.compile(r"^\{[A-Za-z][A-Za-z0-9:._-]*\}[a-z0-9._-]+$")
_ALGOLIA_CONTEXT_RE = re.compile(r"(?i)\balgolia\b")
_ALGOLIA_PAIR_RE = re.compile(r"\b(?:appId|indexName)\b")
_CF_BEACON_RE = re.compile(r"(?i)cloudflareinsights\.com|data-cf-beacon")
_UNSPLASH_CONTEXT_RE = re.compile(r"(?i)\bunsplash-js\b|unsplash\.com")
_PROTOTYPE_HTML_RE = re.compile(r"(?i)(?:^|/)[^/]*prototypes?(?:/|$)")
_HASH_COMMENT_EXTS = (".conf", ".cnf", ".ini", ".sh", ".bash", ".toml", ".yaml", ".yml")
_HASH_COMMENT_LINE_RE = re.compile(r"(?m)^[ \t]*#[^\n]*")


def _blank_hash_comments(text: str) -> str:
    return _HASH_COMMENT_LINE_RE.sub(lambda m: " " * len(m.group(0)), text)


def _blank_py_string_stmts(sf: SourceFile, code: str) -> str:
    """`code` with standalone string-literal expression statements replaced by spaces (offsets and newlines kept)."""
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError, RecursionError):
        return code
    lines = code.split("\n")
    for node in walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for i in range(node.lineno - 1, min(len(lines), (node.end_lineno or node.lineno))):
                lines[i] = " " * len(lines[i])
    return "\n".join(lines)


def _is_in_py_docstring(sf: SourceFile, text: str, off: int) -> bool:
    doc_blank = sf.cache.get("py_str_stmt_blank")
    if not isinstance(doc_blank, str):
        doc_blank = _blank_py_string_stmts(sf, text)
        sf.cache["py_str_stmt_blank"] = doc_blank
    return len(doc_blank) == len(text) and off < len(doc_blank) and not doc_blank[off].strip()


def _is_non_secret_generic_assign(name: str, val: str, text: str, start: int, end: int) -> bool:
    if re.search(r"(?i)tokens?_?(?:count|limit|url|endpoint|type|name|usage)|max_?tokens?|tokenizer|csrf|_url$|_path$|_file$|_id$|_ids$|placeholder|label|hint|password_?hash|passwd_?hash|pwd_?hash|security_?stamp|concurrency_?stamp", name):
        return True
    if _NON_SECRET_METRIC_NAME_RE.search(name) or _DOC_PATH_VAL_RE.search(val) or _CLARK_QNAME_RE.match(val):
        return True
    if val.startswith(("$2a$", "$2b$", "$2y$", "$argon2", "$scrypt$", "pbkdf2_sha256$", "AQAAAA")):
        return True
    if val.startswith("AIza") and FIREBASE_CONTEXT.search(text[max(0, start - 600): end + 600]):
        return True
    if name.lower() in ("apikey", "api_key"):
        window = text[max(0, start - 400): end + 400]
        if _ALGOLIA_CONTEXT_RE.search(window) and _ALGOLIA_PAIR_RE.search(window):
            return True
    if name.lower() == "token" and _CF_BEACON_RE.search(text[max(0, start - 200): end + 100]):
        return True
    if name.lower() in ("accesskey", "access_key") and _UNSPLASH_CONTEXT_RE.search(text[:2000]):
        return True
    if "#{" in val or val.startswith("%env(") or (re.search(r"(?i)_(?:column|col|field|attribute|attr|table|header|param)s?$", name) and re.fullmatch(r"[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)*", val)) or re.fullmatch(r"[\w:,.]+(?:\|[\w:,.]+)+", val) \
            or re.fullmatch(r"crwdns\d+:\d+crwdne\d+:\d+", val):
        return True
    return False


_TERNARY_BRANCH_PREFIX_RE = re.compile(r"\?\s*['\"`]\Z")


def _is_ternary_password_label(code: str, m: re.Match) -> bool:
    """True when PASSWORD_ASSIGN matched `'custom_password' : 'other'` inside a ternary expression."""
    prefix = code[max(0, m.start() - 40):m.start()]
    if not _TERNARY_BRANCH_PREFIX_RE.search(prefix):
        return False
    matched = m.group(0)
    return ":" in matched and "=" not in matched


def _is_ignored_password_value(name: str, val: str) -> bool:
    low = val.lower()
    same = re.sub(r"[\W_]", "", low) == re.sub(r"[\W_]", "", name.lower())
    if (" " in val or not val.isascii() or same or low in DEFAULT_PASSWORD_VALUES
            or H.PLACEHOLDER.search(val) or re.match(r"^[\w.]+\(|^\$|^%|^\{", val)):
        return True
    if (name.lower() == "pass" and STATUS_WORD.match(val)) or re.fullmatch(r"[A-Z]{3,}(?:_[A-Z]+)*", val):
        return True
    return bool(
        val.startswith(("/", "./", "../"))
        or re.search(r"\\[swdSWD]|\(\?[imsx<=!=:]|\(\.\*\)|\[[^\]]+\][+*?]", val)
        or re.fullmatch(r"[a-z]+(?:_[a-z]+)*_(?:password|passwd|pass)", val)
    )


class SecretScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        # a bare PUBLIC_ prefix reaches the browser only in SvelteKit and Astro; compute once per scan (not O(N^2))
        self.bare_public = any(_BARE_PUBLIC_CONFIG.search(f.rel) for f in project.files)
        self._client_public_env_names: set[str] = set()
        for f in project.files:
            if f.kind in ("js", "html") and f.raw_text and not _is_server_only_code(f, f.raw_text):
                self._client_public_env_names.update(PUBLIC_ENV.findall(f.raw_text))

    def add(self, sf: SourceFile, rule: str, off: int, msg: str, secret: str = "", sev: str = "") -> None:
        line = sf.line_at(off)
        snippet = sf.line(line).strip()
        if secret:
            snippet = snippet.replace(secret, H.mask(secret))
        self.emit(Finding(rule, sf.rel, line, msg, sev, snippet[:200]))

    def run(self) -> None:
        from . import scancache, store

        use_cache = store.ENABLED and GUARD.memo is None
        cache = scancache.load_secret_cache() if use_cache else {}
        dirty = False
        for sf in self.p.files:
            text = sf.raw_text
            if text is None or sf.is_lockfile or sf.rel.endswith((".map", ".svg")):
                continue
            # minified or committed bundles: only the precise checks (provider keys, private keys, service-role
            # JWTs, passwords in database URLs); the heuristic ones would be noise in generated code
            bundle = sf.text is None or sf.rel.endswith(".min.js")
            # Files containing SECRET_KEY in Python may inspect cross-file production_overrides(); run directly.
            # Server-side files with PUBLIC_ENV may inspect cross-file client references; run directly.
            cacheable = (
                use_cache
                and not (sf.kind == "py" and "SECRET_KEY" in text)
                and not (sf.kind in ("py", "js") and _is_server_only_code(sf, text) and PUBLIC_ENV.search(text))
            )
            if cacheable:
                key = scancache.secret_file_key(sf, text, bundle, self.bare_public)
                cached_items = cache.get(key)
                if cached_items is not None:
                    for item in cached_items:
                        self.emit(scancache._finding_from_cache(item))
                    continue
                captured: List[Finding] = []
                orig_emit = self.emit
                self.emit = captured.append
                before_problems = len(GUARD.skipped) + len(GUARD.internal_errors)
                try:
                    GUARD.run(sf.rel, "secret scan", self.scan_file, sf, text, bundle)
                finally:
                    self.emit = orig_emit
                for finding in captured:
                    self.emit(finding)
                if len(GUARD.skipped) + len(GUARD.internal_errors) == before_problems:
                    cache[key] = [scancache._finding_to_cache(item) for item in captured]
                    dirty = True
            else:
                GUARD.run(sf.rel, "secret scan", self.scan_file, sf, text, bundle)
        if dirty:
            scancache.save_secret_cache(cache)

    def _scan_provider_keys(self, sf: SourceFile, text: str, once: Any) -> None:
        for label, rx in PROVIDER_KEYS:
            for m in finditer(rx, text):
                secret = m.group(1) if m.groups() else m.group(0)
                if H.PLACEHOLDER.search(secret) or re.search(r"(?i)example|xxxx", secret):
                    continue
                if label.startswith("Google API key"):
                    window = text[max(0, m.start() - 600): m.end() + 600]
                    if FIREBASE_CONTEXT.search(window):
                        continue  # Firebase web config / Maps keys are public by design
                if label == "Twilio API key" and not re.search(r"(?i)twilio", text):
                    continue
                if label == "Mailgun API key" and not re.search(r"(?i)mailgun", text):
                    continue
                if label == "AWS access key id" and not AWS_SECRET.search(text) and sf.kind == "py" and _is_in_py_docstring(sf, text, m.start()):
                    continue
                if test_vector(sf, text, m.start()):
                    once(m.start())
                    continue
                if once(m.start()):
                    sev = "medium" if (label == "AWS access key id" and not AWS_SECRET.search(text)) else ""
                    self.add(sf, "SEC001", m.start(), f"{label} committed in source.", secret, sev)

    def _scan_keys_and_urls(self, sf: SourceFile, text: str, once: Any) -> None:
        test_from = text.find("#[cfg(test)]") if sf.rel.endswith(".rs") else -1
        key_in_tests = sf.is_test or bool(re.search(r"(?:^|/)(?:api|unit|integration)tests?/", sf.rel))
        for m in finditer(PRIVATE_KEY, text):
            if key_in_tests or 0 <= test_from < m.start():
                continue
            window = text[m.end(): m.end() + 200]
            body = window.split("-----END", 1)[0]
            if re.search(r"(?i)\.\.\.|example|your|redacted|fake|dummy|placeholder", window[:60]) or len(window.strip()) < 40 \
                    or ("-----END" in window and len(re.findall(r"[A-Za-z0-9+/=]", body)) < 40):
                continue
            if once(m.start()):
                self.add(sf, "SEC002", m.start(), "Private key committed in source.")
        for m in finditer(JWT, text):
            if _jwt_role(m.group(1)) == "service_role" and once(m.start()):
                self.add(sf, "SEC009", m.start(), "Supabase service_role JWT committed in source.", m.group(0))
        for m in finditer(DB_URL, text):
            pw, host = m.group(2), m.group(3).rsplit("@", 1)[-1]
            if "." not in host or host.startswith(("127.", "0.0.0.0")) or host == "localhost":  # noqa: S104 - placeholder loopback check
                continue
            if H.PLACEHOLDER.search(pw) or pw.lower() in ("password", "pass", "postgres", "secret", "root", "admin", "user", "changeme", "pw"):
                continue
            if once(m.start()):
                self.add(sf, "SEC005", m.start(), f"Connection string for {host} includes a password.", pw)

    def _skip_public_env(self, sf: SourceFile, var_name: str, text: str, end_pos: int) -> bool:
        if re.search(r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|MEASUREMENT|_PK_|PK_LIVE|PK_TEST", var_name):
            return True
        if var_name.startswith("PUBLIC_") and not self.bare_public:
            return True
        if sf.kind == "workflow" and "_TEST_" in var_name:
            return True
        if sf.kind in ("py", "js") and _is_server_only_code(sf, text) and var_name not in self._client_public_env_names:
            return True
        return bool(re.match(r"""[ \t]*=[ \t]*(?:null|""|''|)[ \t]*(?:#[^\n]*)?(?:\n|$)""", text[end_pos:end_pos + 200]))

    def _scan_public_and_signing(self, sf: SourceFile, text: str, code: str, once: Any) -> None:
        public_lines: set = set()
        for m in finditer(PUBLIC_ENV, text):
            var_name = m.group(0)
            if self._skip_public_env(sf, var_name, text, m.end()):
                continue
            line = sf.line_at(m.start())
            if line not in public_lines:
                public_lines.add(line)
                self.add(sf, "SEC008", m.start(), f"{var_name} is a public (browser-exposed) variable but holds a secret.")
        views = sf.cache.get("views")
        bare = getattr(views, "bare", None) if sf.kind in ("py", "js", "html") else None
        for rx in SIGNING_LITERAL:
            for m in finditer(rx, code):
                if bare is not None and len(bare) == len(code) and not bare[m.start()].strip():
                    continue
                if rx is SESSION_CALL and sf.kind not in ("js", "html"):
                    continue
                val = m.group(1)
                if re.fullmatch(r"\s*(?:\{\{.*\}\}|\{%.*%\}|\$\{\w+\})\s*", val):
                    continue
                if H.PLACEHOLDER.search(val) and not re.search(r"(?i)changeme|change_me|secret|dev|insecure", val):
                    continue
                if sf.kind == "py" and m.group(0).startswith("SECRET_KEY") and production_overrides(self.p, sf.rel, "SECRET_KEY"):
                    once(m.start())
                    continue
                if once(m.start()):
                    self.add(sf, "SEC004", m.start(), "Session/JWT signing secret is hard-coded.", val if len(val) > 8 else "")
        for rx in SIGNING_FALLBACK:
            for m in finditer(rx, code):
                if not sf.is_one_off and once(m.start()):
                    self.add(sf, "SEC004", m.start(), "Signing secret falls back to a hard-coded default when the env var is missing.", "", "medium")

    def _scan_env_file(self, sf: SourceFile, text: str, once: Any) -> None:
        if ENV_EXAMPLE_RE.search(sf.rel) or re.search(r"\.erb$|\.demo$", sf.rel, re.I):
            return
        for m in finditer(ENV_LINE, text):
            if re.search(r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|_PK\b|MEASUREMENT", m.group(1)) \
                    or re.match(r"(?:[a-z]+_)?pub_|pk_(?:live|test)_", m.group(2)):
                continue
            jwt = JWT.match(m.group(2))
            if (jwt and _jwt_role(jwt.group(1)) in ("anon", None)) or H.PLACEHOLDER.search(m.group(2)):
                continue
            if H.looks_random(m.group(2)) and once(m.start()):
                self.add(sf, "SEC003", m.start(), f"{m.group(1)} has a real-looking value.", m.group(2))

    def _scan_passwords_and_generic(self, sf: SourceFile, text: str, code: str, once: Any) -> None:
        if sf.kind == "env":
            self._scan_env_file(sf, text, once)
            return
        if sf.kind not in ("py", "js", "go", "html", "json", "yaml", "compose", "docker", "other", "workflow") or ENV_EXAMPLE_RE.search(sf.rel):
            return
        if sf.kind in ("py", "js") and not sf.is_one_off and not E2E_CONFIG_RE.search(sf.rel):
            for m in finditer(PASSWORD_ASSIGN, code):
                name, val = m.group(1), m.group(2)
                if _is_ternary_password_label(code, m) or _is_ignored_password_value(name, val):
                    continue
                if once(m.start()):
                    self.add(sf, "SEC011", m.start(), f"`{name}` is a hard-coded password.", val)
        translations = bool(re.search(r"(?:^|/)(?:lang|locales?|translations|i18n)/", sf.rel))
        openapi_spec = sf.kind in ("json", "yaml") and bool(OPENAPI_SPEC_RE.search(sf.rel))
        php = sf.rel.endswith(".php") and not sf.rel.endswith(".blade.php")
        is_template = sf.rel.lower().endswith((".twig", ".blade.php", ".html", ".htm"))
        is_prototype_html = sf.rel.lower().endswith((".html", ".htm")) and bool(_PROTOTYPE_HTML_RE.search(sf.rel))
        is_conf = sf.rel.lower().endswith(_HASH_COMMENT_EXTS)
        src_for_generic = (
            blank_html_code_blocks(text) if is_template
            else (_blank_hash_comments(text) if is_conf
                  else (code if sf.kind in ("py", "js") or php or sf.rel.endswith((".rb", ".rs")) else text))
        )
        assigns = [] if (translations or openapi_spec or is_prototype_html) else list(finditer(GENERIC_ASSIGN, src_for_generic))
        counts: Dict[str, int] = {}
        for m in assigns:
            if sf.kind == "json" and H.looks_random(m.group(2)):
                counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        for m in assigns:
            name, val = m.group(1), m.group(2)
            if counts.get(name, 0) >= 5 or _is_non_secret_generic_assign(name, val, text, m.start(), m.end()):
                continue
            if H.looks_random(val) and once(m.start()):
                self.add(sf, "SEC003", m.start(), f"`{name}` is assigned a real-looking secret.", val)

    def scan_file(self, sf: SourceFile, text: str, bundle: bool = False) -> None:
        seen_lines: set = set()

        def once(off: int) -> bool:
            line = sf.line_at(off)
            if line in seen_lines:
                return False
            seen_lines.add(line)
            return True

        self._scan_provider_keys(sf, text, once)
        self._scan_keys_and_urls(sf, text, once)
        if sf.is_test or sf.rel.lower().endswith(DOC_EXTS) or bundle:
            return
        code = self._code(sf, text)
        self._scan_public_and_signing(sf, text, code, once)
        self._scan_passwords_and_generic(sf, text, code, once)

    @staticmethod
    def _code(sf: SourceFile, text: str) -> str:
        """Comment-free view for rules where commented-out examples are noise. In Python, docstrings (usage
        examples such as `SECRET_KEY = 'dev'`) are blanked too."""
        if sf.kind == "py":
            cached = sf.cache.get("code_no_docstrings")
            if isinstance(cached, str):
                return cached
        v = sf.cache.get("views")
        if v is None:
            if sf.kind == "py":
                v = py_views(text)
            elif sf.kind == "js":
                v = js_views(text)
            elif sf.kind == "html":
                v = js_views(blank_html_code_blocks(text))
            elif sf.rel.endswith(".php") and not sf.rel.endswith(".blade.php"):
                from .phpscan import php_views  # PHP: no comments (docblock examples), no inline HTML

                pv = sf.cache.get("php_views") or php_views(text)
                sf.cache["php_views"] = pv
                return pv.code
            elif sf.rel.endswith(".rb"):
                from .rubyscan import ruby_code  # Ruby: `# config.secret_key = '...'` in a generated initializer

                return cast(str, sf.cache.get("ruby_code") or ruby_code(text))
            elif sf.rel.endswith(".rs"):
                from .rustscan import rust_views, without_test_modules

                rv = sf.cache.get("rust_views") or rust_views(text)
                sf.cache["rust_views"] = rv
                return without_test_modules(rv.code, rv.bare)
            else:
                return text
            sf.cache["views"] = v
        code = v.code
        if sf.kind == "py":
            code = _blank_docstrings(sf, code)
            sf.cache["code_no_docstrings"] = code
        return code


def _mask_secret(token: str) -> str:
    if len(token) <= 10:
        return token[:2] + "***"
    return token[:6] + "..." + token[-4:]


HISTORY_MAX_BYTES = 20_000_000
HISTORY_TIMEOUT = 30.0
HISTORY_CHUNK_BYTES = 65_536
HISTORY_MAX_LINE_BYTES = 65_536


def scan_git_history(
    root,
    emit: Emit,
    max_commits: int = 200,
    max_bytes: Optional[int] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Stream recent git commits incrementally in fixed chunks under bounded byte, commit, line, and time limits."""
    import hashlib
    import subprocess
    import threading
    from pathlib import Path

    from .store import popen_git

    repo = Path(root)
    limit = max(1, int(max_commits))
    byte_cap = max(1, int(HISTORY_MAX_BYTES if max_bytes is None else max_bytes))
    tlimit = float(HISTORY_TIMEOUT if timeout is None else timeout)
    info: Dict[str, Any] = {
        "status": "complete",
        "commits_scanned": 0,
        "bytes_scanned": 0,
        "max_commits": limit,
        "max_bytes": byte_cap,
        "findings": 0,
        "truncated": False,
        "timeline": [],
    }
    if not (repo / ".git").exists():
        info["status"] = "not_git"
        return info
    try:
        proc = popen_git(["log", f"-n{limit + 1}", "-p", "--no-color", "--unified=0", "--diff-filter=AM"], repo=repo)
    except OSError:
        info["status"] = "git_error"
        return info

    timed_out = threading.Event()

    def _abort() -> None:
        timed_out.set()
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(tlimit, _abort)
    timer.daemon = True
    timer.start()

    sha, rel, cur_line = "", "", 0
    seen_findings = set()
    timeline_by_key: Dict[tuple, Dict[str, Any]] = {}
    status: Optional[str] = None
    stop_stream = False

    def _process_line(raw_bytes: bytes) -> None:
        nonlocal sha, rel, cur_line, status, stop_stream
        raw = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
        if raw.startswith("commit "):
            if info["commits_scanned"] >= limit:
                status = "truncated_commits"
                stop_stream = True
                return
            sha = raw[7:].split()[0][:12]
            info["commits_scanned"] += 1
            rel, cur_line = "", 0
        elif raw.startswith("+++ b/"):
            rel = raw[6:]
        elif raw.startswith("@@ "):
            m_ln = re.search(r"\+(\d+)", raw)
            cur_line = int(m_ln.group(1)) if m_ln else 1
        elif raw.startswith("+") and not raw.startswith("+++") and rel:
            line_txt = raw[1:]
            line_no = max(1, cur_line)
            cur_line += 1
            if re.search(r"(?:^|/)(?:tests?|fixtures?|testdata|__mocks__)/", rel):
                return
            if PRIVATE_KEY.search(line_txt) and not H.PLACEHOLDER.search(line_txt):
                key_id = (rel, "SEC002", "private_key")
                if key_id not in seen_findings:
                    seen_findings.add(key_id)
                    emit(Finding("SEC002", rel, line_no,
                                 f"Private key found in git history (commit {sha}); rotate the key and rewrite history.",
                                 "critical", "-----BEGIN ... PRIVATE KEY-----"))
                    info["findings"] += 1
                    timeline_by_key[key_id] = {
                        "type": "Private key",
                        "rule_id": "SEC002",
                        "file": rel,
                        "first_commit": sha,
                        "last_commit": sha,
                        "current_exposure": False,
                        "historical_exposure": True,
                        "recommended_action": "Revoke and rotate",
                    }
                elif sha:
                    timeline_by_key[key_id]["first_commit"] = sha
            for label, rx in PROVIDER_KEYS:
                m = rx.search(line_txt)
                if not m:
                    continue
                val = m.group(1) if m.lastindex else m.group(0)
                if H.PLACEHOLDER.search(line_txt) or H.PLACEHOLDER.search(val) or re.search(r"(?i)example|xxxx", val):
                    continue
                if "secret_access_key" in label.lower() and not H.looks_random(val):
                    continue
                digest = hashlib.sha256(val.encode("utf-8", "replace")).hexdigest()[:16]
                key_id = (rel, "SEC001", digest)
                if key_id not in seen_findings:
                    seen_findings.add(key_id)
                    masked = line_txt.replace(val, _mask_secret(val))[:160]
                    emit(Finding("SEC001", rel, line_no,
                                 f"{label} found in git history (commit {sha}); rotate the credential and rewrite history.",
                                 "critical", masked))
                    info["findings"] += 1
                    timeline_by_key[key_id] = {
                        "type": label,
                        "rule_id": "SEC001",
                        "file": rel,
                        "first_commit": sha,
                        "last_commit": sha,
                        "current_exposure": False,
                        "historical_exposure": True,
                        "recommended_action": "Revoke and rotate",
                    }
                elif sha:
                    timeline_by_key[key_id]["first_commit"] = sha

    buf = bytearray()
    dropping_long_line = False
    try:
        if proc.stdout is None:
            info["status"] = "git_error"
            return info
        while not stop_stream:
            remaining = byte_cap - info["bytes_scanned"]
            if remaining <= 0:
                status = "truncated_size"
                break
            read_sz = min(HISTORY_CHUNK_BYTES, remaining + 1)
            chunk = proc.stdout.read(read_sz)
            if not chunk:
                break
            if info["bytes_scanned"] + len(chunk) > byte_cap:
                info["bytes_scanned"] = byte_cap + 1
                status = "truncated_size"
                break
            info["bytes_scanned"] += len(chunk)
            start = 0
            while start < len(chunk) and not stop_stream:
                nl = chunk.find(b"\n", start)
                if dropping_long_line:
                    if nl < 0:
                        start = len(chunk)
                        break
                    dropping_long_line = False
                    start = nl + 1
                    continue
                if nl < 0:
                    take = min(len(chunk) - start, HISTORY_MAX_LINE_BYTES - len(buf))
                    if take > 0:
                        buf.extend(chunk[start:start + take])
                    if len(buf) >= HISTORY_MAX_LINE_BYTES:
                        _process_line(bytes(buf))
                        buf.clear()
                        dropping_long_line = True
                    break
                piece = chunk[start:nl]
                if len(buf) + len(piece) > HISTORY_MAX_LINE_BYTES:
                    room = max(0, HISTORY_MAX_LINE_BYTES - len(buf))
                    if room:
                        buf.extend(piece[:room])
                    _process_line(bytes(buf))
                    buf.clear()
                elif buf:
                    buf.extend(piece)
                    _process_line(bytes(buf))
                    buf.clear()
                else:
                    _process_line(piece)
                start = nl + 1
        if buf and not stop_stream and status is None:
            _process_line(bytes(buf))
    finally:
        timer.cancel()
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        else:
            try:
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass

    if status is None:
        if timed_out.is_set():
            status = "timeout"
        elif proc.returncode not in (0, None):
            status = "git_error"
        else:
            status = "complete"
    info["status"] = status
    info["truncated"] = status in ("truncated_commits", "truncated_size", "timeout")
    info["timeline"] = list(timeline_by_key.values())
    return info


PUBLIC_ENV = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)"
    r"[A-Z0-9_]*?(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|SERVICE_KEY|PASSWORD|PASSWD|DATABASE_URL|DB_URL|DB_PASS"
    r"|POSTGRES_URL|MONGO(?:DB)?_URI|AWS_ACCESS_KEY"
    r"|(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GENAI|GROQ|MISTRAL|COHERE|REPLICATE|HUGGING_?FACE|HF|DEEPSEEK|XAI"
    r"|PERPLEXITY|TOGETHER|OPENROUTER|ELEVENLABS|PINECONE|STRIPE|ADMIN|RESEND|SENDGRID|TWILIO|GITHUB|SLACK|LLM|AI)"
    r"_?(?:API_?)?(?:KEY|TOKEN))[A-Z0-9_]*\b"
)
