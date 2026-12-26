"""PHP support: a linear lexer, route discovery for Laravel and Symfony, and a per-function data flow from request
input (and the superglobals, for plain PHP pages) into the generic injection rules: BE001 SQL, BE002 commands,
BE003 eval, BE004 unserialize, BE005 outbound URLs, BE006 file paths, BE008 redirects and FE001 echoed HTML.
Routes feed the shared route checks (AUTH001-AUTH004, AUTH010, LLM004). N+1 queries and HTTP client timeouts stay
in polyscan.

Known limits: a function's taint comes from its own request reads and parameters, not from functions it calls;
routes registered from service providers or packages are not followed; Laravel's automatic `/api` prefix is
assumed for routes/api.php; a Blade `{!! !!}` is reported unless the value goes through a known sanitizer.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import heuristics as H
from .files import Project, SourceFile
from .calls import Fn, Follower, php_params, via_note
from .goscan import _split_top
from .guard import GUARD, finditer
from .lexer import Views, match_close
from .model import Finding, Route

Emit = Callable[[Finding], None]

# ------------------------------------------------------------------ lexer
OPEN_TAG = re.compile(r"<\?(?:php\b|=)?", re.I)
TOKEN = re.compile(r"""//|\#(?!\[)|/\*|'|"|`|<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1|\?>""")
SINGLE = re.compile(r"'(?:\\.|[^'\\])*(?:'|\Z)", re.S)
DOUBLE = re.compile(r'"(?:\\.|[^"\\])*(?:"|\Z)', re.S)
BACKTICK = re.compile(r"`(?:\\.|[^`\\])*(?:`|\Z)", re.S)
_NOT_NL = re.compile(r"[^\n]")


def php_views(src: str) -> Views:
    """Offset-preserving views of the PHP code: `code` without comments and inline HTML, `bare` also without string
    contents. A file with no `<?php` tag (a Blade template) is all HTML: both views are blank."""
    code: List[str] = []
    bare: List[str] = []
    comments: List[Tuple[int, int]] = []
    n = len(src)
    pos = 0
    html = True

    def blank(a: int, b: int) -> None:
        s = _NOT_NL.sub(" ", src[a:b])
        code.append(s)
        bare.append(s)

    while pos < n:
        if html:
            m = OPEN_TAG.search(src, pos)
            end = m.end() if m else n
            blank(pos, end)
            pos, html = end, False
            continue
        m = TOKEN.search(src, pos)
        if not m:
            code.append(src[pos:])
            bare.append(src[pos:])
            break
        code.append(src[pos:m.start()])
        bare.append(src[pos:m.start()])
        a, t = m.start(), m.group(0)
        if t == "?>":
            blank(a, m.end())
            pos, html = m.end(), True
            continue
        if t in ("//", "#"):
            nl = src.find("\n", a)
            nl = n if nl < 0 else nl
            close = src.find("?>", a, nl)
            b = close if close >= 0 else nl
            blank(a, b)
            comments.append((a, b))
            pos = b
            continue
        if t == "/*":
            b = src.find("*/", a + 2)
            b = n if b < 0 else b + 2
            blank(a, b)
            comments.append((a, b))
            pos = b
            continue
        if t.startswith("<<<"):
            ident = m.group(2)
            body_start = src.find("\n", m.end())
            body_start = n if body_start < 0 else body_start + 1
            close_m = re.compile(r"(?m)^[ \t]*" + re.escape(ident) + r"\b").search(src, body_start)
            b = close_m.end() if close_m else n
            body_end = close_m.start() if close_m else n
            code.append(src[a:b])
            bare.append(src[a:body_start] + _NOT_NL.sub(" ", src[body_start:body_end]) + src[body_end:b])
            pos = b
            continue
        rx = SINGLE if t == "'" else DOUBLE if t == '"' else BACKTICK
        sm = rx.match(src, a)
        b = sm.end() if sm else n
        s = src[a:b]
        closed = len(s) >= 2 and s[-1] == t
        code.append(s)
        bare.append(t + _NOT_NL.sub(" ", s[1:-1] if closed else s[1:]) + (t if closed else ""))
        pos = b
    return Views("".join(code), "".join(bare), comments)


def is_php(sf: SourceFile) -> bool:
    return sf.rel.endswith(".php") and not sf.rel.endswith(".blade.php") and sf.text is not None


# ------------------------------------------------------------------ patterns
FN_DECL = re.compile(r"\bfunction\s+&?\s*(\w+)\s*\(")
GLOBAL_CALL = re.compile(r"(?<![\w$>:\\])(\w+)\s*\(")  # `name(`, as a helper call is matched below
STATIC_CALL = re.compile(r"\b(\w+)\s*::\s*(\w+)\s*\(")  # `self::name(`, `static::name(`, `Cls::name(`
CLASS_DECL = re.compile(r"\b(?:class|trait)\s+(\w+)[^{;]{0,300}\{")
VERBS = ("get", "post", "put", "patch", "delete", "options", "any", "match")
ROUTE_CALL = re.compile(r"(?:\bRoute\s*::\s*|->\s*)(get|post|put|patch|delete|options|any|match)\s*\(")
RESOURCE = re.compile(r"\bRoute\s*::\s*(resource|apiResource)\s*\(")
GROUP = re.compile(r"(?:\bRoute\s*::\s*group|->\s*group)\s*\(")
SYMFONY_ATTR = re.compile(r"#\[\s*(?:\\?Symfony\\Component\\Routing\\Attribute\\|\\?Symfony\\Component\\Routing\\Annotation\\)?Route\s*\(")
SYMFONY_ANNOTATION = re.compile(r"@Route\s*\(")
STRING_LIT = re.compile(r"""'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)\"""")
PHP_AUTH = re.compile(
    r"""(?i)\$this\s*->\s*authorize\w*\s*\(|\bGate\s*::\s*(?:authorize|allows|denies|check|any|none|inspect)\s*\("""
    r"""|\bauth\s*\(\s*\)\s*->\s*(?:user|id|check|guest)\s*\(|\bAuth\s*::\s*(?:user|id|check|guest|guard)\s*\("""
    r"""|\$request\s*->\s*user\s*\(|\babort_(?:if|unless)\s*\([^;]{0,200}40[13]|\babort\s*\(\s*40[13]"""
    r"""|denyAccessUnlessGranted\s*\(|\$this\s*->\s*getUser\s*\(|\bisGranted\s*\(|#\[\s*(?:IsGranted|CurrentUser)\b"""
    r"""|\bdvwaCurrentUser\s*\(|\$_SESSION\s*\[\s*['"](?:user|username|user_id|logged_?in|uid|id)['"]""")
AUTH_MW = re.compile(H.AUTH_MIDDLEWARE.pattern + r"|\bcan:|\bverified\b|\bsanctum\b|\bpassport\b|\bpermission:|\brole:")
# Laravel middleware: `auth`, `auth:sanctum`, `can:...`, `ApiAuthenticate::class`; not session, CSRF or cookie middleware
LARAVEL_AUTH = re.compile(r"(?i)(?<![\w-])auth(?::[\w,]+)?(?![\w-])|\b(?!AuthenticateSession)\w*Authenticat\w*|\b\w*Authori[sz]e\w*"
                          r"|\bauthorize:|\bcan:|\brole:|\bpermission:|\bverified\b|\bsanctum\b|\bpassport\b|\bjwt\b|\bjwt\.")
INCLUDE = re.compile(r"\b(?:require|include)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*['\"]|base_path\s*\(\s*['\"])([^'\"]+\.php)['\"]")
SOURCE = re.compile(
    r"""\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)['"]"""
    r"""|\$request\s*->\s*(?:input|get|query|post|all|json|route|header|cookie|file|string|str|integer|boolean|only|except|validated|safe|getContent|toArray)\s*\("""
    r"""|\$\w{0,12}req\w{0,12}\s*->\s*(?:query|request|attributes|headers|cookies|files)\s*->\s*(?:get|all)\s*\("""
    # the request() helper (`request()->input('x')`), PSR-7 / Slim requests and Symfony `$req->getContent()`
    r"""|\brequest\s*\(\s*\)\s*->\s*(?:input|get|query|post|all|json|route|header|cookie|file|string|str|only|except)\s*\("""
    r"""|\$\w{0,12}req\w{0,12}\s*->\s*(?:getQueryParams|getParsedBody|getUploadedFiles|getQueryParam|getParsedBodyParam|getParam"""
    r"""|getContent|toArray|getPayload)\s*\("""
    # Yii and Craft: `$this->request->getParam('sort')`, `Yii::$app->request->get('q')`, `Craft::$app->getRequest()->getBodyParam(...)`
    r"""|(?:\$this\s*->\s*request|::\s*\$app\s*->\s*(?:request|getRequest\s*\(\s*\)))\s*->\s*(?:getParam|getBodyParam|getQueryParam"""
    r"""|getRequiredParam|getRequiredBodyParam|getRequiredQueryParam|getBodyParams|getQueryParams|get|post|getRawBody)\s*\("""
    r"""|\brequest\s*\(\s*['"]|\bRequest\s*::\s*(?:input|get|query|all)\s*\(|\bInput\s*::\s*(?:get|all)\s*\("""
    r"""|\$request\s*->\s*(?!(?:user|session|route|ip|method|path|url|fullUrl|is|has|filled|missing|wantsJson|expectsJson|ajax"""
    r"""|headers|cookies|files|attributes|query|request|server|validate|merge|replace|setUserResolver|getMethod|isMethod)\b)[a-z_]\w*\b(?!\s*\()""")
ASSIGN = re.compile(r"(\$\w+)\s*(?:\[[^\]\n]{0,80}\]\s*)?(?:\.=|=)(?![=>])")
SANITIZERS = re.compile(
    r"""(?i)\b(?:htmlspecialchars|htmlentities|e|esc_html|esc_attr|strip_tags|intval|floatval|abs|count|md5|sha1|hash"""
    r"""|password_hash|basename|is_numeric|ctype_digit|ctype_alnum|filter_var|escapeshellarg|escapeshellcmd|mysqli_real_escape_string"""
    r"""|real_escape_string|addslashes|quote|urlencode|rawurlencode|json_encode|clean|purify|Purifier::clean|str_slug|Str::slug)\s*\(|\(\s*int\s*\)""")
_STR_POS_CHECK_RE = r"\b(?:stripos|strpos)\s*\(\s*%s\s*,[^;)]{0,160}\)\s*===\s*false"


def _contained(name: str, assigned: Dict[str, List[str]], before: str) -> bool:
    """`$p = realpath(...)` and, before the sink, a prefix check of `$p` against a base with the separator appended
    (`strpos($p, $base . DIRECTORY_SEPARATOR) !== 0`, `!str_starts_with($p, $root . '/')`), or a `stripos($expr, $dir) === false`
    throw/return guard on the realpath argument."""
    rhss = assigned.get(name, [])
    if not rhss or not all(re.match(r"\s*realpath\s*\(", r) for r in rhss):
        return False
    n = re.escape(name)
    if re.search(r"\b(?:strpos|str_starts_with)\s*\(\s*%s\s*,[^;)]{0,120}?\.\s*(?:DIRECTORY_SEPARATOR|['\"]/['\"])\s*\)" % n, before):
        return True
    for r in rhss:
        inner = re.match(r"\s*realpath\s*\(([^;]{1,160})\)", r)
        if inner:
            arg_esc = re.escape(inner.group(1).strip())
            if re.search(_STR_POS_CHECK_RE % arg_esc, before) and re.search(r"\b(?:throw|return|abort)\b", before):
                return True
    return False


SINKS = [
    (re.compile(r"\bDB\s*::\s*(?:select|selectOne|statement|insert|update|delete|unprepared|raw|cursor|scalar)\s*\("
                r"|->\s*(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|fromRaw|executeQuery|executeStatement|createQuery|createNativeQuery)\s*\("
                r"|(?:\$\w*(?:pdo|db|dbh|dbo|conn|connection|mysqli|link|database|wpdb)|\$(?:GLOBALS\s*\[[^\]]{1,40}\])\w*|->\s*(?:db|dbo|pdo|conn|connection|database)\w*"
                r"|\bDB\s*::\s*connection\s*\([^()]*\)|\b(?:DB|db)\s*\(\s*\))\s*->\s*(?:query|exec|prepare|multi_query|real_query|sql_query|query_first"
                # fetch-style helpers of DB wrappers (`DB()->fetch_row($sql)`, `$wpdb->get_results($sql)`, `$dbo->fetchArray($q)`)
                r"|fetch_?(?:row|rowset|all|one|array|assoc|column|col|first)|fetch(?:Row|All|One|Array|Assoc|Column|First|Value)"
                r"|get_?(?:results|row|var|col|all|one)|get(?:Results|Row|Var|Col|All|One))\s*\("
                r"|\b(?:mysql_query|pg_query|sqlite_query|mysqli_multi_query)\s*\("),
     "BE001", "a SQL query", "high", 0),
    (re.compile(r"\b(?:mysqli_query|mysqli_prepare|mysqli_real_query)\s*\("), "BE001", "a SQL query", "high", 1),
    # query-builder clauses given SQL text built by concatenation: `->addOrderBy($field . ' ' . $dir)`, `->where("id = " . $id)`
    # (array and column-plus-value forms are bound parameters and stay quiet)
    (re.compile(r"->\s*(?:addOrderBy|orderBy|andWhere|orWhere|where|having|andHaving|groupBy|addGroupBy)\s*\("
                r"(?=\s*(?:\$\w+\s*\.|['\"][^'\"\n]{0,200}['\"]\s*\.\s*\$))"),
     "BE001", "a SQL clause", "high", 0),
    # Laravel translation loader: `$this->loader->load($locale, $group)` reads lang/<locale>/<group>.php
    (re.compile(r"\b\w*(?:loader|Loader)\s*->\s*load\s*\("), "BE006", "a translation file path", "high", 0),
    (re.compile(r"(?<![>:$\\])\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\("), "BE002", "a shell command", "critical", 0),
    (re.compile(r"(?<![>:$\\])\b(?:eval|create_function)\s*\("), "BE003", "eval()", "critical", 0),
    (re.compile(r"(?<![>:$\\])\bunserialize\s*\("), "BE004", "unserialize()", "high", 0),
    # Twig `createTemplate($src)`, Laravel `Blade::render($src)`: request text in the source is template code (SSTI)
    (re.compile(r"->\s*createTemplate\s*\(|\bBlade\s*::\s*(?:render|compileString)\s*\("), "BE007", "a template the server compiles", "high", 0),
    (re.compile(r"\bHttp\s*::\s*(?:\w+\([^()]*\)\s*->\s*)*(?:get|post|put|patch|delete|head)\s*\(|\bcurl_init\s*\("),
     "BE005", "an outbound HTTP request URL", "high", 0),
    # Symfony HttpClient / Guzzle `->request('GET', $url)`; Symfony Filesystem `->copy($url, $tmp)` fetches URLs (bolt)
    # a short method string first; the view blanks string text, so its length is all that is left
    (re.compile(r"->\s*request\s*\((?=\s*['\"][^'\"\n]{3,7}['\"]\s*,)"),
     "BE005", "an outbound HTTP request URL", "high", 1),
    (re.compile(r"(?i)\bfilesystem\s*->\s*copy\s*\("), "BE005", "a URL the server downloads", "high", 0),
    (re.compile(r"(?<![>:$\\])\b(?:include|include_once|require|require_once)\b\s*\(?|(?<![>:$\\])\b(?:file_get_contents|fopen|file|readfile|unlink|"
                r"file_put_contents|is_file|file_exists|opendir|scandir|copy|rename|move_uploaded_file)\s*\("
                r"|\bStorage\s*::\s*(?:disk\([^()]*\)\s*->\s*)?(?:get|delete|download|put|readStream|path)\s*\("
                r"|->\s*download\s*\(|\bnew\s+(?:BinaryFileResponse|SplFileObject)\s*\("),
     "BE006", "a file system path", "high", 0),
    (re.compile(r"\bredirect\s*\(\s*(?=[^)\s])|\bredirect\s*\(\s*\)\s*->\s*(?:to|away)\s*\(|\bRedirect\s*::\s*(?:to|away)\s*\("
                r"|\bnew\s+RedirectResponse\s*\(|\$this\s*->\s*redirect\s*\(|(?<![>:$\\])\bheader\s*\("),
     "BE008", "a redirect target", "medium", 0),
    (re.compile(r"\b(?:echo|print)\b\s*\(?"), "FE001", "the HTML response", "high", 0),
]
BLADE_RAW = re.compile(r"\{!!\s*(.{1,200}?)\s*!!\}")
BLADE_SAFE = re.compile(r"(?i)^\$(?:slot|attributes|help_text)\b|\b(?:clean|purify|Purifier::clean|e|htmlspecialchars|strip_tags|json_encode|"
                        r"csrf_field|method_field|old|trans|__|Js::from|@json|svg|vite|mix|asset)\s*\(|->toHtml\s*\(|^\$\w*(?:svg|icon)\w*$"
                        # HTML the application builds itself: presenters, rendered views, pagination links, `$help_html`
                        r"|->\s*(?:present|render|links|toHtml)\s*\(|(?:html|link|url|div|icon|svg|badge|button|markup|tag)\w{0,3}"
                        r"(?:\s*\(\s*\))?\s*$"
                        # a choice between constant strings: `$errors->has('notes') ? ' has-error' : ''`
                        r"|\?\s*(['\"])[^'\"$]*\1\s*:\s*(['\"])[^'\"$]*\2\s*$")
SHELL_LIKE = re.compile(r"(?i)^\s{0,40}(?:['\"]\s{0,40})?(?:sh|bash|ls|cat|ping|nslookup|cd|rm|cp|mv|git|convert|ffmpeg|php|python|curl|wget)\b")
SQL_WORDS = re.compile(r"(?i)\b(?:select\b[\s\S]{0,200}\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b")
# a redirect to a path on this site, to a fixed host, or to a URL the router builds is not an open redirect
LOCAL_TARGET = re.compile(r"""\A\s{0,40}(?:['"](?:/(?!/)|https?://[\w.-]+(?:[:/?'"]|$))|(?:\$this\s*->\s*)?(?:route|url|action|generateUrl|"""
                          r"""redirectToRoute|path)\s*\(|(?:url|URL)\s*(?:\(\s*\))?\s*(?:::|->)\s*(?:route|to|action|signedRoute|temporarySignedRoute)\s*\("""
                          # a helper that checks the target: Helper::sameOriginUrl(), wallabag's $this->redirectHelper->to()
                          r"""|[\w\\:$>-]{0,80}(?i:same_?origin|safe|internal|local|validated?)\w{0,40}(?i:url|redirect|target)\w{0,40}\s*\("""
                          r"""|(?:\$this\s*->\s*)?\w{0,40}redirect_?helper\w{0,40}\s*->\s*\w+\s*\()""", re.I)


# redirecting to the host the request itself came to (an http -> https upgrade) stays on this site
SAME_HOST = re.compile(
    r"""\A\s*(?:['"]https?://(?:['"]\s*\.\s*)?\{?\$_SERVER\s*\[\s*['"]?(?:HTTP_HOST|SERVER_NAME)\b"""
    r"""|\$\w*request\w*\s*->\s*getSchemeAndHttpHost\s*\(\s*\)\s*(?:\.\s*['"]/(?!/)[^'"\n]*['"])?)""",
    re.I,
)


def _local_value(expr: str, assigned: Dict[str, List[str]], live: Set[str], depth: int = 0) -> bool:
    """A redirect target this site builds: a route or a vetted helper (LOCAL_TARGET), the request's own host, a
    service or model method's result, a ternary or `??` whose branches all are, or one of those plus a suffix."""
    expr = expr.strip()
    if depth > 3 or not expr:
        return False
    if LOCAL_TARGET.match(expr) or SAME_HOST.match(expr):
        return True
    recv = re.match(r"(\$(?!request\b|this\b|_)\w+)\s*->\s*\w+\s*\(", expr)  # $iTunesService->getTrackUrl(...)
    if recv and not _mentions(recv.group(1), live):
        return True
    if re.match(r"(?!Request\b|Input\b)[A-Z]\w*\s*::\s*\w+\s*\([^;]*?\)\s*->\s*\w+\s*\(", expr):
        return True  # Storage::disk($d)->temporaryUrl(...): a URL the framework service signs and returns
    if "??" in expr:
        return all(_local_value(x, assigned, live, depth + 1) for x in expr.split("??"))
    tern = re.fullmatch(r"(?s)[^?]+\?\s*(.+?)\s*:\s*(.+)", expr)
    if tern:
        return _local_value(tern.group(1), assigned, live, depth + 1) and _local_value(tern.group(2), assigned, live, depth + 1)
    var = re.match(r"(\$\w+)\s*(?:\.|$)", expr)  # $url . '/' . $page: our own URL plus a suffix
    rhss = assigned.get(var.group(1)) if var else None
    return bool(rhss) and all(_local_value(r, assigned, live, depth + 1) for r in rhss or [])


def _local_redirect(arg: str, assigned: Dict[str, List[str]], live: Set[str]) -> bool:
    loc = re.fullmatch(r"""\s*(['"])\s*Location\s*:\s*\{?(\$\w+)\}?\1\s*""", arg, re.I)  # header("Location: $url")
    return _local_value(loc.group(2) if loc else arg, assigned, live)


def _developer_command(sf: SourceFile) -> bool:
    """An artisan / console command or a CLI script (it reads $argv): the developer's own options build the command."""
    return sf.is_one_off or bool(re.search(r"(?:^|/)Console/Commands/", sf.rel)) \
        or bool(re.search(r"\$argv\b|\bphp_sapi_name\s*\(|\bPHP_SAPI\b", sf.text or ""))
SANITIZED = re.compile(r"\A\s{0,40}(?:" + SANITIZERS.pattern[4:] + ")", re.I)  # \A: only ever .match()ed  # a value that starts with a sanitizer


def _safe_php_regex(raw_pat: str) -> bool:
    """True when a PHP preg_match regex string literal only accepts safe non-metacharacter inputs."""
    pat = raw_pat.strip()
    if len(pat) < 4 or pat[0] not in ("'", '"') or pat[-1] != pat[0]:
        return False
    inner = pat[1:-1]
    delim = inner[0]
    end = inner.rfind(delim)
    if end <= 1:
        return False
    body = inner[1:end]
    if not (body.startswith("^") and body.endswith("$")):
        return False
    try:
        rx = re.compile(body)
    except re.error:
        return False
    if not any(rx.fullmatch(s) for s in ("127.0.0.1", "abc-123", "v1_2")):
        return False
    bad = ("a;b", "a&b", "a|b", "a`b", "a$b", "a$(b)", "a b", "a\nb", "a>b", "a<b", "a'b", 'a"b', "a\\b")
    return not any(rx.fullmatch(b) for b in bad)


def _php_shell_validated(body_c: str, arg: str) -> Set[str]:
    """Variables validated via strict numeric/IP/alnum checks or safe anchored preg_match before shell sinks."""
    validated: Set[str] = set()
    # filter_var($x, FILTER_VALIDATE_IP/INT), ctype_alnum($x), ctype_digit($x), is_numeric($x)
    for m in re.finditer(
        r"\b(?:filter_var\s*\(\s*(\$\w+)\s*,\s*FILTER_VALIDATE_(?:IP|INT|BOOLEAN)\b"
        r"|(?:ctype_alnum|ctype_digit|is_numeric)\s*\(\s*(\$\w+)\s*\))",
        body_c,
    ):
        var = m.group(1) or m.group(2)
        if var:
            validated.add(var)
    # Safe anchored preg_match('/^[0-9.]+$/', $x)
    for m in re.finditer(r"\bpreg_match\s*\(\s*(['\"][^'\"]{2,200}['\"])\s*,\s*(?:trim\s*\(\s*)?(\$\w+)\s*[,)]", body_c):
        if _safe_php_regex(m.group(1)):
            validated.add(m.group(2))
    # DVWA-style octet validation: $substitutions = explode('.', $target); if (is_numeric($substitutions[0]) && ... )
    for m in re.finditer(r"(\$\w+)\s*=\s*explode\s*\(\s*['\"]\.['\"]\s*,\s*(\$\w+)\s*\)", body_c):
        arr_esc = re.escape(m.group(1))
        if len(re.findall(r"\bis_numeric\s*\(\s*%s\s*\[" % arr_esc, body_c)) >= 4:
            validated.add(m.group(2))
    return validated


def _strings(text: str) -> List[str]:
    return [a if a is not None else b for a, b in STRING_LIT.findall(text)]


def _join(prefix: str, path: str) -> str:
    p = "/".join(x.strip("/") for x in (prefix, path) if x and x.strip("/"))
    return "/" + p


def _singular(name: str) -> str:
    name = name.replace("-", "_")
    if name.endswith("ies"):
        return name[:-3] + "y"
    return name[:-1] if name.endswith("s") and not name.endswith("ss") else name


CONST_CHOICE = re.compile(r"""\?\s*(['"])[^'"$]*\1\s*:\s*(['"])[^'"$]*\2\s*$""")
CAST = re.compile(r"""\((?:int|float|bool)\)\s*\(?\s*\$\w+(?:\s*->\s*\w+\s*\([^()]*\))*\s*\)?|\b(?:intval|floatval|abs)\s*\([^()]*\)""")


def _clean(value: str) -> bool:
    """A value that cannot carry request text: a sanitizer, a choice between constant strings
    (`$request->input('order') === 'asc' ? 'asc' : 'desc'`), or arithmetic on (int) casts."""
    v = value.strip().rstrip(";")
    if SANITIZED.match(v) or CONST_CHOICE.search(v) or re.fullmatch(r"\$\w+\s*->\s*guessExtension\s*\(\s*\)", v):
        return True
    rest = CAST.sub("0", v)
    return rest != v and not re.search(r"\$\w|\brequest\s*\(", rest)


_NON_HTML_CT_RE = re.compile(
    r"""(?i)content-type\s*['"]?\s*(?:=>|:)\s*['"]?\s*(?:application/(?:json|octet-stream|pdf)|text/(?:plain|csv))"""
)


def _is_confinement_file_check(body_c: str, body_b: str, m: re.Match, close: int, arg: str) -> bool:
    if close < 0 or not re.match(r"\s*(?:file_exists|is_file)\s*\(", body_b[m.start():m.end()]):
        return False
    if re.search(r"\b__DIR__\b|\bdirname\s*\(\s*__FILE__\s*\)", arg) \
            and re.match(r"[^;{]{0,60}\)\s*\{\s*return\s+false\s*;", body_c[close + 1:close + 100]):
        return True
    ln_start = body_c.rfind("\n", 0, m.start()) + 1
    ln_end = body_c.find("\n", close)
    line_txt = body_c[ln_start:len(body_c) if ln_end < 0 else ln_end]
    after = body_c[close + 1:close + 160]
    return bool(re.search(r"\b(?:strpos|str_starts_with)\s*\(", line_txt)
                and re.search(r"\breturn\b|\babort\s*\(|\bthrow\b", after))


_UPLOADED_FILE_RHS_RE = re.compile(r"(?:\$(?:request|this)\s*->\s*file|request\s*\(\s*\)\s*->\s*file)\s*\(")
_PARSE_URL_HOST_CMP_RE = r"{var}\s*\[\s*['\"]host['\"]\s*\](?:\s*\?\?[^)=!\n]{{0,40}})?\)?\s*(?:===|!==)"
_PARSE_URL_SCHEME_CMP_RE = r"{var}\s*\[\s*['\"]scheme['\"]\s*\](?:\s*\?\?[^)=!\n]{{0,40}})?\)?\s*(?:===|!==)"
_EARLY_EXIT_KW_RE = re.compile(r"\b(?:return|abort|throw)\b")


def _parse_url_origin_checked(arg: str, body_c: str, before_pos: int) -> bool:
    v = arg.strip()
    if not re.fullmatch(r"\$\w+", v):
        return False
    before = body_c[max(0, before_pos - 1200):before_pos]
    matches = list(re.finditer(rf"(\$\w+)\s*=\s*parse_url\s*\(\s*{re.escape(v)}\s*\)", before))
    if not matches:
        return False
    tail = before[matches[-1].end():]
    pvar = re.escape(matches[-1].group(1))
    return bool(
        re.search(_PARSE_URL_HOST_CMP_RE.format(var=pvar), tail)
        and re.search(_PARSE_URL_SCHEME_CMP_RE.format(var=pvar), tail)
        and _EARLY_EXIT_KW_RE.search(tail)
    )


def _is_vetted_local_target(expr: str, assigned: Dict[str, List[str]]) -> bool:
    e = expr.strip()
    if not e:
        return False
    if not e.startswith(("'", '"')) and LOCAL_TARGET.match(e):
        return True
    if re.fullmatch(r"\$\w+", e):
        rhss = assigned.get(e)
        if not rhss:
            return False
        return all(not r.lstrip().startswith(("'", '"')) and LOCAL_TARGET.match(r.lstrip()) for r in rhss)
    return False
_UNSAFE_UPLOAD_META_RE = re.compile(r"(?i)getClientOriginal(?:Name|Extension|MimeType)")
_BLADE_PHP_BLK_RE = re.compile(r"(?is)@php\b([\s\S]*?)@endphp")
_BLADE_ASSIGN_RE = re.compile(r"(\$\w+)\s*=\s*([^;\n]+);")
_BLADE_STATIC_STR_RE = re.compile(r"""^\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\$])*")\s*$""")
_BLADE_STATIC_TERN_RE = re.compile(r"""^[^?;]+\?\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\$])*")\s*:\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\$])*")\s*$""")


_PHP_SAFE_SAN_CALL_RE = re.compile(
    r"(?i)\b(?:basename|str_slug|Str::slug|intval|floatval|abs|md5|sha1|hash|ctype_alnum|ctype_digit|urlencode|rawurlencode)\s*\("
)
_PHP_IN_ARRAY_RE = re.compile(
    r"\bin_array\s*\(\s*(\$\w+)\s*,\s*(?:\[|\$(?:[a-z_]*?(?:allow|valid|safe|white|ext|type|perm|list)\w*)\b)",
    re.I,
)
_PHP_SERVER_BUILDER_RE = re.compile(
    r"\$(?!request\b|this\b|_)\w+\s*->\s*(?:build|export|render|generate|create|compile|write|save)\w*\s*\(",
    re.I,
)
_PHP_FINDBY_PATH_RE = re.compile(r"\b[A-Z]\w*\s*::\s*findBy\w*\s*\(")
_PHP_UPLOADED_INSTANCE_RE = r"%s\s+instanceof\s+\\?UploadedFile\b"


def _strip_php_sanitizers(rhs: str) -> str:
    """Return `rhs` with balanced calls to value-safe PHP sanitizers blanked out."""
    out: Optional[List[str]] = None
    for m in _PHP_SAFE_SAN_CALL_RE.finditer(rhs):
        close = match_close(rhs, m.end() - 1)
        if close < 0:
            continue
        if out is None:
            out = list(rhs)
        for i in range(m.start(), close + 1):
            out[i] = " "
    return "".join(out) if out is not None else rhs


def _php_in_array_cleaned(body_c: str) -> Set[str]:
    """Return PHP variables allowlisted via `in_array($v, [...])` or `in_array($v, $allowed...)`."""
    return {m.group(1) for m in _PHP_IN_ARRAY_RE.finditer(body_c)}


def _is_non_taint_php_follower_arg(expr: str, assigned: Dict[str, List[str]]) -> bool:
    if _is_vetted_local_target(expr, assigned):
        return True
    e = expr.strip()
    if not re.fullmatch(r"\$\w+", e):
        return False
    rhss = assigned.get(e)
    if not rhss:
        return False
    return all(_PHP_SERVER_BUILDER_RE.match(r.lstrip()) for r in rhss)


def _is_find_by_path(arg: str, live: Set[str], assigned: Dict[str, List[str]]) -> bool:
    vars_in_arg = [v for v in re.findall(r"\$\w+", arg) if v in live]
    if not vars_in_arg:
        return False
    for v in vars_in_arg:
        rhss = assigned.get(v)
        if not rhss:
            return False
        for r in rhss:
            if not re.match(r"base_path\s*\(", r.lstrip()):
                return False
            # Ensure every interpolated variable in base_path(...) came from a Class::findBy*(...) lookup
            for ref in re.findall(r"\$\w+", r):
                ref_rhss = assigned.get(ref)
                if not ref_rhss or not all(_PHP_FINDBY_PATH_RE.search(rr) for rr in ref_rhss):
                    return False
    return True


def _is_uploaded_temp_file(body_c: str, body_b: str, m: re.Match, arg: str, live: Set[str], assigned: Dict[str, List[str]]) -> bool:
    if not re.match(r"\s*(?:file_get_contents|fopen|copy)\s*\(", body_b[m.start():m.end()]):
        return False
    if _UNSAFE_UPLOAD_META_RE.search(arg):
        return False
    vars_in_arg = [v for v in re.findall(r"\$\w+", arg) if v in live]
    if not vars_in_arg:
        return False
    before = body_c[:m.start()]
    for v in vars_in_arg:
        rhss = assigned.get(v)
        if rhss and all(_UPLOADED_FILE_RHS_RE.match(rhs.lstrip()) for rhs in rhss):
            continue
        if re.search(_PHP_UPLOADED_INSTANCE_RE % re.escape(v), before):
            continue
        return False
    return True


def _blade_static_vars(text: str) -> Set[str]:
    seen: Dict[str, bool] = {}
    for blk in _BLADE_PHP_BLK_RE.finditer(text):
        for am in _BLADE_ASSIGN_RE.finditer(blk.group(1)):
            var, rhs = am.group(1), am.group(2).strip()
            is_static = bool(_BLADE_STATIC_STR_RE.match(rhs) or _BLADE_STATIC_TERN_RE.match(rhs))
            seen[var] = seen.get(var, True) and is_static
    return {k for k, v in seen.items() if v}


def _is_non_html_echo(body_c: str, arg: str) -> bool:
    return bool(_NON_HTML_CT_RE.search(body_c) and not re.search(r"<[a-z][a-z0-9]*[\s>]", arg, re.I))


def _names(text: str) -> Set[str]:
    return set(re.findall(r"\$\w+", text))


_VAR = re.compile(r"\$\w+")


def _mentions(text: str, names: Set[str]) -> bool:
    """`text` uses one of `names`. A `$var` name matches only as a whole `$var` token of the text (`$var\\b`), so
    those are a set lookup; anything else is searched for as before."""
    if not names:
        return False
    if not names.isdisjoint(_VAR.findall(text)):
        return True
    return any(re.search(re.escape(nm) + r"\b", text) for nm in names if not _VAR.fullmatch(nm))


class _Sources:
    """SOURCE, or a call to one of the project's request-reading helpers (`name(` not after `$ > : \\` or a word
    character). The helper part is a name lookup per call in the text, not one alternative per helper at every offset."""

    def __init__(self, names: Set[str]) -> None:
        self.names = names

    def search(self, text: str) -> bool:
        return bool(SOURCE.search(text)) or any(n in self.names for n in GLOBAL_CALL.findall(text))


def _is_secret_webhook(path: str, args: List[str]) -> bool:
    return bool(args and "webhook" in path.lower() and re.search(r"\b(?:config|env|getenv)\s*\(", args[0]))


def _laravel_route_auth(mw_auth: bool, ctrl_auth: bool, path: str, args: List[str]) -> bool:
    return mw_auth or ctrl_auth or _is_secret_webhook(path, args)


class PhpScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        self.files: List[SourceFile] = []
        self.funcs: Dict[str, List[Tuple[SourceFile, int, int, int, int]]] = {}  # name -> (sf, start, (, ), end)
        self.classes: Dict[str, Tuple[SourceFile, int, int]] = {}  # name -> (sf, start, end)
        self.routes: List[Route] = []
        self.handlers: Dict[Tuple[str, int], Set[str]] = {}  # handler -> route params
        self.access: List[Tuple[str, bool]] = []  # Symfony access_control: (path regex, requires a user)
        self.mw_groups: Dict[str, str] = {}  # Laravel middleware group -> its members (Kernel.php, bootstrap/app.php)
        self.follower = Follower(php_params)  # cross-function taint
        self.depth: int = 0
        self.via: Optional[str] = None  # while a followed call is checked: how deep, and the call it came through
        self.reported: Set[Tuple[str, int, str, bool]] = set()
        self.included: Dict[str, Tuple[str, str]] = {}  # route file -> (prefix, middleware) of the group that requires it
        self.safe_methods: Set[str] = set()  # PHP methods/functions that escape or render fixed views before returning HTML
        self._safe_methods_indexed: bool = False
        self._top_taints: Dict[str, Set[str]] = {}  # file -> variables it assigns from request data (_top_taint)
        self.src: _Sources = _Sources(set())  # SOURCE plus the project's own request-reading helpers (_source_helpers)

    def add(self, sf: SourceFile, off: int, rule: str, msg: str, sev: str = "") -> None:
        line = sf.line_at(off)
        if self.via is not None:
            if not msg.startswith("Request data"):
                return  # a followed call only adds what the request data reaches; the rest is reported once already
            msg += via_note(self.via)
        key = (sf.rel, line, rule, self.via is not None)  # a followed finding replaces the plain one (scanner.finalize)
        if key in self.reported:
            return
        self.reported.add(key)
        self.emit(Finding(rule, sf.rel, line, msg, sev, sf.line(line).strip()[:200]))

    def run(self) -> List[Route]:
        self.files = [f for f in self.p.files if is_php(f) and not f.is_test and not re.search(r"(?:^|/)vendor/", f.rel)]
        if not self.files and not any(f.rel.endswith(".blade.php") for f in self.p.files):
            return []
        self._security_yaml()
        for sf in self.files:
            GUARD.run(sf.rel, "PHP lexing", self._load, sf)
        GUARD.run("<project>", "PHP request helpers", self._source_helpers)
        for sf in self.files:
            GUARD.run(sf.rel, "Laravel middleware groups", self._middleware_groups, sf)
        for sf in self.files:
            if "->group(" in (sf.text or "") or "Route::group" in (sf.text or ""):
                GUARD.run(sf.rel, "Laravel route includes", self._includes, sf)
        for sf in self.files:
            GUARD.run(sf.rel, "PHP routes", self._routes, sf)
        for sf in self.files:
            GUARD.run(sf.rel, "PHP checks", self._checks, sf)
        GUARD.run("<project>", "PHP calls", self.follower.follow, self._follow)
        for sf in self.files:
            GUARD.run(sf.rel, "PHP inline scripts", self._dom_xss, sf)
        for sf in self.p.files:
            if sf.rel.endswith(".blade.php") and sf.text and not sf.is_test:
                GUARD.run(sf.rel, "Blade output", self._blade, sf)
        return self.routes

    # ------------------------------------------------------------------ index
    def _load(self, sf: SourceFile) -> None:
        v = php_views(sf.text or "")
        sf.cache["php_views"] = v
        bare = v.bare
        for m in finditer(FN_DECL, bare):
            po = m.end() - 1
            pc = match_close(bare, po)
            if pc < 0:
                continue
            brace = bare.find("{", pc)
            semi = bare.find(";", pc)
            if brace < 0 or (0 <= semi < brace):
                continue  # abstract or interface method
            end = match_close(bare, brace)
            if end > 0:
                self.funcs.setdefault(m.group(1), []).append((sf, m.start(), po, pc, end + 1))
                self.follower.define(m.group(1), Fn(sf, m.start(), v.code[po + 1:pc], (pc, end + 1)))
        for m in finditer(CLASS_DECL, bare):
            end = match_close(bare, m.end() - 1)
            if end > 0:
                self.classes.setdefault(m.group(1), (sf, m.start(), end + 1))

    def _source_helpers(self) -> None:
        """Project functions that return request data are sources too: `function post($k) { return Filter::getValue($k,
        'post'); }` over a class whose methods read `$_POST`. A function counts when it returns something that is not a
        sanitizer, a cast or a yes/no test, and its body reads a source or calls another such helper (to a fixpoint).
        Methods are followed only through `self::`, `static::` or their own class name; only global functions become
        sources at call sites (a method named `get` must not make every `Arr::get(` request data)."""
        # Each candidate's calls are read once: global `name(` calls and `qualifier::name(` calls. A round of the
        # fixpoint is then a set lookup per call instead of one regex per known helper over every body.
        by_file: Dict[int, List[Tuple[str, int, int]]] = {}
        for c, (cf, ca, cb) in self.classes.items():
            by_file.setdefault(id(cf), []).append((c, ca, cb))
        cands: List[Tuple[str, Optional[str], bool, Set[str], Set[Tuple[str, str]]]] = []
        for name, lst in self.funcs.items():
            for f, a, _po, pc, b in lst:
                v = f.cache.get("php_views")
                if v is None or name.startswith("__"):
                    continue
                cls = next((c for c, ca, cb in by_file.get(id(f), ()) if ca < a < cb), None)
                code, bare = v.code[pc:b], v.bare[pc:b]
                rets = [code[m.end():bare.find(";", m.end())] for m in finditer(r"\breturn\b", bare) if bare.find(";", m.end()) > 0]
                rets = [r for r in rets if r.strip() and not _clean(r) and not SANITIZED.match(r)
                        and not re.match(r"\s*(?:!|\(\s*(?:bool|int|float)\s*\)|(?:isset|empty|is_\w+|in_array|array_key_exists|count|strlen)\s*\(|(?:true|false|null)\b)", r, re.I)]
                if not rets:
                    continue  # returns nothing that could be request data: never a helper, whatever it calls
                cands.append((name, cls, bool(SOURCE.search(code)), set(GLOBAL_CALL.findall(bare)), set(STATIC_CALL.findall(bare))))
        found: Set[Tuple[str, Optional[str]]] = set()
        for _ in range(4):
            known = set(found)  # helpers found in earlier rounds; a round does not see its own finds
            grew = False
            for name, cls, reads, gcalls, scalls in cands:
                if (name, cls) in found:
                    continue
                if reads or any((n, None) in known for n in gcalls) or \
                        any((n, c) in known for q, n in scalls for c in self._qualified(q, n, known)):
                    found.add((name, cls))
                    grew = True
            if not grew:
                break
        self.src = _Sources({n for n, c in found if c is None})

    @staticmethod
    def _qualified(q: str, n: str, known: Set[Tuple[str, Optional[str]]]) -> List[Optional[str]]:
        """The classes a `q::n(` call can name: its own class `q`, or any class with a known `n` for self/static."""
        return [c for nn, c in known if nn == n and c is not None] if q in ("self", "static") else [q]

    def _method(self, cls: str, name: str) -> Optional[Tuple[SourceFile, int, int, int, int]]:
        c = self.classes.get(cls.rsplit("\\", 1)[-1])
        if c is None:
            return None
        sf, a, b = c
        return next((f for f in self.funcs.get(name, []) if f[0] is sf and a <= f[1] < b), None)

    def _class_of(self, sf: SourceFile, at: int) -> Optional[Tuple[str, int, int]]:
        best = None
        for name, (f, a, b) in self.classes.items():
            if f is sf and a <= at < b and (best is None or a > best[1]):
                best = (name, a, b)
        return best

    def _class_auth(self, cls: str, method: str) -> bool:
        """Controller middleware: `$this->middleware('auth')` in the constructor (minus ->except([...]) / outside
        ->only([...])), Laravel 11 `public static function middleware()`, or `#[IsGranted]` / `#[Middleware]` on the class."""
        c = self.classes.get(cls.rsplit("\\", 1)[-1])
        if c is None:
            return False
        sf, a, b = c
        code = sf.cache["php_views"].code
        head = code[max(0, a - 400):a]
        attrs = re.search(r"(?:#\[[^\]]{0,300}\]\s*)+(?:final\s+|abstract\s+|readonly\s+)*\Z", head)
        if attrs and (re.search(r"#\[\s*IsGranted", attrs.group(0)) or AUTH_MW.search(" ".join(_strings(attrs.group(0))))):
            return True
        body = code[a:b]
        for m in re.finditer(r"\$this\s*->\s*middleware\s*\(([^;]{0,400});", body):
            args = m.group(1)
            first = args.split(")", 1)[0]
            if not any(AUTH_MW.search(s) for s in _strings(first)):
                continue
            only = re.search(r"->\s*only\s*\(([^)]*)\)", args)
            except_ = re.search(r"->\s*except\s*\(([^)]*)\)", args)
            if only and method not in _strings(only.group(1)):
                continue
            if except_ and method in _strings(except_.group(1)):
                continue
            return True
        mw = re.search(r"\bstatic\s+function\s+middleware\s*\([^)]*\)[^{]*\{([^}]{0,1500})\}", body)
        if mw:
            for item in re.finditer(r"new\s+Middleware\s*\(([^)]*)\)|(['\"][^'\"]+['\"])", mw.group(1)):
                text = item.group(1) or item.group(2)
                names = _strings(text)
                if not names or not AUTH_MW.search(names[0]):
                    continue
                only = re.search(r"only\s*:\s*\[([^\]]*)\]", text)
                except_ = re.search(r"except\s*:\s*\[([^\]]*)\]", text)
                if (only and method not in _strings(only.group(1))) or (except_ and method in _strings(except_.group(1))):
                    continue
                return True
        return False

    # ------------------------------------------------------------------ Symfony security.yaml
    def _security_yaml(self) -> None:
        for f in self.p.files:
            if not re.search(r"(?:^|/)security\.ya?ml$", f.rel) or not f.text:
                continue
            for m in re.finditer(r"\{\s*path\s*:\s*['\"]?([^,'\"}]+)['\"]?\s*,\s*([^}]*)\}", f.text):
                rest = m.group(2)
                roles = re.search(r"roles\s*:\s*\[?([^\]}]*)", rest)
                needs = bool(roles) and not re.search(r"PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY", roles.group(1) if roles else "")
                self.access.append((m.group(1).strip(), needs))

    def _access_protects(self, path: str) -> bool:
        for rx, needs in self.access:  # the first matching rule wins, as in Symfony
            try:
                if re.search(rx, path):
                    return needs
            except re.error:
                continue
        return False

    # ------------------------------------------------------------------ routes
    def _routes(self, sf: SourceFile) -> None:
        v = sf.cache["php_views"]
        code, bare = v.code, v.bare
        if "Route" in code:
            self._laravel(sf, code, bare)
        if re.search(r"#\[\s*(?:\\?[\w\\]*\\)?Route\s*\(", code) or "@Route" in (sf.text or ""):
            self._symfony(sf, code, bare)

    def _middleware_groups(self, sf: SourceFile) -> None:
        """`protected $middlewareGroups = ['api' => [...]]` (Kernel.php) and `$middleware->group('api', [...])`,
        `$middleware->api(append: [...])` (bootstrap/app.php, Laravel 11)."""
        code = sf.cache["php_views"].code
        if "middleware" not in code.lower():
            return
        m = re.search(r"\$middlewareGroups\s*=\s*\[", code)
        if m:
            for g in re.finditer(r"['\"](\w+)['\"]\s*=>\s*\[([^\]]*)\]", code[m.end():m.end() + 6000]):
                self.mw_groups[g.group(1)] = self.mw_groups.get(g.group(1), "") + " " + g.group(2)
        for g in re.finditer(r"\$middleware\s*->\s*group\s*\(\s*['\"](\w+)['\"]\s*,\s*\[([^\]]*)\]", code):
            self.mw_groups[g.group(1)] = self.mw_groups.get(g.group(1), "") + " " + g.group(2)
        for g in re.finditer(r"\$middleware\s*->\s*(web|api)\s*\(([^;]*)\)\s*;", code):
            self.mw_groups[g.group(1)] = self.mw_groups.get(g.group(1), "") + " " + g.group(2)

    def _mw_auth(self, text: str) -> bool:
        """Middleware names or classes that require a signed-in user, with group names expanded."""
        names = _strings(text) + re.findall(r"([\w\\]+)\s*::\s*class", text)
        for _ in range(2):
            names += [x for n in names if n in self.mw_groups for x in _strings(self.mw_groups[n])
                      + re.findall(r"([\w\\]+)\s*::\s*class", self.mw_groups[n]) if x not in names]
        return any(LARAVEL_AUTH.search(n.rsplit("\\", 1)[-1]) for n in names)

    def _includes(self, sf: SourceFile) -> None:
        """Route files required inside a group (`Route::middleware('web')->group(function () { require
        base_path('routes/web/hardware.php'); })`) take that group's prefix and middleware."""
        v = sf.cache["php_views"]
        code, bare = v.code, v.bare
        for a, b, prefix, mw in self._groups(code, bare):
            for m in INCLUDE.finditer(code, a, b):
                path = m.group(1).lstrip("/")
                if m.group(0).find("__DIR__") >= 0:
                    path = "/".join(sf.rel.split("/")[:-1] + [path])
                parts: List[str] = []
                for seg in path.split("/"):
                    if seg == "..":
                        parts = parts[:-1]
                    elif seg not in ("", "."):
                        parts.append(seg)
                self.included["/".join(parts)] = (prefix, mw)

    def _groups(self, code: str, bare: str) -> List[Tuple[int, int, str, str]]:
        """(start, end, prefix, middleware text) of every `Route::...->group(function () {...})` closure."""
        out = []
        for m in finditer(GROUP, bare):
            close = match_close(bare, m.end() - 1)
            if close < 0:
                continue
            stmt = max(bare.rfind(";", 0, m.start()), bare.rfind("{", 0, m.start()), bare.rfind("}", 0, m.start())) + 1
            brace = bare.find("{", m.end(), close)
            if brace < 0:
                continue
            head = code[stmt:brace]
            prefix = ""
            pm = re.search(r"(?:->|::)\s*prefix\s*\(\s*['\"]([^'\"]*)['\"]|['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", head)
            if pm:
                prefix = pm.group(1) if pm.group(1) is not None else pm.group(2)
            mws = re.findall(r"(?:->|::)\s*middleware\s*\(([^;]*?)\)\s*(?:->|$)|['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", head)
            end = match_close(bare, brace)
            out.append((brace, end if end > 0 else close, prefix, " ".join(a or b for a, b in mws)))
        return out

    def _laravel(self, sf: SourceFile, code: str, bare: str) -> None:
        groups = self._groups(code, bare)
        # Laravel maps routes/api.php under /api with the `api` middleware group and routes/web.php with `web`;
        # a file required inside a group (RouteServiceProvider) takes that group's prefix and middleware
        if sf.rel in self.included:
            base, base_mw = self.included[sf.rel]
        elif re.search(r"(?:^|/)routes/api\.php$", sf.rel):
            base, base_mw = "/api", "'api'"
        else:
            base, base_mw = "", "'web'" if re.search(r"(?:^|/)routes/web\.php$", sf.rel) else ""

        def scope(at: int) -> Tuple[str, str]:
            prefix, mw = base, base_mw
            for a, b, p, gm in sorted(groups):
                if a < at < b:
                    prefix, mw = _join(prefix, p) if p else prefix, mw + " " + gm
            return prefix, mw

        for m in finditer(ROUTE_CALL, bare):
            stmt = max(bare.rfind(";", 0, m.start()), bare.rfind("{", 0, m.start()), bare.rfind("}", 0, m.start())) + 1
            if not re.match(r"\s*Route\s*::", code[stmt:m.start() + 8]):
                continue  # `$client->get('/x')`, not a route
            close = match_close(bare, m.end() - 1)
            if close < 0:
                continue
            args = _split_top(code[m.end():close])
            verb = m.group(1)
            if verb == "match":
                if len(args) < 2:
                    continue
                verbs = [s.upper() for s in _strings(args[0])] or ["ALL"]
                args = args[1:]
            else:
                verbs = ["ALL" if verb == "any" else verb.upper()]
            paths = _strings(args[0]) if args else []
            if not paths:
                continue
            end = bare.find(";", close)
            tail = code[close:end if end > 0 else close + 400]
            head = code[stmt:m.start()]
            prefix, scoped = scope(m.start())
            mw = scoped + " " + " ".join(re.findall(r"middleware\s*\(([^)]*)\)", head + tail))
            fn, ctrl_auth = self._laravel_handler(sf, code, bare, args[1:] if len(args) > 1 else [], m.end(), close)
            path = _join(prefix, paths[0])
            self._route(sf, m.start(), path, verbs, fn, "laravel", mw,
                        _laravel_route_auth(self._mw_auth(mw), ctrl_auth, path, args))
        for m in finditer(RESOURCE, bare):
            close = match_close(bare, m.end() - 1)
            if close < 0:
                continue
            args = _split_top(code[m.end():close])
            names = _strings(args[0]) if args else []
            ctrl = re.search(r"([\w\\]+)\s*::\s*class|['\"]([\w\\]+)['\"]", args[1]) if len(args) > 1 else None
            if not names or not ctrl:
                continue
            cls = (ctrl.group(1) or ctrl.group(2)).rsplit("\\", 1)[-1]
            end = bare.find(";", close)
            tail = code[close:end if end > 0 else close + 400]
            only = re.search(r"->\s*only\s*\(([^)]*)\)", tail)
            except_ = re.search(r"->\s*except\s*\(([^)]*)\)", tail)
            options = " ".join(args[2:])  # Route::resource('hardware', X::class, ['middleware' => ['auth']])
            mw = " ".join(re.findall(r"middleware\s*\(([^)]*)\)", tail)) + " " + \
                " ".join(re.findall(r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", options))
            segs = names[0].split(".")
            path = ""
            for i, s in enumerate(segs):
                path = _join(path, s)
                if i < len(segs) - 1:
                    path = _join(path, "{" + _singular(s) + "}")
            item = _join(path, "{" + _singular(segs[-1]) + "}")
            actions = [("index", "GET", path), ("store", "POST", path), ("show", "GET", item), ("update", "PUT", item),
                       ("update", "PATCH", item), ("destroy", "DELETE", item)]
            if m.group(1) == "resource":
                actions += [("create", "GET", _join(path, "create")), ("edit", "GET", _join(item, "edit"))]
            prefix, scoped = scope(m.start())
            mw = scoped + " " + mw
            for action, verb, p in actions:
                if (only and action not in _strings(only.group(1))) or (except_ and action in _strings(except_.group(1))):
                    continue
                fn = self._method(cls, action)
                if fn is None:
                    continue
                self._route(sf, m.start(), _join(prefix, p), [verb], fn, "laravel", mw,
                            self._mw_auth(mw) or self._class_auth(cls, action))

    def _laravel_handler(self, sf: SourceFile, code: str, bare: str, rest: List[str], start: int, close: int):
        """The handler of a route: `[UserController::class, 'store']`, `'UserController@store'`, an invokable
        `UserController::class`, or an inline closure (returned as a span of this file)."""
        text = ", ".join(rest)
        m = re.search(r"\[\s*([\w\\]+)\s*::\s*class\s*,\s*['\"](\w+)['\"]\s*\]", text) or \
            re.search(r"['\"]([\w\\]+)@(\w+)['\"]", text)
        if m:
            return self._method(m.group(1), m.group(2)), self._class_auth(m.group(1), m.group(2))
        m = re.search(r"^\s*([\w\\]+)\s*::\s*class\s*$", text)
        if m:
            return self._method(m.group(1), "__invoke"), self._class_auth(m.group(1), "__invoke")
        fm = re.search(r"\b(?:function|fn)\s*\(", bare[start:close])
        if fm:
            po = start + fm.end() - 1
            pc = match_close(bare, po)
            if pc > 0:
                brace = bare.find("{", pc, close)
                arrow = bare.find("=>", pc, close)
                if brace >= 0 and (arrow < 0 or brace < arrow):
                    end = match_close(bare, brace)
                    return (sf, start + fm.start(), po, pc, (end + 1) if end > 0 else close), False
                return (sf, start + fm.start(), po, pc, close), False
        return None, False

    def _symfony(self, sf: SourceFile, code: str, bare: str) -> None:
        raw = sf.text or ""
        hits: List[Tuple[int, str]] = []  # (offset, argument text) of each route attribute or annotation
        for m in finditer(SYMFONY_ATTR, bare):
            close = match_close(bare, m.end() - 1)
            if close > 0:
                hits.append((m.start(), code[m.end():close]))
        for a, b in sf.cache["php_views"].comments:
            for m in SYMFONY_ANNOTATION.finditer(raw, a, b):
                close = raw.find(")", m.end(), b)
                if close > 0:
                    hits.append((m.start(), raw[m.end():close].replace("{", "[").replace("}", "]").replace("=", ":")))
        for at, args in sorted(hits):
            pm = re.search(r"(?:^|,)\s*(?:path\s*:\s*)?(['\"])([^'\"]*)\1", args)
            if not pm:
                continue
            path = pm.group(2)
            mm = re.search(r"methods\s*:\s*\[([^\]]*)\]|methods\s*:\s*(['\"][A-Z|]+['\"])", args)
            verbs = [x.upper() for s in _strings((mm.group(1) or mm.group(2)) if mm else "") for x in s.split("|")] or ["ALL"]
            fm = FN_DECL.search(bare, at)
            cls = self._class_of(sf, at)
            if cls is None:
                continue  # a class-level prefix: applied below
            name, ca, cb = cls
            if not fm or fm.start() > cb:
                continue
            fn = next((f for f in self.funcs.get(fm.group(1), []) if f[0] is sf and f[1] == fm.start()), None)
            if fn is None:
                continue
            prefix = ""
            for pat, pargs in hits:
                if pat < ca and code[pat:ca].count("function") == 0 and not code[pat:ca].strip().count(";"):
                    pp = re.search(r"(?:^|,)\s*(?:path\s*:\s*)?(['\"])([^'\"]*)\1", pargs)
                    prefix = pp.group(2) if pp else prefix
            full = _join(prefix, path)
            # every attribute and docblock above the method (`#[IsGranted('delete', 'activity')]` may come before the
            # route) and above the class (`#[IsGranted('plugins')] final class ...`)
            above = max(bare.rfind(";", ca, at), bare.rfind("}", ca, at), bare.find("{", ca) if bare.find("{", ca) < at else -1) + 1
            attrs = raw[above:fm.start()] + "\n" + raw[max(0, ca - 600):ca].rsplit(";", 1)[-1]
            auth = self._class_auth(name, fm.group(1)) or bool(re.search(r"#\[\s*IsGranted|@IsGranted|@Security\s*\(", attrs)) \
                or self._access_protects(full)
            self._route(sf, at, full, verbs, fn, "symfony", attrs, auth)

    def _route(self, sf: SourceFile, off: int, path: str, verbs: List[str], fn, framework: str, attrs: str,
               auth: bool) -> None:
        if fn is None:
            return
        fsf, a, po, pc, b = fn
        code = fsf.cache["php_views"].code
        body = attrs + "\n" + code[a:b]
        # checks every action of the controller makes: `$this->middleware(function (...) { $this->checkPermission(...) })`
        # in the constructor, or Laravel 11's `public static function middleware()`
        cls = self._class_of(fsf, a)
        if cls is not None:
            body = f"// controller: {cls[0]}\n" + body
            for name in ("__construct", "middleware"):
                for f, ca, _po, _pc, cb in self.funcs.get(name, []):
                    if f is fsf and cls[1] <= ca < cls[2] and "middleware" in code[ca:cb].lower():
                        body += "\n" + code[ca:cb]
        has_auth = auth or bool(PHP_AUTH.search(code[pc:b])) or bool(H.AUTH_EVIDENCE.search(code[pc:b])) \
            or H.CUSTOM.is_auth(body)
        route_params = set(re.findall(r"\{(\w+)\??\}", path))
        self.handlers.setdefault((fsf.rel, a), set()).update(route_params)
        self.routes.append(Route(sf.rel, sf.line_at(off), path, verbs, body, framework, "php", has_auth=has_auth,
                                 calls_llm=bool(H.LLM_HOSTS.search(body) or re.search(r"\bOpenAI\s*::\s*chat\s*\(|->\s*chat\s*\(\s*\)\s*->\s*create\s*\(", body)),
                                 reads_body=bool(re.search(r"\$request\s*->\s*(?:input|all|json|post|validated|getContent|request\s*->)", body)),
                                 params=sorted(route_params)))

    # ------------------------------------------------------------------ data flow
    def _checks(self, sf: SourceFile) -> None:
        v = sf.cache["php_views"]
        code, bare = v.code, v.bare
        spans = []
        for lst in self.funcs.values():
            for f, a, po, pc, b in lst:
                if f is not sf:
                    continue
                GUARD.tick()
                params = code[po + 1:pc]
                tainted: Set[str] = set()
                for p in self.handlers.get((sf.rel, a), set()):
                    if re.search(r"\$" + re.escape(p) + r"\b", params) and not re.search(r"\b(?:int|float|bool)\s+\$" + re.escape(p) + r"\b", params) \
                            and not re.search(r"\b[A-Z]\w*\s+\$" + re.escape(p) + r"\b", params.replace("string ", "")):
                        tainted.add("$" + p)
                # a Symfony form DataTransformer gets the submitted field value in reverseTransform($value)
                if "DataTransformerInterface" in code and re.search(r"\bfunction\s+reverseTransform\s*$", code[a:po]):
                    tainted.update(re.findall(r"(?<![\w$])(\$\w+)", params)[:1])
                self._function(sf, code, bare, pc, b, tainted)
                spans.append((a, b))
        # top-level code of a plain PHP page (DVWA's vulnerabilities/*/source/low.php) is one more "function"
        top_c, top_b = list(code), list(bare)
        for a, b in spans:
            for k in range(a, b):
                if top_c[k] != "\n":
                    top_c[k] = " "
                    top_b[k] = " "
        tc, tb = "".join(top_c), "".join(top_b)
        seeded = self._included_top_taint(sf, tb)
        if seeded or self.src.search(tc):
            self._function(sf, tc, tb, 0, len(tc), set(seeded) if self.src.search(tc) else set(), include_only=seeded if not self.src.search(tc) else set())
        elif re.search(r"\b(?:setcookie|md5|sha1)\s*\(", tb):
            self._weak_crypto_and_cookies(sf, tc, tb, 0)
        self._plain_login_throttle(sf, code)
        self._stored_xss(sf, code)
        self._plain_csrf(sf, code)

    # a write to anything but a log/audit table (recording an access is not a change an attacker wants)
    _WRITE_SQL = re.compile(r"(?i)['\"][^'\"\n]*\b(?:UPDATE\s+`?(?!\w*(?:log|audit)\b)\w+`?\s+SET|(?:INSERT\s+INTO|DELETE\s+FROM)\s+`?(?!\w*(?:log|audit)\b)\w)")
    _CSRF_GUARD = re.compile(r"(?i)token|csrf|nonce|check_admin_referer|HTTP_REFERER|HTTP_ORIGIN")

    def _plain_csrf(self, sf: SourceFile, code: str) -> None:
        """A plain PHP page (no class or namespace) that writes to the database from request parameters inside a
        signed-in session, with no CSRF token, nonce or origin check (DVWA csrf/source/low.php)."""
        m = re.search(r"\$_(?:GET|POST|REQUEST)\s*\[", code)
        if not m or re.search(r"(?m)^\s*(?:namespace|(?:abstract\s+|final\s+)?class)\s", code):
            return
        if self._WRITE_SQL.search(code) and re.search(r"(?i)current_?user|\$_SESSION|session_start", code) \
                and not self._CSRF_GUARD.search(code):
            self.add(sf, m.start(), "AUTH012", "This page changes data from request parameters with no CSRF token, so "
                     "another website can make a signed-in visitor's browser submit it.", "medium")

    _ROW_LOOP = re.compile(r"\bwhile\s*\(\s*\$(\w+)\s*=\s*(?:mysqli?_fetch_\w+|pg_fetch_\w+|\$\w+\s*->\s*fetch\w*)\s*\(")

    def _stored_xss(self, sf: SourceFile, code: str) -> None:
        """Rows read from the database written into an HTML string unescaped (DVWA's guestbook: stored XSS)."""
        for lm in finditer(self._ROW_LOOP, code):
            row = re.escape(lm.group(1))
            body = code[lm.end():lm.end() + 3000]
            raw = {m.group(1) for m in re.finditer(r"\$(\w+)\s*=\s*\$%s\s*\[[^\]]{1,40}\]\s*;" % row, body)}
            names = "|".join([r"\$%s\s*\[[^\]]{1,40}\]" % row] + [r"\$%s\b" % re.escape(n) for n in raw])
            # "<div>Name: {$name}" or '<td>' . $row['x']
            dq = r"(?:[^\"\\\n]|\\.)*"  # double-quoted text, \" escapes included
            sink = re.search(r"\"%s<\w%s\{?(?:%s)|['\"][^'\"\n]*<\w[^'\"\n]*['\"]\s*\.\s*(?:%s)" % (dq, dq, names, names), body)
            if not sink:
                continue
            end = body.find("\n", sink.end())
            line = body[body.rfind("\n", 0, sink.start()) + 1:end if end >= 0 else len(body)]
            if not re.search(r"(?i)htmlspecialchars|htmlentities|\besc_html|\be\s*\(", line):
                self.add(sf, lm.end() + sink.start(), "FE001", "A value read from the database is written into HTML without "
                         "escaping (stored XSS); wrap it in htmlspecialchars().", "high")
                return

    _PLAIN_LOGIN = re.compile(r"\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](?:pass(?:word|wd)?|pwd)['\"]\s*\]")
    _CHECKS_USER = re.compile(r"(?is)\bSELECT\b[^;]{0,200}\bFROM\s+`?users?`?\b[^;]{0,200}\bpassword\b|\bpassword_verify\s*\(")
    _THROTTLE = re.compile(r"(?i)\bsleep\s*\(|failed_login|lockout|account_locked|attempts?\b|throttl|rate.?limit|captcha")

    def _plain_login_throttle(self, sf: SourceFile, code: str) -> None:
        """A plain PHP login script (no framework route) that checks a password from the request with nothing
        slowing repeated guesses: no delay, lockout, attempt counter or CAPTCHA (DVWA brute/source/low.php)."""
        m = self._PLAIN_LOGIN.search(code)
        if m and self._CHECKS_USER.search(code) and not self._THROTTLE.search(code):
            self.add(sf, m.start(), "AUTH010", "This login script checks a password from the request with no delay, "
                     "lockout or attempt limit, so passwords can be guessed at full speed.", "medium")

    def _included_top_taint(self, sf: SourceFile, top_bare: str) -> Set[str]:
        """Propagate top-level variables tainted by superglobals in included sibling scripts
        (such as DVWA's `require_once .../source/{$file}.php` -> `include($file)`)."""
        if not re.search(r"\b(?:require|include)(?:_once)?\b", top_bare):
            return set()
        folder = sf.rel.rsplit("/", 1)[0] if "/" in sf.rel else ""
        if not folder:
            return set()
        tainted: Set[str] = set()
        prefix = folder + "/"
        for other in self.files:
            if other is not sf and other.rel.startswith(prefix):
                tainted |= self._top_taint(other)
        return tainted

    def _top_taint(self, other: SourceFile) -> Set[str]:
        """Variables `other` assigns from request data. Fixed once the request helpers are known, so a file is read
        once, not once for every script in its folder tree that includes something."""
        got = self._top_taints.get(other.rel)
        if got is None:
            got = set()
            ov = other.cache.get("php_views")
            if ov is not None and self.src.search(ov.code):
                for m in finditer(ASSIGN, ov.bare):
                    end = ov.bare.find(";", m.end())
                    rhs = ov.code[m.end():end if end > 0 else len(ov.code)]
                    if self.src.search(rhs) and not _clean(rhs):
                        got.add(m.group(1))
            self._top_taints[other.rel] = got  # stored only when complete: a step stopped on time keeps nothing
        return got

    _DOM_SOURCE = re.compile(r"\b(?:window\s*\.\s*)?location\s*\.\s*(?:href|search|hash|pathname)|document\s*\.\s*(?:URL|documentURI|referrer)\b")
    _DOM_SINK = re.compile(r"document\s*\.\s*(?:write|writeln)\s*\(|\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)")
    _DOM_SAFE = re.compile(r"(?i)\b(?:escapeHtml|DOMPurify|sanitize|encodeURI|encodeURIComponent|textContent)\b")

    def _dom_xss(self, sf: SourceFile) -> None:
        text = sf.text or ""
        if "<script" not in text.lower():
            return
        for m in re.finditer(r"(?is)<script\b[^>]*>([\s\S]{1,8000}?)</script>", text):
            blk = m.group(1)
            if not self._DOM_SOURCE.search(blk):
                continue
            for sm in finditer(self._DOM_SINK, blk):
                ln_start = blk.rfind("\n", 0, sm.start()) + 1
                ln_end = blk.find("\n", sm.end())
                line_text = blk[ln_start:len(blk) if ln_end < 0 else ln_end]
                if not self._DOM_SAFE.search(line_text):
                    self.add(sf, m.start(1) + sm.start(), "FE001",
                             "Client-side DOM sink in PHP script reads location/URL without escaping (DOM XSS).", "high")
                    break

    def _weak_crypto_and_cookies(self, sf: SourceFile, body_c: str, body_b: str, pc: int,
                                 assigned: Optional[Dict[str, List[str]]] = None) -> None:
        if assigned is None:
            assigned = {}
            for m in finditer(ASSIGN, body_b):
                end = body_b.find(";", m.end())
                assigned.setdefault(m.group(1), []).append(body_c[m.end():end if end > 0 else len(body_c)])
        for m in finditer(r"\b(?:md5|sha1)\s*\(", body_b):
            close = match_close(body_b, m.end() - 1)
            if close > m.end() and re.search(r"\$\w*(?:pass|pwd|passwd|password)\w*\b", body_c[m.end():close], re.I):
                self.add(sf, pc + m.start(), "BE014", "Password hashed with a fast hash (md5/sha1) instead of password_hash().")
        for m in finditer(r"\bsetcookie\s*\(", body_b):
            close = match_close(body_b, m.end() - 1)
            if close <= m.end():
                continue
            argv_c = _split_top(body_c[m.end():close])
            if len(argv_c) >= 2 and re.search(r"(?i)session|token|auth|sid|jwt|remember", argv_c[0]):
                val = argv_c[1].strip()
                rhss = assigned.get(val, []) if re.fullmatch(r"\$\w+", val) else [val]
                ctx_slice = body_c[:m.start()]
                has_strong = bool(re.search(r"\b(?:random_bytes|random_int|openssl_random_pseudo_bytes|bin2hex)\s*\(", ctx_slice))
                weak_gen = any(re.search(r"\b(?:rand|mt_rand|time|uniqid|lcg_value|md5|sha1)\s*\(", r) for r in rhss + [val])
                incr_id = bool(re.search(r"\$\w*(?:session|id|count|seq)\w*\s*(?:\[[^\]]*\])?\s*\+\+", ctx_slice, re.I))
                if not has_strong and (weak_gen or incr_id):
                    self.add(sf, pc + m.start(), "BE015",
                             "Session cookie value generated predictably (counter/time/rand/md5); use random_bytes().")

    def _follow(self, fn: Fn, seed: Set[str], depth: int, via: str) -> None:
        v = fn.sf.cache["php_views"]
        self.depth, self.via = depth, via
        try:
            self._function(fn.sf, v.code, v.bare, fn.body[0], fn.body[1], set(seed))
        finally:
            self.depth, self.via = 0, None

    def _propagate_php_taint(
        self, assigned: Dict[str, List[str]], tainted: Set[str], always_clean: Set[str], allowlisted: Set[str]
    ) -> None:
        for name, rhss in assigned.items():
            if name in always_clean or name in allowlisted:
                continue
            if any(self.src.search(_strip_php_sanitizers(r)) and not _clean(r) for r in rhss):
                tainted.add(name)
        for _ in range(4):
            grew = False
            live_prop = tainted - always_clean - allowlisted
            for name, rhss in assigned.items():
                if name in always_clean or name in allowlisted:
                    continue
                if name not in tainted and any(_mentions(_strip_php_sanitizers(r), live_prop) and not _clean(r) for r in rhss):
                    tainted.add(name)
                    grew = True
            if not grew:
                break

    def _collect_taint(
        self, body_c: str, body_b: str, tainted: Set[str]
    ) -> Tuple[Dict[str, List[str]], Set[str], Set[str]]:
        assigned: Dict[str, List[str]] = {}
        for m in finditer(ASSIGN, body_b):
            end = body_b.find(";", m.end())
            rhs = body_c[m.end():end if end > 0 else len(body_c)]
            assigned.setdefault(m.group(1), []).append(rhs)
        method_call = re.compile(r"->\s*\w+\s*\(")
        for m in finditer(r"\bforeach\s*\(", body_b):
            close = match_close(body_b, m.end() - 1)
            fm = re.fullmatch(r"\s*([\s\S]{1,300}?)\s+as\s+(?:\$\w+\s*=>\s*)?&?\s*(\$\w+)\s*", body_c[m.end():close]) if close > 0 else None
            if not fm:
                continue
            it = fm.group(1).strip()
            plain = self.src.search(it) or (re.fullmatch(r"\$\w+", it) and assigned.get(it)
                                            and not any(method_call.search(r) and not self.src.search(r) for r in assigned[it]))
            if plain:
                assigned.setdefault(fm.group(2), []).append(it)
        always_clean = {n for n, rhss in assigned.items() if rhss and all(_clean(r) for r in rhss)}
        allowlisted = _php_in_array_cleaned(body_c)
        self._propagate_php_taint(assigned, tainted, always_clean, allowlisted)
        cleaned = {n for n, rhss in assigned.items() if any(_clean(r) for r in rhss)}
        preg_cleaned = set(re.findall(r"\bpreg_match\s*\(\s*[^,;]{1,200},\s*(?:trim\s*\(\s*)?(\$\w+)\s*[,)]", body_c))
        shell_validated = _php_shell_validated(body_c, "")
        return assigned, cleaned | preg_cleaned | allowlisted, shell_validated

    def _check_early_html(self, sf: SourceFile, body_c: str, body_b: str, pc: int, live_early: Set[str]) -> None:
        if self.via is not None:
            return
        for m in finditer(ASSIGN, body_b):
            if m.group(1).lower() == "$page":
                end = body_b.find(";", m.end())
                rhs = body_c[m.end():end if end > 0 else m.end() + 300]
                if re.match(r"\$page\s*\[\s*['\"]body['\"]\s*\]", body_c[m.start():m.end()], re.I) and len(rhs) <= 300 \
                        and self.src.search(rhs) and not SANITIZERS.search(rhs):
                    self.add(sf, pc + m.start(), "FE001",
                             "Request data is written into the page body without escaping (XSS).", "high")
                continue
            if re.match(r"^\$(?:html|out(?:put)?|body|content|msg|markup)$", m.group(1), re.I) and "[" not in m.group(0):
                end = body_b.find(";", m.end())
                rhs = body_c[m.end():end if end > 0 else m.end() + 300]
                if len(rhs) <= 300 and re.search(r"<[a-z][a-z0-9]*[\s>]", rhs, re.I) \
                        and (_mentions(rhs, live_early) or self.src.search(rhs)) \
                        and not SANITIZERS.search(rhs) and not re.search(r"\b(?:Str::markdown|Markdown)\b", rhs, re.I):
                    self.add(sf, pc + m.start(), "FE001",
                             "Request data is interpolated into an HTML output buffer without escaping (XSS).", "high")

    def _check_fe001_echo(
        self, sf: SourceFile, body_c: str, body_b: str, pc: int, m: re.Match,
        what: str, sev: str, tainted: Set[str], cleaned: Set[str],
    ) -> None:
        end = body_b.find(";", m.end())
        arg = body_c[m.end():end if end > 0 else m.end() + 300]
        if _is_non_html_echo(body_c, arg):
            return
        if (_mentions(arg, tainted - cleaned) or self.src.search(arg)) and not SANITIZERS.search(arg):
            self.add(sf, pc + m.start(), "FE001", f"Request data is written into {what} without escaping (XSS).", sev)

    def _check_sink_match(
        self, sf: SourceFile, body_c: str, body_b: str, pc: int, m: re.Match,
        rule: str, what: str, sev: str, argi: int,
        tainted: Set[str], cleaned: Set[str], shell_validated: Set[str],
        assigned: Dict[str, List[str]], include_only: Optional[Set[str]],
    ) -> None:
        if rule == "FE001":
            self._check_fe001_echo(sf, body_c, body_b, pc, m, what, sev, tainted, cleaned)
            return
        close = -1
        if body_b[m.end() - 1] != "(":
            end = body_b.find(";", m.end())
            argv = [body_c[m.end():end if end > 0 else m.end() + 300]]
        else:
            close = match_close(body_b, m.end() - 1)
            if close < 0:
                return
            argv = _split_top(body_c[m.end():close])
        if rule == "BE008" and m.group(0).lstrip().startswith("header"):
            if not argv or not re.match(r"""\s*['"]\s*Location\s*:""", argv[0], re.I):
                return
        if len(argv) <= argi:
            return
        arg = argv[argi]
        if rule == "BE001" and "->" in m.group(0) and not re.search(r"['\"]|\$", arg):
            return
        if what == "a SQL clause" and not re.search(r"""['"][^'"\n]*[\s=<>(][^'"\n]*['"]""", arg):
            return
        live = tainted - cleaned
        if rule == "BE002":
            base_cleaned = {n for n, rhss in assigned.items() if any(_clean(r) for r in rhss)}
            live = tainted - (base_cleaned | shell_validated)
        if rule == "BE006" and include_only:
            live = live | include_only
        if rule == "BE008" and _local_redirect(arg, assigned, live):
            return
        if rule in ("BE006", "BE008"):
            arg = re.sub(r"\$(?!request\b)\w+(?:\s*->\s*\w+(?:\s*\([^()]*\))?)+", "", arg)
        hit = (_mentions(arg, live) or bool(self.src.search(arg))) and not SANITIZED.match(arg)
        if hit:
            hit = self._sink_hit_refined(body_c, body_b, m, close, rule, arg, live, assigned)
        if hit and rule == "BE006" and re.match(r"\s*(?:file_get_contents|fopen|file|copy)\s*\(", body_b[m.start():m.end()]) \
                and re.search(r"(?i)url|uri\b|link|endpoint|webhook|callback|href", arg):
            self.add(sf, pc + m.start(), "BE005",
                     "Request data is fetched as a URL (file_get_contents follows http:// and other stream wrappers).", "high")
        elif hit:
            self.add(sf, pc + m.start(), rule, f"Request data flows into {what}.", sev)
        elif rule == "BE001" and self._interpolated_sql(arg, assigned, cleaned, sf.rel):
            self.add(sf, pc + m.start(), "BE001", "SQL query built by interpolating or concatenating a variable; use "
                                                 "bound parameters.", "medium")
        elif rule == "BE002" and re.search(r"\$\w", arg) and not re.search(r"escapeshellarg\s*\(", arg) \
                and (SHELL_LIKE.search(arg) or re.match(r"\s*\$\w+\s*$", arg)) and not _developer_command(sf) \
                and any(v not in (shell_validated | {n for n, rhss in assigned.items() if any(_clean(r) for r in rhss)})
                        for v in re.findall(r"\$\w+", arg)):
            self.add(sf, pc + m.start(), "BE002", "Shell command built from a variable; use escapeshellarg() or "
                                                 "avoid the shell.", "medium")

    def _sink_hit_refined(
        self, body_c: str, body_b: str, m: re.Match, close: int, rule: str, arg: str,
        live: Set[str], assigned: Dict[str, List[str]],
    ) -> bool:
        if rule == "BE001" and not re.search(r"\$\w|\.\s*\$|\{\$", arg):
            return False
        if rule == "BE006":
            if re.search(r"\bbasename\s*\(", arg):
                return False
            if _is_confinement_file_check(body_c, body_b, m, close, arg):
                return False
            if not self.src.search(arg) and _is_uploaded_temp_file(body_c, body_b, m, arg, live, assigned):
                return False
            if not self.src.search(arg) and _is_find_by_path(arg, live, assigned):
                return False
            if _mentions(arg, live) and not self.src.search(arg) \
                    and not _mentions(arg, {n for n in live if not _contained(n, assigned, body_c[:m.start()])}):
                return False
        if rule == "BE008" and (
            _parse_url_origin_checked(arg, body_c, m.start())
            or LOCAL_TARGET.match(arg)
            or (
                re.fullmatch(r"\s*\$\w+\s*", arg) and assigned.get(arg.strip())
                and all(LOCAL_TARGET.match(r) for r in assigned[arg.strip()])
            )
        ):
            return False
        return True

    def _function(self, sf: SourceFile, code: str, bare: str, pc: int, b: int, tainted: Set[str],
                  include_only: Optional[Set[str]] = None) -> None:
        body_c, body_b = code[pc:b], bare[pc:b]
        assigned, cleaned, shell_validated = self._collect_taint(body_c, body_b, tainted)
        self._check_early_html(sf, body_c, body_b, pc, tainted - cleaned)
        self._weak_crypto_and_cookies(sf, body_c, body_b, pc, assigned)
        for rx, rule, what, sev, argi in SINKS:
            for m in finditer(rx, body_b):
                self._check_sink_match(
                    sf, body_c, body_b, pc, m, rule, what, sev, argi,
                    tainted, cleaned, shell_validated, assigned, include_only,
                )
        live_names = tainted - cleaned
        if live_names or self.src.search(body_c):
            self.follower.note(
                sf, body_c, body_b, pc,
                lambda x: (_mentions(x, live_names) or bool(self.src.search(x)))
                and not SANITIZED.match(x) and not _is_non_taint_php_follower_arg(x, assigned),
                self.depth, self.via,
            )

    @staticmethod
    def _interpolated_sql(arg: str, assigned: Dict[str, List[str]], cleaned: Set[str], rel: str = "") -> bool:
        if re.search(r"(?:^|/)migrations/", rel):
            return False  # schema migrations: table names and prefixes, no request input
        a = arg.strip()
        text = (assigned.get(a) or [a])[-1] if re.fullmatch(r"\$\w+", a) else a
        if not SQL_WORDS.search(text):
            return False
        # Doctrine's generated select list is fixed column names, not input
        names = re.findall(r"\$\w+", re.sub(r"\$(?:this|wpdb)\b|\$\w+\s*->\s*generateSelectClause\s*\(\s*\)", "", text))
        return any(n not in cleaned and not PhpScanner._fixed_table(assigned.get(n)) for n in names)

    @staticmethod
    def _fixed_table(values: Optional[List[str]]) -> bool:
        """$table = DB::getTablePrefix() . 'comments': only string literals and the configured table prefix."""
        return values is not None and len(values) > 0 and bool(re.fullmatch(
            r"\s*(?:(?:'[^'\\]*'|\"[^\"\\$]*\"|\w+\s*::\s*getTablePrefix\s*\(\s*\)|\$this\s*->\s*tablePrefix)\s*(?:\.\s*)?)+;?\s*", values[-1]))

    # ------------------------------------------------------------------ Blade
    _ESCAPED_PHP = re.compile(
        r"\b(?:e|htmlspecialchars|htmlentities|strip_tags|clean|purify|view)\s*\("
        r"|\bPurifier\s*::\s*clean\s*\(|\bBlade\s*::\s*render\s*\(|\bHtmlString\b|->\s*render\s*\(")

    def _index_safe_methods(self) -> None:
        """Record PHP methods/functions whose bodies escape output or render views, so Blade `{!! $m->fn() !!}` is not flagged."""
        for name, lst in self.funcs.items():
            for sf, _a, _po, pc, b in lst:
                body = sf.cache["php_views"].code[pc:b]
                if self._ESCAPED_PHP.search(body):
                    self.safe_methods.add(name.lower())
                    break

    def _blade(self, sf: SourceFile) -> None:
        if not self._safe_methods_indexed:
            self._safe_methods_indexed = True
            if self.funcs:
                self._index_safe_methods()
        text = sf.text or ""
        static_vars = _blade_static_vars(text) if "@php" in text else set()
        for m in finditer(BLADE_RAW, text):
            value = m.group(1).strip()
            if not value.startswith("$") or value in static_vars or BLADE_SAFE.search(value):
                continue
            call = re.search(r"(?:->|::)\s*(\w+)\s*\([^()]*\)\s*$", value)
            if call and call.group(1).lower() in self.safe_methods:
                continue
            sev = "high" if re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\brequest\s*\(", value) else "medium"
            self.add(sf, m.start(), "FE001", "Unescaped `{!! ... !!}` output in a Blade template can execute script (XSS).", sev)
