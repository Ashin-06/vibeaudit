"""JavaScript / TypeScript (and Vue, Svelte, HTML) analysis.

There is no JS parser in the standard library, so this works on lexer views (comments and string
contents blanked) with bracket matching. Data flow is a per-file approximation: identifiers
assigned from request data or model output are tracked as tainted until a fixpoint. Calls are followed
into functions of the same file and into named imports from project files (CALL_ROUNDS deep): an argument
tainted at the call site taints the callee's parameter inside the callee. Methods called on objects,
default imports and packages are not followed.
"""
from __future__ import annotations

import bisect
import os
import posixpath
import re
from functools import lru_cache
from typing import AbstractSet, Callable, Dict, List, Optional, Set, Tuple

from . import heuristics as H, parse
from .guard import GUARD, finditer
from .files import Project, SourceFile
from .lexer import Views, blank_html_code_blocks, first_arg, js_views, match_close, split_args, stmt_end
from .model import Finding, Route, join_path, make_evidence

Emit = Callable[[Finding], None]
CALL_ROUNDS = 3  # calls followed from a source to a sink

# an open placeholder attribute right before a match: an example in an input, placeholder="e.g. https://..."
PLACEHOLDER_OPEN = re.compile(r"\bplaceholder\s*=\s*\{?\s*['\"`][^'\"`\n]{0,200}$")
USER_SRC = re.compile(
    r"\b(?:req|request)\s*\.\s*(?:body|query|params|headers|cookies|files?)\b"
    r"|\b(?:req|request)\s*\.\s*(?:json|formData|text)\s*\(\s*\)"
    r"|\bsearchParams\s*\.\s*get\s*\(|\bformData\s*\.\s*get\s*\("
    r"|\bevent\s*\.\s*(?:body|queryStringParameters|pathParameters)\b"
    r"|\bctx\s*\.\s*(?:request\s*\.\s*(?:body|query|files)|query|params)\b"
    r"|\bc\s*\.\s*req\s*\.\s*(?:json|query|queries|param|parseBody|formData|header|valid|text)\s*\("
    r"|\b(?:req|request)\s*\.\s*nextUrl\s*\.\s*(?:searchParams|pathname)\b"
    r"|\b(?:window\s*\.\s*)?location\s*\.\s*(?:hash|search)\b|\bdocument\s*\.\s*(?:URL|referrer)\b"
    r"|\bjob\s*\.\s*data\b"  # BullMQ / Bull worker payload, enqueued from request data
)
# NestJS parameter decorators that bind request data: `@Param('name') name: string`, `@Body() dto: Dto`
NEST_PARAM = re.compile(r"@(?:Param|Query|Body|Headers|UploadedFile)\s*\([^()\n]{0,80}\)\s*(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*[:,)]")
NEST_PIPE = re.compile(r"\bParse(?:Int|Float|Bool|UUID|Enum|Date)Pipe\b")
PATH_PREFIX_GUARD = re.compile(
    r"\bif\s*\(\s*!\s*([A-Za-z_$][\w$]*)\s*\.\s*startsWith\s*\(\s*[A-Za-z_$][\w$.]*\s*\+\s*(?:path\s*\.\s*sep|['\"]/['\"])\s*\)"
    r"\s*\)\s*\{?\s*(?:return|throw)\b")
PATH_RELATIVE_DEF = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*path\s*\.\s*relative\s*\([^,\n]{1,120},\s*([A-Za-z_$][\w$]*)\s*\)")
TEMPLATE_COMPILE = re.compile(
    r"\b(?:ejs|nunjucks|pug|jade|Handlebars|handlebars|hbs|Mustache|mustache|doT|dot|eta|Eta|Sqrl|_|lodash)\s*\.\s*"
    r"(?:render|renderString|compile|template)\s*\(")
# a URL whose origin is a server setting: `${getBackendOrigin()}/x`, `${API_BASE_URL}/x`, `${process.env.API_URL}/x`
SERVER_ORIGIN = re.compile(r"`\$\{\s*(?:[\w$.]*(?i:origin|base_?url|api_?url|backend\w*|upstream\w*)\s*(?:\(\s*\))?"
                           r"|process\s*\.\s*env\s*\.\s*[A-Z_][A-Z0-9_]*)\s*\}/")
NEXT_ROUTE_FILE = re.compile(r"(?:^|/)route\.[cm]?[jt]sx?$")
NEXT_HANDLER = re.compile(r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\("
                          r"|\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=\s*(?:async\s*)?\(")
LLM_SRC = re.compile(
    r"\.\s*choices\s*\[\s*\d+\s*\]|\.\s*output_text\b|\.\s*content\s*\[\s*0\s*\]\s*\.\s*text\b"
    r"|\.\s*response\s*\.\s*text\s*\(\s*\)|\b(?:generateText|generateObject)\s*\("
    r"|\.\s*(?:chat\s*\.\s*completions|responses|messages)\s*\.\s*create\s*\(|\.\s*generateContent\s*\("
    r"|\b(?:llm|chain|agent|chatModel|model)\w*\s*\.\s*invoke\s*\("
)
_ZOD_REFINE = (
    r"(?:\s*\.\s*(?:int|positive|nonnegative|negative|nonpositive|min|max|gt|gte|lt|lte|finite|safe"
    r"|multipleOf|step|optional|nullable|nullish|default|describe|readonly|brand|trim|toLowerCase|toUpperCase)"
    r"\s*\([^()\n]{0,60}\)){0,6}"
)
UNIVERSAL_SANITIZER = re.compile(
    r"\b(?:(?:parseInt|parseFloat|Number|Boolean"
    r"|validator\s*\.\s*(?:isInt|isFloat|isNumeric|isBoolean|isUUID|isIP|isAlphanumeric|isDecimal|isHexadecimal|toInt|toFloat|toBoolean)"
    r"|net\s*\.\s*isIP(?:v[46])?)\s*\("
    r"|z(?:\s*\.\s*coerce)?\s*\.\s*(?:number|boolean|bigint|uuid|enum|nativeEnum|literal)\s*\([^()\n]{0,60}\)"
    + _ZOD_REFINE + r"\s*\.\s*(?:safe)?[pP]arse\s*\("
    r"|z\s*\.\s*string\s*\([^()\n]{0,60}\)" + _ZOD_REFINE + r"\s*\.\s*uuid\s*\([^()\n]{0,60}\)"
    + _ZOD_REFINE + r"\s*\.\s*(?:safe)?[pP]arse\s*\()",
    re.I,
)
NOSQL_SANITIZER = re.compile(
    r"\b(?:String\s*\(|Buffer\s*\.\s*from\s*\("
    r"|z(?:\s*\.\s*coerce)?\s*\.\s*string\s*\([^()\n]{0,60}\)" + _ZOD_REFINE + r"\s*\.\s*(?:safe)?[pP]arse\s*\()",
    re.I,
)
_REQ_PARAMS_RE = re.compile(r"\b(?:req|request)\s*\.\s*params\s*\.\s*[\w$]+\b")
SINK_SANITIZERS: Dict[str, re.Pattern] = {
    "html": re.compile(
        r"\b(?:DOMPurify(?:\s*\.\s*sanitize)?|purify|sanitize(?!Sql|Shell|Cmd|Path|File|Url|Cypher|Query)\w*"
        r"|xss|escapeHtml|escHtml|htmlEsc\w*|escape(?!Sql|Literal|Identifier|Id|Shell|Cmd|Path|Url|Cypher|Query|Regex|RegExp)\w*"
        r"|esc|he\s*\.\s*encode|insane)\s*\(",
        re.I,
    ),
    "url": re.compile(r"\b(?:encodeURIComponent|encodeURI)\s*\(", re.I),
    "redirect": re.compile(r"\bencodeURIComponent\s*\(", re.I),
    "path": re.compile(r"\b(?:(?:path\s*\.\s*)?basename|sanitizeFilename|sanitizePath)\s*\(", re.I),
    "sql": re.compile(r"\b(?:escapeLiteral|escapeIdentifier|escapeId|sqlEscape|escapeSql|mysql\s*\.\s*escape)\s*\(", re.I),
    "shell": re.compile(r"\b(?:shellEscape|shellQuote|escapeShellArg)\s*\(", re.I),
}
# name.replace(/[^\w.-]/g, "_") or name.replace(/[<>:"/\\|?*]/g, "_"): no path separator is left in the value
PATH_REPLACE = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$.]{0,80}\s*\.\s*replace(?:All)?\s*\(\s*/\[(?:\^(?:[\w.\- ]|\\[wdsp.\-]){1,60}"
                          r"|(?=[^\]\n]{0,80}/)(?=[^\]\n]{0,80}\\\\)[^^\]\n][^\]\n]{0,80})\]\+?/[a-z]{0,6}g[a-z]{0,6}\s*,")
SANITIZER = re.compile(
    "|".join(p.pattern for p in (UNIVERSAL_SANITIZER, *SINK_SANITIZERS.values())),
    re.I,
)
TOOL_REGISTRATION = re.compile(
    r"\.\s*(?:tool|registerTool|addTool)\s*\(|\bsetRequestHandler\s*\(\s*CallToolRequestSchema\b"
    r"|(?<![\w$.])tool\s*\(\s*\{|\bnew\s+(?:DynamicTool|DynamicStructuredTool)\s*\(")
# a function among the registration's arguments (or its execute/handler/func property): its parameter list, or a
# single parameter of an arrow `x => ...`
TOOL_HANDLER = re.compile(
    r"(?:^|[,{]|\b(?:execute|handler|func)\s*:)\s*(?:async\s+)?(?:function\b[^(\n]{0,80}(\()|(\()|([A-Za-z_$][\w$]*)\s*=>)")
PROMISIFIED_EXEC = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:util\s*\.\s*)?promisify\s*\(\s*"
                              r"(?:[A-Za-z_$][\w$]*\s*\.\s*)?exec\s*\)")
# an array literal that starts with a shell (a literal, or a variable named for one) followed by "-c"
SHELL_C_ARRAY = re.compile(r"""\[\s*(?:['"](?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh['"]|[\w$]*[sS]hell)\s*,\s*['"]-c['"]\s*,""")
CYPHER_KW = re.compile(r"(?i)\b(?:OPTIONAL\s+)?MATCH\s*\([^)\n]{0,120}\)|\bDETACH\s+DELETE\b|\bMERGE\s*\([^)\n]{0,120}\)")
KQL_KW = re.compile(r"(?i)\|\s*(?:where|project|summarize|take|limit|extend|join|order\s+by|sort\s+by|count)\b")


_CONFIRM_CATCH_RE = re.compile(r"(?i)\b(?:ElMessageBox|MessageBox|Modal|Dialog)?\s*\.?\s*\$?confirm\s*\(")
_STORAGE_CATCH_RE = re.compile(r"\b(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|setItem)\b")
_DEV_TOOL_CATCH_DIR_RE = re.compile(r"(?:^|/)\.(?:dev|screenshotter)/")
_VHTML_STATIC_I18N_RE = re.compile(
    r"""^\s*(?:\$t|t|i18n\.t|__)\s*\(\s*(['"])(?:\\.|(?!\1)[^\\])*\1(?:\s*,\s*\{[^{}]{0,240}\})?\s*\)\s*$"""
)
_VUE_SCRIPT_SAN_TPL = r"\b(?:const|let|var)\s+{name}\s*=\s*(?:computed\s*\([^;\n]{{0,160}}\b(?:DOMPurify\s*\.\s*sanitize|sanitizeHtml|escapeHtml)\b|DOMPurify\s*\.\s*sanitize\b)"
_HTML_SAN_CALL_RE = re.compile(r"\b(?:escapeHtml|escHtml|DOMPurify\s*\.\s*sanitize|sanitizeHtml)\s*\(")
_DOM_INNERHTML_COPY_RE = re.compile(
    r"""^\s*[A-Za-z_$][\w$.]*\s*\.\s*innerHTML(?:\s*\.\s*replace\s*\(\s*/(?:\\.|[^/\\])+/[gimsuy]*\s*,\s*(['"])(?:\\.|(?!\1)[^\\])*\1\s*\))?\s*$"""
)
_IGNORE_CATCH_PARAM_RE = re.compile(r"^catch\s*\(\s*_?ignored?\s*\)")
_CLEANUP_CATCH_RE = re.compile(
    r"\.\s*(?:removeEntry|unlink|setAppBadge|clearAppBadge)\s*\(|__TAURI_INTERNALS__\s*\.\s*invoke\s*\("
)


def _is_static_ternary(expr: str) -> bool:
    parts = expr.split("?", 1)
    if len(parts) != 2:
        return False
    branches = parts[1].split(":")
    if len(branches) != 2:
        return False
    return is_static_string(branches[0].strip()) and is_static_string(branches[1].strip())


def _is_dom_innerhtml_copy(expr: str) -> bool:
    return bool(_DOM_INNERHTML_COPY_RE.match(expr))


def _is_sanitized_html_builder(ident: str, prefix: str) -> bool:
    esc = re.escape(ident)
    assigns = re.findall(rf"(?<![\w$.]){esc}\s*\+?=\s*([^;\n]+(?:;\s*|$)?)", prefix)
    if not assigns:
        return False
    has_san = False
    for rhs in assigns:
        rhs_s = rhs.strip().rstrip(";").strip()
        if is_static_string(rhs_s):
            continue
        if _HTML_SAN_CALL_RE.search(rhs_s):
            has_san = True
            continue
        return False
    return has_san


def _in_catch_block(code: str, pos: int) -> bool:
    lo = max(0, pos - 600)
    depth = 0
    i = pos - 1
    while i >= lo:
        ch = code[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                head = code[max(lo, i - 60):i].rstrip()
                return bool(re.search(r"\bcatch(?:\s*\([^()]*\))?\s*$", head))
            depth -= 1
        i -= 1
    return False


def _effective_http_url_arg(code: str, bare: str, call_head: str, a_code: str, a_bare: str, pos: int) -> Tuple[str, str]:
    if re.match(r"axios\s*\($", call_head):
        url_expr = _axios_config_url(code, a_code, pos)
        if url_expr is not None:
            return url_expr, url_expr
    return a_code, a_bare


def _axios_config_url(code: str, a_code: str, pos: int) -> Optional[str]:
    obj = a_code
    if re.fullmatch(r"[A-Za-z_$][\w$]*", a_code):
        decls = re.findall(rf"\b(?:const|let|var)\s+{re.escape(a_code)}\s*=\s*(\{{[^{{}}]{{1,600}}\}})", code[:pos])
        if not decls:
            return None
        obj = decls[-1]
    if not obj.lstrip().startswith("{"):
        return None
    um = re.search(r"\burl\s*:\s*([^,}\n]+)", obj)
    return um.group(1).strip() if um else None


_STATIC_ASSIGN_TPL = (
    r"\b(?:const|let|var)\s+{name}\s*=\s*"
    r"""(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`[^`$]*`"""
    r"""|(?:this\.)?(?:translate|\$t|t|i18n\.t|__)\s*\(\s*(['"])(?:\\.|(?!\1)[^\\])*\1\s*\))\s*(?:;|$)"""
)
_ANY_ASSIGN_TPL = r"\b(?:const|let|var)\s+{name}\s*="
_RAW_HTML_STATIC_SINKS = frozenset({"dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML"})
_STR_LIT_STRIP_RE = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`[^`$]*`""", re.S)


def _chain_prefix(code: str, dot_pos: int, limit: int = 800) -> str:
    """Walk backwards from a chained `.catch(` skipping balanced `()`, `{}`, `[]` to include its head call."""
    lo = max(0, dot_pos - limit)
    i = dot_pos - 1
    depth = 0
    while i >= lo:
        ch = code[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return code[i + 1:dot_pos]
            depth -= 1
        elif ch == ";" and depth == 0:
            return code[i + 1:dot_pos]
        i -= 1
    return code[lo:dot_pos]


def _is_static_or_i18n_ident(ident: str, prefix: str) -> bool:
    esc = re.escape(ident)
    if re.search(rf"(?<![\w$.]){esc}\s*\+=", prefix):
        return False
    total = len(re.findall(_ANY_ASSIGN_TPL.format(name=esc), prefix))
    static_cnt = len(re.findall(_STATIC_ASSIGN_TPL.format(name=esc), prefix, re.M))
    return total > 0 and total == static_cnt


def _is_safe_html_expr(fs: FileState, code: str, off: int, expr_code: str, where: str, has_taint: bool) -> bool:
    if where == "v-html":
        if not has_taint and _VHTML_STATIC_I18N_RE.match(expr_code):
            return True
    elif where not in _RAW_HTML_STATIC_SINKS or has_taint:
        return False
    ident = expr_code.strip()
    if where == "v-html":
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", ident) or not fs.sf.rel.endswith(".vue"):
            return False
        if any("html" in ctxs for ctxs in fs.sanitized.get(ident, {}).values()):
            return True
        return bool(re.search(_VUE_SCRIPT_SAN_TPL.format(name=re.escape(ident)), code))
    if _is_static_ternary(ident) or _is_dom_innerhtml_copy(ident):
        return True
    prefix = code[:off]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", ident):
        return _is_static_or_i18n_ident(ident, prefix) or _is_sanitized_html_builder(ident, prefix)
    if "+" in ident:
        stripped = _STR_LIT_STRIP_RE.sub("", ident)
        parts = [p.strip() for p in stripped.split("+") if p.strip()]
        return bool(parts) and all(re.fullmatch(r"[A-Za-z_$][\w$]*", p) and _is_static_or_i18n_ident(p, prefix) for p in parts)
    return False


def _html_all_sanitized(fs: FileState, off: int, expr_code: str, expr_bare: str) -> bool:
    if _has_real_sanitizer(expr_code, expr_bare, "html", fs.noop_calls) or H.CUSTOM.is_sanitizer(expr_code):
        return True
    _sc, stripped_b = _strip_sanitizer_calls(expr_code, expr_bare, "html", fs.noop_calls)
    rem = stripped_b
    for n, ctxs in fs.sanitized.items():
        if fs.visible(ctxs, off) and "html" in fs.sanitized_at(n, off):
            rem = ident_re(n).sub("", rem)
    return not re.sub(r"[\s`$'\"+;(){}\[\]]+", "", rem)


def _is_benign_empty_catch(rel: str, code: str, m: re.Match) -> bool:
    if _DEV_TOOL_CATCH_DIR_RE.search(rel):
        return True
    tok = m.group(0).lstrip()
    if _IGNORE_CATCH_PARAM_RE.match(tok):
        return True
    if tok.startswith("."):
        prefix = _chain_prefix(code, m.start())
        if _CONFIRM_CATCH_RE.search(prefix) or _CLEANUP_CATCH_RE.search(prefix):
            return True
        return _in_catch_block(code, m.start())
    before = code[max(0, m.start() - 300):m.start()]
    if tok.startswith("catch") and "try" in before:
        return bool(_STORAGE_CATCH_RE.search(before[before.rfind("try"):]))
    return False


def _blank_calls(code: str, bare: str, rx: Optional[re.Pattern],
                 ignore: AbstractSet[str] = frozenset()) -> Tuple[str, str]:
    if rx is None or not code:
        return code, bare
    spans: List[Tuple[int, int]] = []
    use_bare = len(bare) == len(code)
    scan_src = bare if use_bare else code
    for m in finditer(rx, code):
        if ignore:
            nm = re.search(r"([A-Za-z_$][\w$]*)\s*\($", m.group(0))
            if nm and nm.group(1) in ignore:
                continue
        open_p = m.end() - 1
        close = match_close(scan_src, open_p)
        if close > open_p:
            spans.append((m.start(), close + 1))
    if not spans:
        return code, bare
    c_buf, b_buf = list(code), list(bare)
    for a, b in spans:
        for i in range(a, b):
            if c_buf[i] != "\n":
                c_buf[i] = " "
            if i < len(b_buf) and b_buf[i] != "\n":
                b_buf[i] = " "
    return "".join(c_buf), "".join(b_buf)


def _blank_eq(text: str) -> str:
    return re.sub(r"\{\s*['\"]?\$eq['\"]?\s*:[^{}]{0,300}\}", lambda m: "".join("\n" if ch == "\n" else " " for ch in m.group(0)), text)


def _renamed(code: str, module: str, names: str) -> List[str]:
    """Local names of functions imported under another name: `import { exec as run } from "node:child_process"`,
    `const { exec: run } = require("child_process")`."""
    blocks = re.findall(r"\{([^{}]{1,400})\}\s*(?:from\s*|=\s*require\s*\(\s*)['\"](?:node:)?" + module + r"['\"]", code)
    return [m for b in blocks for m in re.findall(r"\b(?:" + names + r")\s*(?:\bas\b|:)\s*([A-Za-z_$][\w$]*)", b)]


def _strip_sanitizer_calls(code: str, bare: str, sink: str,
                           ignore: AbstractSet[str] = frozenset()) -> Tuple[str, str]:
    c, b = _blank_calls(code, bare, UNIVERSAL_SANITIZER, ignore)
    if H.CUSTOM.sanitizer_rx:
        c, b = _blank_calls(c, b, H.CUSTOM.sanitizer_rx, ignore)
    if sink and sink in SINK_SANITIZERS:
        c, b = _blank_calls(c, b, SINK_SANITIZERS[sink], ignore)
    if sink == "path" and "replace" in c:
        for m in list(finditer(PATH_REPLACE, c)):
            c, b = (t[:m.start()] + " " * (m.end() - m.start()) + t[m.end():] for t in (c, b))
    if sink == "nosql":
        c, b = _blank_calls(c, b, NOSQL_SANITIZER, ignore)
        c, b = _blank_eq(c), _blank_eq(b)
        blank = lambda m: "".join("\n" if ch == "\n" else " " for ch in m.group(0))  # noqa: E731
        c, b = _REQ_PARAMS_RE.sub(blank, c), _REQ_PARAMS_RE.sub(blank, b)
    return c, b


def _has_real_sanitizer(code: str, bare: str, sink: str, ignore: AbstractSet[str]) -> bool:
    for rx in (UNIVERSAL_SANITIZER, SINK_SANITIZERS.get(sink), H.CUSTOM.sanitizer_rx):
        if rx is None:
            continue
        for m in finditer(rx, code):
            if ignore:
                nm = re.search(r"([A-Za-z_$][\w$]*)\s*\($", m.group(0))
                if nm and nm.group(1) in ignore:
                    continue
            return True
    return False
WHOLE_BODY = re.compile(
    r"^\s*(?:await\s+)?(?:(?:req|request|c\s*\.\s*req|ctx\s*\.\s*request)\s*\.\s*(?:body|json\s*\(\s*\))"
    r"|JSON\s*\.\s*parse\s*\(\s*(?:event|req)\s*\.\s*body\s*\))\s*(?:as\s+[\w<>\[\]]+)?\s*$"
)
DECL = re.compile(r"\b(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]+?)?=(?![=>])")
ASSIGN = re.compile(r"(?:^|[;{}\n])[ \t]*([A-Za-z_$][\w$]*)[ \t]*=(?![=>])")
SQL_KW = re.compile(
    r"(?i)\b(?:select\b[\s\S]*?\bfrom|insert\s+into|update\s+[\w\".`]+\s+set|delete\s+from|drop\s+table|where\s)"
)
SERVER_IMPORT = re.compile(
    r"""(?:from\s+|require\s*\(\s*)['"](?:express|fastify|hono|koa|@koa/router|koa-router|next/server|server-only|node:[\w/]+|fs|fs/promises|child_process|pg|mysql2?|mysql2/promise|mongoose|mongodb|@prisma/client|drizzle-orm[\w/-]*|bcrypt|bcryptjs|jsonwebtoken|nodemailer|ioredis|redis|dotenv|dotenv/config|@supabase/ssr)['"]"""
    r"""|import\s+['"](?:server-only|dotenv/config)['"]|\bDeno\s*\.\s*(?:serve|env)\b"""
)
SERVER_PATH = re.compile(
    r"(?:^|/)(?:api|server|backend|functions|lambda|lambdas|netlify|middleware|scripts|bin|cli|migrations|prisma|db"
    r"|database|models|controllers|services|workers|cron|jobs|seed|seeds)(?:/|$)"
    r"|(?:^|/)(?:route|middleware|server|instrumentation)\.[cm]?[jt]sx?$|\+server\.[jt]s$|\+(?:page|layout)\.server\.[jt]s$"
    r"|\.server\.[cm]?[jt]sx?$|\.config\.[cm]?[jt]s$"
)
FRAMEWORK_FILE = re.compile(
    r"""(?:from\s+|require\s*\(\s*)['"](?:express|fastify|hono|hono/[\w-]+|koa|@koa/router|koa-router|restify|polka|@hapi/hapi)['"]"""
    r"|\bexpress\s*\.\s*Router\s*\(|\bRouter\s*\(\s*\)"
)
ROUTE_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*(['\"`])([^'\"`\n]*)\3")
ROUTE_CHAIN = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*route\s*\(\s*(['\"`])([^'\"`\n]*)\2\s*\)")
ROUTER_NAME = re.compile(r"^(?:app|router|server|api|fastify|route|routes|hono|r|\w*Router|\w*router|\w*App|\w*Routes|\w*routes|\w*Api|\w*api)$")
# a function that takes the app or a router and registers routes on it (NodeGoat's `index.js`, Fastify plugins)
ROUTER_PARAM = re.compile(r"(?:\bfunction\b[\w$\s]{0,60}|\basync\s{1,5}|[=:,(]\s{0,5})\(\s{0,5}(app|router|server|fastify|instance)\s{0,5}[,)]"
                          r"[^{]{0,200}?\{[\s\S]{0,4000}?\b\1\s{0,5}\.\s{0,5}(?:get|post|put|patch|delete|route|register)\s{0,5}\(")
ROUTER_DEF = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?(?:express\s*\.\s*)?Router\s*\(")
USE_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*use\s*\(")
IMPORT_DEFAULT = re.compile(r"""\bimport\s+([A-Za-z_$][\w$]*)(?:\s*,\s*\{[^}]*\})?\s+from\s+['"]([^'"]+)['"]""")
IMPORT_NS = re.compile(r"""\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]""")
CALL_SITE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")  # a plain call `name(` (not `obj.name(`)
IMPORT_NAMED = re.compile(r"""\bimport\s+\{([^}]*)\}\s+from\s+['"]([^'"]+)['"]""")
EXPORT_FROM_NAMED = re.compile(r"""\bexport\s+\{([^}]{1,400})\}\s+from\s+['"]([^'"]{1,200})['"]""")
EXPORT_STAR = re.compile(r"""\bexport\s+\*\s+from\s+['"]([^'"]{1,200})['"]""")
EXPORT_DEFAULT_FN = re.compile(r"\bexport\s+default\s+(?:async\s+)?function\*?\s*([A-Za-z_$][\w$]*)?\s*\(")
EXPORT_DEFAULT_IDENT = re.compile(r"\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;")
CJS_EXPORTS_OBJ = re.compile(r"\bmodule\s*\.\s*exports\s*=\s*\{")
CJS_EXPORTS_PROP = re.compile(r"\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)")
REQUIRE = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""")
CLASS_DEF = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$]*))?(?:\s+implements\s+[^{]{0,200})?\s*\{")
NEW_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=;\n]{1,100})?\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\(")
ARRAY_CB_CALL = re.compile(r"\.\s*(?:map|forEach|flatMap|filter|some|every|find|reduce|reduceRight)\s*\(")
PROMISE_THEN = re.compile(r"\.\s*then\s*\(")
NEST_CTRL_DECORATOR = re.compile(r"@Controller\s*\(\s*(['\"`][^'\"`\n]*['\"`])?\s*\)")
NEST_ROUTE_DECORATOR = re.compile(r"@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:(['\"`])([^'\"`\n]*)\2)?\s*\)")
NEST_GLOBAL_GUARD = re.compile(r"\.\s*useGlobalGuards\s*\(|\bprovide\s*:\s*APP_GUARD\b")
FUNC_DEFS = [
    re.compile(r"\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=\n]+?)?=>"),
    re.compile(r"\bexports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b[^{]*|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"),
    re.compile(r"(?:^|[,{])[ \t]*(?:(?:public|private|protected|readonly|static|override)[ \t]+)*(?:async[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*(?:async[ \t]+)?(?:function\b[ \t]*\w*[ \t]*)?)?\([^()]*\)[ \t]*(?::[ \t]*[\w<>\[\]|, ]+)?[ \t]*(?:=>[ \t]*)?\{", re.M),
]
NOT_FUNC = {"if", "for", "while", "switch", "catch", "function", "return", "with", "else", "do", "try", "constructor"}
MAXTOK = re.compile(r"max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens|maxCompletionTokens|max_new_tokens")
# a guard that throws unless the app runs in development: assertDevelopment(), devOnly(), or an explicit check
DEV_ONLY = re.compile(r"\b(?:assert|ensure|require)_?(?:Dev|Development|DevMode|NonProd\w{0,10})\s*\(\s*\)|\bdevOnly\s*\(\s*\)"
                      r"|\bif\s*\(\s*process\.env\.NODE_ENV\s*(?:!==?\s*['\"]development['\"]|===?\s*['\"]production['\"])\s*\)\s*\{?\s*throw\b")
AGENT_LOOP_TEST = re.compile(r"(?i)tool_?calls?|tool_?use|stop_?reason|finish_?reason|function_?call|requires_action"
                             r"|!\s*(?:done|finished|isDone|isFinished|complete)\b")
BOUND = re.compile(
    r"(?i)\b\w*(?:max|limit|step|iter|turn|count|attempt|round|budget|tries|retries)\w*\s*(?:[<>]=?|===?|!==?)"
    r"|(?:[<>]=?|===?|!==?)\s*\w*(?:max|limit|step|iter|turn|count|attempt|round|budget|tries|retries)"
)
SECURITY_TODO = re.compile(
    r"\b(?:TODO|FIXME|XXX|HACK)\b[^\n]{0,100}?\b(?:auth\w*|secur\w*|validat\w*|sanitiz\w*|permission\w*"
    r"|rate.?limit\w*|csrf|password\w*|encrypt\w*|hash\w*|admin|access control|ownership|verif\w*|secret\w*|api.?keys?)\b"
    r"|\bin (?:a )?(?:real|prod(?:uction)?)\b[^\n]{0,60}?\b(?:you (?:should|would|must)|should|replace|implement|add|use a)\b"
    r"|\bfor (?:demo|testing|simplicity|now)(?: purposes)?\b[^\n]{0,60}?\b(?:auth\w*|password|secret|key|token|security|validat\w*|hardcod\w*|skip\w*)"
    r"|\b(?:this is (?:not|in)secure|replace (?:this )?with (?:a |your )?real|mock(?:ed)? auth\w*|skip(?:ping)? auth\w*"
    r"|bypass(?:ing)? auth\w*|disabled? (?:auth\w*|security|validation|csrf))",
    re.I,
)
_DOC_FOR_TESTING_PREFIX = re.compile(
    r"(?i)\b(?:useful|helpful|designed|intended|convenient|great|ideal|meant|good|used|built|made|suited)\s+$"
)


def security_todo_match(text: str) -> Optional[re.Match[str]]:
    """Return a SECURITY_TODO match, ignoring benign docs like 'useful for testing auth scenarios'."""
    m = SECURITY_TODO.search(text)
    if m and re.match(r"(?i)for (?:demo|testing|simplicity|now)\b", m.group(0)):
        if _DOC_FOR_TESTING_PREFIX.search(text[:m.start()]):
            return None
    return m


AUTH_STUB = re.compile(
    r"(?:\bfunction\s+|\b(?:const|let|var)\s+)((?:is|verify|check|validate|authenticate|authorize|has|require|ensure|can)"
    r"[\w$]{0,40}?(?:auth|token|admin|permission|signature|password|login|jwt|credential|apikey|api_key|role|access|webhook)[\w$]{0,40})(?![\w$])"
    r"\s*(?:=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]| ]+)?\s*=>\s*(?:\{\s*return\s+true\s*;?\s*\}|true\b)"
    r"|\([^)]*\)\s*(?::\s*[\w<>\[\]| ]+)?\s*\{\s*return\s+true\s*;?\s*\})",
    re.I,
)


# template values that come from users or a model: {{ user.bio|safe }}, {{ comment.text|safe }}, {{ answer|safe }}
USER_TEMPLATE_VALUE = re.compile(
    r"(?i)\b(?:user|profile|comment|bio|message|msg|input|request|query|params|args|form|review|reply|feedback|"
    r"chat|answer|response|completion|output|llm|prompt|content)\w*")


def is_static_string(code: str, depth: int = 0) -> bool:
    s = code.strip()
    if not s or depth > 6:
        return not s
    while s.startswith("(") and s.endswith(")"):
        inner = s[1:-1].strip()
        if not inner:
            return False
        s = inner
    if re.fullmatch(r"(?:'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")(?:\s*\+\s*(?:'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"))*", s):
        return True  # a literal, or literals joined with +
    if re.fullmatch(r"`[^`]*`", s) and "${" not in s:
        return True
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        return True
    # constant-branch ternary: cond ? '<a>' : '<b>' renders no dynamic HTML
    q_idx = colon_idx = -1
    paren = brace = bracket = tern_depth = 0
    quote: Optional[str] = None
    esc = False
    for idx, ch in enumerate(s):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif paren == 0 and brace == 0 and bracket == 0:
            if ch == "?" and not (idx + 1 < len(s) and s[idx + 1] in (".", "?")):
                if tern_depth == 0:
                    q_idx = idx
                tern_depth += 1
            elif ch == ":" and tern_depth > 0:
                tern_depth -= 1
                if tern_depth == 0 and q_idx >= 0:
                    colon_idx = idx
                    break
    if q_idx >= 0 and colon_idx > q_idx:
        return is_static_string(s[q_idx + 1:colon_idx], depth + 1) and is_static_string(s[colon_idx + 1:], depth + 1)
    return False


CALLED = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")  # names a function body calls


def ident_re(name: str) -> "re.Pattern[str]":
    return re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")


# build tool configs, task runners and CLI entrypoints run the developer's own commands
BUILD_SCRIPT = re.compile(r"(?:^|/)(?:[Gg]runtfile|[Gg]ulpfile|[Jj]akefile|webpack\.config|rollup\.config|vite\.config)\.[cm]?[jt]s$")
CLI_ENTRYPOINT = re.compile(r"(?:from\s+|require\s*\(\s*)['\"](?:commander|yargs|meow|cac)['\"]|\bprocess\.argv\b")
SAFE_SHELL_REGEX = re.compile(
    r"\bif\s*\(\s*!\s*/(\^(?:[^/\n]+)\$)/[a-z]*\s*\.\s*test\s*\(\s*([A-Za-z_$][\w$]*)\s*\)"
    r"|\bif\s*\(\s*!\s*(?:net\s*\.\s*isIP(?:v[46])?|validator\s*\.\s*is(?:IP|UUID|Int|Numeric|Alphanumeric))\s*\(\s*([A-Za-z_$][\w$]*)"
)


def _safe_js_shell_pattern(pattern: str) -> bool:
    """True when an anchored JS regex pattern only permits safe non-metacharacter inputs."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return False
    if not any(rx.fullmatch(s) for s in ("127.0.0.1", "abc-123", "v1_2")):
        return False
    bad = ("a;b", "a&b", "a|b", "a`b", "a$b", "a$(b)", "a b", "a\nb", "a>b", "a<b", "a'b", 'a"b', "a\\b")
    return not any(rx.fullmatch(b) for b in bad)

def _build_block_index(bare: str) -> Tuple[List[int], List[int], List[int]]:
    """Return sorted balanced `{ ... }` block spans as `(starts, ends, prefix_max_ends)` for O(log n) lookup."""
    spans: List[Tuple[int, int]] = []
    stack: List[int] = []
    for i, ch in enumerate(bare):
        if ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            spans.append((stack.pop(), i + 1))
    spans.sort(key=lambda sp: (sp[0], -sp[1]))
    starts: List[int] = []
    ends: List[int] = []
    max_ends: List[int] = []
    best_end = -1
    for a, b in spans:
        starts.append(a)
        ends.append(b)
        if b > best_end:
            best_end = b
        max_ends.append(best_end)
    return starts, ends, max_ends


def _tightest_indexed_span(
    starts: List[int], ends: List[int], max_ends: List[int], at: int
) -> Optional[Tuple[int, int]]:
    idx = bisect.bisect_right(starts, at) - 1
    best: Optional[Tuple[int, int]] = None
    while idx >= 0 and max_ends[idx] > at:
        a, b = starts[idx], ends[idx]
        if a <= at < b and (best is None or (b - a) < (best[1] - best[0])):
            best = (a, b)
        idx -= 1
    return best


def _tightest_span(spans: List[Tuple[int, int]], at: int) -> Optional[Tuple[int, int]]:
    best: Optional[Tuple[int, int]] = None
    for a, b in spans:
        if a <= at < b and (best is None or (b - a) < (best[1] - best[0])):
            best = (a, b)
    return best


class FileState:
    def __init__(self, sf: SourceFile, views: Views):
        self.sf = sf
        self.v = views
        # Taint is scoped: a name tainted inside one function is not tainted in another function of the
        # same file. Scopes are function spans; (0, 10 ** 12) is top-level code, visible everywhere.
        self.scopes: List[Tuple[int, int]] = []
        self._blk_starts, self._blk_ends, self._blk_max_ends = _build_block_index(views.bare)
        self.decl_scopes: Dict[str, List[Tuple[int, int, str, int]]] = {}
        self._decl_seen: Dict[str, Set[Tuple[int, int]]] = {}
        self.taint: Dict[str, Dict[Tuple[int, int], Set[str]]] = {}
        self.sanitized: Dict[str, Dict[Tuple[int, int], Set[str]]] = {}
        self.whole_body: Dict[str, Set[Tuple[int, int]]] = {}
        self.sql_names: Dict[str, Set[Tuple[int, int]]] = {}
        self.decl_rhs: Dict[str, str] = {}
        self.handled: Set[int] = set()  # sink offsets already reported
        self.is_framework = bool(FRAMEWORK_FILE.search(views.code))
        # computed once per file content and kept in sf.cache by a long-lived Project (vibeaudit watch, lsp):
        # both depend only on this file (and the configured sanitizers, part of the cache key)
        self.defs: Optional[List[Tuple[str, int, int]]] = None  # functions found by index_functions
        self.param_spans: Dict[Tuple[int, int], Tuple[int, int]] = {}  # fn (a, b) -> (param_start, param_end)
        self.tainted = False  # compute_taint has run
        self.scoped: List[tuple] = []  # the assignments compute_taint iterates over
        self.base_taint: Dict[str, Dict[Tuple[int, int], Set[str]]] = {}  # this file's own taint (cached)
        self.facts: Dict[Tuple[int, int], Tuple[bool, frozenset]] = {}  # see JsScanner.compute_llm_funcs
        # (parameter, function span) -> the sinks every caller that passes tainted data sanitized it for
        self.param_safe: Dict[Tuple[str, Tuple[int, int]], Set[str]] = {}
        self.noop_calls: Set[str] = set()
        self.func_sanitizers: Dict[str, Set[str]] = {}
        self.source_funcs: Dict[str, Set[str]] = {}
        self.pass_through_funcs: Dict[str, Set[int]] = {}
        self.callback_funcs: Dict[str, List[Tuple[int, int]]] = {}
        self.tool_wrappers: Dict[str, int] = {}
        self.cb_sanitized: Dict[Tuple[str, Tuple[int, int]], Set[str]] = {}

    def scope_of(self, at: int) -> Tuple[int, int]:
        best = (0, 10 ** 12)
        for a, b in self.scopes:
            if a <= at < b and (b - a) < (best[1] - best[0]):
                best = (a, b)
        return best

    @staticmethod
    def visible(spans, at: Optional[int]) -> bool:
        return bool(spans) and (at is None or any(a <= at < b for a, b in spans))

    def binding_scope_of(self, name: str, at: int, decl_kind: str = "") -> Tuple[int, int]:
        """Resolve lexical binding scope for `name` at offset `at`."""
        if decl_kind in ("let", "const"):
            scope = _tightest_indexed_span(self._blk_starts, self._blk_ends, self._blk_max_ends, at) or self.scope_of(at)
            seen = self._decl_seen.setdefault(name, set())
            if scope not in seen:
                seen.add(scope)
                self.decl_scopes.setdefault(name, []).append((scope[0], scope[1], decl_kind, at))
            return scope
        if decl_kind == "var":
            scope = self.scope_of(at)
            seen = self._decl_seen.setdefault(name, set())
            if scope not in seen:
                seen.add(scope)
                self.decl_scopes.setdefault(name, []).append((scope[0], scope[1], decl_kind, at))
            return scope
        decls = [(a, b) for a, b, _k, _p in self.decl_scopes.get(name, ()) if a <= at < b]
        return _tightest_span(decls, at) or self.scope_of(at)

    def _active_decl_scope(self, name: str, at: int) -> Optional[Tuple[int, int]]:
        decls = [
            (a, b)
            for a, b, kind, pos in self.decl_scopes.get(name, ())
            if a <= at < b and (kind == "var" or pos <= at)
        ]
        return _tightest_span(decls, at)

    def taint_at(self, at: Optional[int]) -> Dict[str, Set[str]]:
        out: Dict[str, Set[str]] = {}
        for name, by_scope in self.taint.items():
            if at is not None and name in self.decl_scopes:
                inner_decl = self._active_decl_scope(name, at)
                if inner_decl is not None:
                    inner_taint = _tightest_span(list(by_scope.keys()), at)
                    if inner_taint is not None and (inner_taint[1] - inner_taint[0]) < (inner_decl[1] - inner_decl[0]):
                        out[name] = set(by_scope[inner_taint])
                    elif inner_decl in by_scope:
                        out[name] = set(by_scope[inner_decl])
                    continue
            for (a, b), kinds in by_scope.items():
                if at is None or a <= at < b:
                    out[name] = out.get(name, set()) | kinds
        return out

    def add_taint(self, name: str, scope: Tuple[int, int], kinds: Set[str]) -> bool:
        current = self.taint.setdefault(name, {}).setdefault(scope, set())
        if kinds <= current:
            return False
        current |= kinds
        return True

    def sanitized_at(self, name: str, at: Optional[int]) -> Set[str]:
        by_scope = self.sanitized.get(name, {})
        if at is not None and name in self.decl_scopes:
            inner_decl = self._active_decl_scope(name, at)
            if inner_decl is not None:
                inner_san = _tightest_span(list(by_scope.keys()), at)
                if inner_san is not None and (inner_san[1] - inner_san[0]) < (inner_decl[1] - inner_decl[0]):
                    return set(by_scope[inner_san])
                return set(by_scope.get(inner_decl, ()))
        out: Set[str] = set()
        for (a, b), ctxs in by_scope.items():
            if at is None or a <= at < b:
                out |= ctxs
        return out

    def _strip_callee_sanitizers(self, code: str, bare: str, sink: str) -> Tuple[str, str]:
        if not sink or not self.func_sanitizers:
            return code, bare
        names = [n for n, sinks in self.func_sanitizers.items() if sink in sinks]
        if not names:
            return code, bare
        return _blank_calls(code, bare, _llm_call_re(frozenset(names)))

    def kinds(self, code: str, bare: str, at: Optional[int] = None, sink: str = "") -> Set[str]:
        c_clean, b_clean = self._strip_callee_sanitizers(code, bare, sink)
        c_clean, b_clean = _strip_sanitizer_calls(c_clean, b_clean, sink, self.noop_calls)
        k: Set[str] = set()
        if USER_SRC.search(c_clean):
            k.add("user")
        if LLM_SRC.search(c_clean):
            k.add("llm")
        if self.source_funcs:
            for m in finditer(CALL_SITE, b_clean):
                fname = m.group(1)
                if fname in self.source_funcs and (not sink or sink not in self.source_funcs[fname]):
                    k.add("user")
        for name, kinds in self.taint_at(at).items():
            if sink and sink in self.sanitized_at(name, at):
                continue
            if kinds - k and ident_re(name).search(b_clean):
                k |= kinds
        return k


def _split_top_level(text: str) -> List[str]:
    """Split `text` on commas outside `{}`, `[]`, and `()`."""
    parts: List[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_top_default(part: str) -> str:
    """Drop a top-level `= default` initializer from a destructuring entry."""
    depth = 0
    for i, ch in enumerate(part):
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth = max(0, depth - 1)
        elif ch == "=" and depth == 0:
            return part[:i].strip()
    return part.strip()


def _split_top_colon(part: str) -> Optional[Tuple[str, str]]:
    """Split an object-binding entry on its top-level `:`, or return None."""
    depth = 0
    for i, ch in enumerate(part):
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return part[:i].strip(), part[i + 1:].strip()
    return None


def _decl_names(target: str, depth: int = 0) -> List[str]:
    target = target.strip()
    if depth > 8 or not target:
        return []
    if target[:1] in "{[" and target[-1:] in "}]":
        names: List[str] = []
        for raw in _split_top_level(target[1:-1]):
            part = _strip_top_default(raw)
            if not part:
                continue
            if target[0] == "{":
                pair = _split_top_colon(part)
                if pair is not None:
                    rhs = _strip_top_default(pair[1])
                    if rhs[:1] in "{[":
                        names.extend(_decl_names(rhs, depth + 1))
                        continue
                    part = rhs
            elif part[:1] in "{[":
                names.extend(_decl_names(part, depth + 1))
                continue
            part = part.lstrip(".").strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                names.append(part)
        return names
    return [target]


def _scan_decls(bare: str) -> List[Tuple[List[str], int, int, bool, str, int]]:
    """Find const/let/var declarations including nested destructuring bindings and `for (const ... of ...)`."""
    out: List[Tuple[List[str], int, int, bool, str, int]] = []
    decl_kw = re.compile(r"\b(const|let|var)\s+")
    for m in finditer(decl_kw, bare):
        kind = m.group(1)
        decl_pos = m.start()
        pos = m.end()
        if pos >= len(bare):
            continue
        ch = bare[pos]
        if ch in "{[":
            close_i = match_close(bare, pos)
            if close_i < 0:
                continue
            target = bare[pos:close_i + 1]
            after = close_i + 1
            is_plain = False
        else:
            im = re.match(r"([A-Za-z_$][\w$]*)", bare[pos:])
            if not im:
                continue
            target = im.group(1)
            after = pos + im.end()
            is_plain = True
        tail = bare[after:min(len(bare), after + 120)]
        eq_m = re.match(r"\s*(?::[^=;\n]+?)?=(?![=>])", tail)
        if eq_m:
            rhs_start = after + eq_m.end()
            rhs_end = stmt_end(bare, rhs_start)
            out.append((_decl_names(target), rhs_start, rhs_end, is_plain, kind, decl_pos))
            continue
        of_m = re.match(r"\s*(?::[^;\n]+?)?\bof\s+", tail)
        if of_m:
            rhs_start = after + of_m.end()
            rhs_end = bare.find(")", rhs_start)
            if rhs_end > rhs_start:
                out.append((_decl_names(target), rhs_start, rhs_end, False, kind, decl_pos))
    return out


def _taint_array_cb(fs: FileState, cb_info: Tuple[List[str], int, int], match_text: str, kinds: Set[str]) -> bool:
    pnames, cb_a, cb_b = cb_info
    added = False
    for p in pnames[:2 if "reduce" in match_text else 1]:
        added |= fs.add_taint(p, (cb_a, cb_b), kinds)
    return added


@lru_cache(maxsize=8)
def _llm_call_re(names: frozenset) -> "re.Pattern[str]":
    """A call to any of `names`: one pattern, compiled once, instead of one per name on every route."""
    return re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, sorted(names))) + r")\s*\(")


_ENV_REF_BEFORE_RE = re.compile(
    r"(?:process|import\.meta|Deno)\.env(?:\.\s*|\[\s*['\"`]?)$|\benv\.\s*$|\bcreateClient\s*\([^;\n]{0,200}$",
    re.I,
)
_LOCALHOST_CMP_BEFORE_RE = re.compile(r"(?:\.(?:startsWith|includes|endsWith)\s*\(|[!=]==?)\s*$")
_NEW_URL_BASE_BEFORE_RE = re.compile(r"\bnew\s+URL\s*\([^;\n,]{1,120},\s*$")
_BASE_CONST_LINE_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*BASE[\w$]*)\s*=")
_LOC_HOSTNAME_RE = re.compile(r"\blocation\s*\.\s*hostname\b")


def _is_service_role_code_ref(code: str, bare: str, m: re.Match) -> bool:
    """True when a service-role identifier is a code reference rather than plain JSX copy."""
    if m.group(0) == "serviceRoleKey":
        return True
    lo = max(0, m.start() - 120)
    before = code[lo:m.start()]
    if _ENV_REF_BEFORE_RE.search(before):
        return True
    last_gt = before.rfind(">")
    last_lt = before.rfind("<")
    if last_gt > last_lt and before[max(0, last_gt - 1):last_gt] != "=":
        between = bare[lo + last_gt + 1:m.start()]
        if between.count("{") == between.count("}") and not re.search(r"['\"`]", before[last_gt + 1:]):
            after = code[m.end():m.end() + 120]
            if re.match(r"[^;\n{}]*<", after):
                return False
    return True


_HTML_ANCHOR_HREF_RE = re.compile(r"(?i)<a\b[^>]{0,200}\bhref\s*=\s*$")


_JS_SAFE_NEW_URL_RE = re.compile(r"""new\s+URL\s*\(\s*['"`]/(?!/)""")
_JS_URL_CLONE_RE = re.compile(
    r"\A(?:(?:[\w$.]{1,80}\.)?nextUrl\s*\.\s*clone\s*\(\s*\)|new\s+URL\s*\(\s*(?:req|request)\s*\.\s*url\s*\))"
)
_JS_ORIGIN_CHECK_RE = re.compile(r"\.\s*origin\s*(?:===|!==)")
_JS_REL_START_RE = re.compile(r"""\.startsWith\s*\(\s*['"]/(?!/)['"]\s*\)""")
_JS_DOUBLE_SLASH_RE = re.compile(r"""\.startsWith\s*\(\s*['"]//['"]\s*\)""")
_JS_SAFE_REL_RX_RE = re.compile(r"""/\^\\\/\[\^/\\\\\]""")


def _is_safe_js_redirect_target(fs: FileState, code: str, t_code: str, off: int) -> bool:
    if re.fullmatch(r"[A-Za-z_$][\w$]*", t_code):
        rhs = (fs.decl_rhs.get(t_code) or "").strip()
        if _JS_SAFE_NEW_URL_RE.match(rhs):
            return True
        if _JS_URL_CLONE_RE.match(rhs):
            win = code[max(0, off - 400):off]
            if re.search(rf"\b{re.escape(t_code)}\s*\.\s*pathname\s*=\s*['\"`]/(?!/)[^$`'\"]*['\"`]", win):
                return True
    before = code[max(0, off - 600):off]
    if _JS_ORIGIN_CHECK_RE.search(before):
        return True
    if _JS_REL_START_RE.search(before) and _JS_DOUBLE_SLASH_RE.search(before):
        if "includes" in before and "\\" in before:
            return True
    if _JS_SAFE_REL_RX_RE.search(before):
        return True
    return False


def _is_non_request_localhost(code: str, m: re.Match, line: str, is_html: bool = False) -> bool:
    """True when a localhost URL literal is used only for comparison, URL parsing base, or local host guard."""
    lo = max(0, m.start() - 160)
    before = code[lo:m.start()]
    if is_html and _HTML_ANCHOR_HREF_RE.search(code[max(0, m.start() - 220):m.start()]):
        return True
    if _LOCALHOST_CMP_BEFORE_RE.search(before) or _NEW_URL_BASE_BEFORE_RE.search(before):
        return True
    stmt_start = max(code.rfind(";", lo, m.start()) + 1, lo)
    if _LOC_HOSTNAME_RE.search(code[stmt_start:m.start()]):
        return True
    cm = _BASE_CONST_LINE_RE.search(line)
    if cm:
        var = re.escape(cm.group(1))
        if re.search(rf"\bnew\s+URL\s*\([^;\n,]{{1,120}},\s*{var}\s*\)", code) and not re.search(
            rf"\b(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?)\s*\(\s*{var}\b", code
        ):
            return True
    return False


def _is_anonymous_random_fallback(code: str, bare: str, pos: int) -> bool:
    line_start = bare.rfind("\n", 0, pos) + 1
    line_end = bare.find("\n", pos)
    if line_end == -1:
        line_end = len(bare)
    line = bare[line_start:line_end]
    if not re.search(r"(?i)token|secret|passw|otp|api_?key|reset|verif|nonce|salt|session|invite|magic", line):
        return True
    return bool(re.search(r"(?i)(?:\?\?|\|\|)\s*`?['\"]?anonymous[:_-]", code[line_start:line_end]))


class JsScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        self.files: List[FileState] = []
        self.func_index: Dict[str, List[Tuple[FileState, int, int]]] = {}
        self.llm_funcs: Set[str] = set()
        self.authed_files: Set[str] = set()
        self.routes: List[Route] = []
        deps = project.all_js_deps()
        self.mongo = bool(deps & {"mongoose", "mongodb"})
        self.server_framework = bool(deps & {"express", "fastify", "koa", "@koa/router", "koa-router", "restify", "polka"})
        self.mongo_sanitized = bool(deps & {"express-mongo-sanitize", "mongo-sanitize"})
        self.workspace_pkgs: Dict[str, Tuple[str, List[str], Dict[str, str]]] = {}
        self.ts_paths: List[Tuple[str, List[str]]] = []
        self.ts_base_urls: List[str] = []
        self.noop_defs: Set[Tuple[str, str]] = set()
        self.classes: Dict[Tuple[str, str], dict] = {}
        self.var_classes: Dict[Tuple[str, str], Tuple[str, str]] = {}
        self.factory_classes: Dict[Tuple[str, str], Tuple[str, str]] = {}
        self.func_summaries: Dict[Tuple[str, int, int], dict] = {}
        self.nest_global_guards = False
        self._init_module_resolution()

    @staticmethod
    def _strip_jsonc(text: str) -> str:
        # Remove // and /* */ comments outside JSON strings (good enough for tsconfig.json)
        out: List[str] = []
        i, n, in_str, esc = 0, len(text), False, False
        while i < n:
            ch = text[i]
            if in_str:
                out.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif text.startswith("//", i):
                nl = text.find("\n", i)
                i = n if nl < 0 else nl
            elif text.startswith("/*", i):
                end = text.find("*/", i + 2)
                i = n if end < 0 else end + 2
            else:
                out.append(ch)
                i += 1
        return re.sub(r",(\s*[}\]])", r"\1", "".join(out))

    def _init_module_resolution(self) -> None:
        from .files import _read
        from .store import loads_json

        tsconfig_by_rel: Dict[str, SourceFile] = {}
        for sf in self.p.files:
            base_name = sf.rel.rsplit("/", 1)[-1]
            if base_name == "package.json":
                pkg_dir = posixpath.dirname(sf.rel)
                _read(sf)
                if not sf.text:
                    continue
                try:
                    data = loads_json(sf.text)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not data["name"]:
                    continue
                entries: List[str] = []
                subpaths: Dict[str, str] = {}
                for field in ("source", "module", "main"):
                    val = data.get(field)
                    if isinstance(val, str) and val.strip():
                        entries.append(posixpath.normpath(posixpath.join(pkg_dir, val.strip())) if pkg_dir else posixpath.normpath(val.strip()))
                ex = data.get("exports")
                if isinstance(ex, str):
                    entries.insert(0, posixpath.normpath(posixpath.join(pkg_dir, ex)) if pkg_dir else posixpath.normpath(ex))
                elif isinstance(ex, dict):
                    for k, v in ex.items():
                        target_str = None
                        if isinstance(v, str):
                            target_str = v
                        elif isinstance(v, dict):
                            for cond in ("source", "import", "default", "require", "types"):
                                if isinstance(v.get(cond), str):
                                    target_str = v[cond]
                                    break
                        if isinstance(target_str, str) and target_str.strip():
                            norm_t = posixpath.normpath(posixpath.join(pkg_dir, target_str.strip())) if pkg_dir else posixpath.normpath(target_str.strip())
                            if k == ".":
                                entries.insert(0, norm_t)
                            elif k.startswith("./"):
                                subpaths[k[2:]] = norm_t
                self.workspace_pkgs[data["name"]] = (pkg_dir, entries, subpaths)
            elif base_name.endswith(".json") and (base_name.startswith("tsconfig") or base_name.startswith("jsconfig")):
                tsconfig_by_rel[sf.rel] = sf

        parsed_cfg: Dict[str, dict] = {}
        for rel, sf in tsconfig_by_rel.items():
            _read(sf)
            if not sf.text:
                continue
            try:
                cfg = loads_json(self._strip_jsonc(sf.text))
            except (ValueError, RecursionError):
                continue
            if isinstance(cfg, dict):
                parsed_cfg[rel] = cfg

        def _collect_ts_options(rel: str, seen: Set[str]) -> None:
            if len(seen) >= 4 or rel in seen:
                return
            cfg = parsed_cfg.get(rel)
            if cfg is None:
                return
            next_seen = seen | {rel}
            pkg_dir = posixpath.dirname(rel)
            ext = cfg.get("extends")
            if isinstance(ext, str) and ext.strip():
                raw_ext = ext.strip()
                base_cand = posixpath.normpath(posixpath.join(pkg_dir, raw_ext)) if pkg_dir else posixpath.normpath(raw_ext)
                for cand in (base_cand, f"{base_cand}.json"):
                    if cand in parsed_cfg:
                        _collect_ts_options(cand, next_seen)
                        break
            co = cfg.get("compilerOptions")
            if not isinstance(co, dict):
                return
            raw_base = co.get("baseUrl")
            base_dir = pkg_dir
            if isinstance(raw_base, str) and raw_base.strip():
                joined = posixpath.normpath(posixpath.join(pkg_dir, raw_base.strip())) if pkg_dir else posixpath.normpath(raw_base.strip())
                base_dir = "" if joined == "." else joined
                if base_dir and base_dir not in self.ts_base_urls:
                    self.ts_base_urls.append(base_dir)
            paths = co.get("paths")
            if isinstance(paths, dict):
                for pat, targets in paths.items():
                    if isinstance(pat, str) and isinstance(targets, list):
                        norm_targets = [
                            posixpath.normpath(posixpath.join(base_dir, t.strip())) if base_dir else posixpath.normpath(t.strip())
                            for t in targets if isinstance(t, str) and t.strip()
                        ]
                        if norm_targets and (pat, norm_targets) not in self.ts_paths:
                            self.ts_paths.append((pat, norm_targets))

        for rel in sorted(parsed_cfg):
            _collect_ts_options(rel, set())

    # ------------------------------------------------------------------ helpers
    def add(self, fs: FileState, rule: str, offset: int, msg: str, sev: str = "", taint: str = "", sink: str = "") -> None:
        """`taint` (user, llm, tool) attaches the common evidence shape; `sink` is a rule id or sink kind."""
        line = fs.sf.line_at(offset)
        ev = None
        if taint:
            call = re.match(r"[\w$.\s]*", fs.v.bare[offset:offset + 80])
            ev = make_evidence(taint, sink or rule, fs.sf.rel, line, re.sub(r"\s+", "", call.group(0) if call else "").lstrip("."))
        self.emit(Finding(rule, fs.sf.rel, line, msg, sev, fs.sf.line(line).strip(),
                          reachable=ev["reachability"] if ev else "unknown", evidence=ev))

    def is_client(self, sf: SourceFile, v: Views) -> bool:
        if sf.kind == "html":
            return True
        head = v.code[:600]
        if re.search(r"^\s*['\"]use client['\"]", head, re.M):
            return True
        if re.search(r"^\s*['\"]use server['\"]", head, re.M):
            return False
        if SERVER_PATH.search(sf.rel) or SERVER_IMPORT.search(v.code):
            return False
        if re.search(r"process\s*\.\s*env\s*\.\s*(?!NEXT_PUBLIC_|REACT_APP_|VITE_|EXPO_PUBLIC_|NODE_ENV\b)[A-Z]", v.code):
            return False
        ext = os.path.splitext(sf.rel)[1].lower()
        deps = self.p.js_deps(sf.rel)
        if ext in (".vue", ".svelte"):
            return True
        if "next" in deps:
            return bool(re.search(r"(?:^|/)pages/(?!api/)", sf.rel))
        if "@sveltejs/kit" in deps:
            return bool(re.search(r"(?:^|/)\+(?:page|layout)\.[jt]s$", sf.rel)) or ("/lib/" in sf.rel and "/server/" not in sf.rel)
        client_stack = {"vite", "react-scripts", "@vitejs/plugin-react", "@vitejs/plugin-react-swc", "@vitejs/plugin-vue",
                        "expo", "react-native", "@angular/core", "vue", "svelte", "solid-js", "preact", "parcel"}
        if deps & client_stack:
            return sf.rel.startswith(("src/", "app/", "components/")) or "/src/" in sf.rel or "/components/" in sf.rel
        return False

    def resolve_import(self, fs: FileState, spec: str) -> Optional[str]:
        bases: List[str] = []
        for pat, targets in self.ts_paths:
            if pat.endswith("*"):
                prefix = pat[:-1]
                if spec.startswith(prefix):
                    rest = spec[len(prefix):]
                    bases.extend(t.replace("*", rest, 1) for t in targets)
            elif spec == pat:
                bases.extend(targets)
        if spec.startswith("@/") or spec.startswith("~/"):
            sub = spec[2:]
            bases.extend(["src/" + sub, sub])
            bases.extend((b + "/" + sub if b else sub) for b in self.ts_base_urls)
        elif spec.startswith("."):
            bases.append(posixpath.normpath(posixpath.join(posixpath.dirname(fs.sf.rel), spec)))
        else:
            if spec in self.workspace_pkgs:
                pkg_dir, entries, _ = self.workspace_pkgs[spec]
                bases.extend(entries)
                for suffix in ("src/index", "index"):
                    bases.append(f"{pkg_dir}/{suffix}" if pkg_dir else suffix)
            else:
                for pkg_name, (pkg_dir, _entries, subpaths) in self.workspace_pkgs.items():
                    if spec.startswith(pkg_name + "/"):
                        rest = spec[len(pkg_name) + 1:]
                        if rest in subpaths:
                            bases.append(subpaths[rest])
                        for pat_k, pat_v in subpaths.items():
                            if pat_k.endswith("/*") and rest.startswith(pat_k[:-1]):
                                bases.append(pat_v.replace("*", rest[len(pat_k) - 1:], 1))
                        bases.append(f"{pkg_dir}/src/{rest}" if pkg_dir else f"src/{rest}")
                        bases.append(f"{pkg_dir}/{rest}" if pkg_dir else rest)
                for b in self.ts_base_urls:
                    bases.append(f"{b}/{spec}" if b else spec)
        if not bases:
            return None
        exts = ("", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", "/index.js", "/index.ts", "/index.tsx", "/index.jsx")
        for base in bases:
            for ext in exts:
                if self.p.get(base + ext):
                    return base + ext
            if base.endswith(".js"):
                for ts_ext in (".ts", ".tsx"):
                    cand = base[:-3] + ts_ext
                    if self.p.get(cand):
                        return cand
        return None

    def imports(self, fs: FileState) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for m in finditer(IMPORT_DEFAULT, fs.v.code):
            out[m.group(1)] = m.group(2)
        for m in finditer(REQUIRE, fs.v.code):
            out[m.group(1)] = m.group(2)
        for m in finditer(IMPORT_NAMED, fs.v.code):
            for part in m.group(1).split(","):
                name = part.split(" as ")[-1].strip()
                if name:
                    out[name] = m.group(2)
        return out

    def call_args(self, fs: FileState, open_paren: int) -> List[Tuple[str, str, int]]:
        close = match_close(fs.v.bare, open_paren)
        if close < 0:
            return []
        return [(fs.v.code[a:b], fs.v.bare[a:b], a) for a, b in split_args(fs.v.bare, open_paren + 1, close)]

    # --------------------------------------------------------------------- run
    def run(self) -> List[Route]:
        for sf in self.p.files:
            if sf.kind in ("js", "html") and sf.text is not None:
                GUARD.run(sf.rel, "JavaScript lexing", self._load, sf)
        for fs in self.files:
            GUARD.run(fs.sf.rel, "function index", self.index_functions, fs)
        GUARD.run("<project>", "JavaScript classes", self.compute_classes)
        GUARD.run("<project>", "JavaScript noop sanitizers", self.compute_noop_sanitizers)
        GUARD.run("<project>", "JavaScript function summaries", self.compute_func_summaries)
        GUARD.run("<project>", "JavaScript call graph", self.compute_llm_funcs)
        for fs in self.files:
            GUARD.run(fs.sf.rel, "data flow", self.compute_taint, fs)
        self.injected: Set[tuple] = set()
        GUARD.run("<project>", "JavaScript calls", self.follow_calls)
        GUARD.run("<project>", "middleware and router mounts", self.compute_mount_auth)
        if GUARD.memo is not None:  # what the checks read besides their own file (see guard.NEEDS_CONTEXT)
            GUARD.sink("js routes", self.routes)
            GUARD.memo.context["JavaScript checks"] = (
                frozenset(self.llm_funcs), frozenset(self.authed_files), self.mongo, self.mongo_sanitized,
                H.CUSTOM.signature(), frozenset(self.injected), self.nest_global_guards,
                frozenset((k, frozenset(v["returns_safe_for"])) for k, v in self.func_summaries.items()),
                frozenset((k, frozenset(v["returns_source"])) for k, v in self.func_summaries.items()),
            )
        for fs in self.files:
            if not fs.sf.is_test:
                GUARD.run(fs.sf.rel, "JavaScript checks", self._check_file, fs)
        GUARD.run("<project>", "Express router prefixes", self.resolve_prefixes)
        return self.routes

    def resolve_prefixes(self) -> None:
        """Express: `app.use('/api/users', usersRouter)` where usersRouter is an `express.Router()` of this file
        or imported from a project file, also through nested routers. Routes on a router get the prefix; a router
        mounted twice, not at all, or with a prefix that is not a string literal keeps its own paths, unresolved."""
        by_rel = {fs.sf.rel: fs for fs in self.files}
        routers: Dict[str, Set[str]] = {}  # file -> its router variables
        for fs in self.files:
            for m in finditer(ROUTER_DEF, fs.v.code):
                routers.setdefault(fs.sf.rel, set()).add(m.group(1))
        mounts: Dict[Tuple[str, str], List[Tuple[Optional[Tuple[str, str]], Optional[str]]]] = {}
        for fs in self.files:
            imports = None
            for m in finditer(USE_CALL, fs.v.bare):
                args = self.call_args(fs, m.end() - 1)
                if len(args) < 2:
                    continue
                first = args[0][0].strip()
                prefix = first[1:-1] if is_static_string(first) and "${" not in first else None
                if prefix is None and not first.startswith(("'", '"', "`")):
                    continue  # app.use(middleware): no path
                child_name = args[-1][0].strip()
                if not re.fullmatch(r"[A-Za-z_$][\w$]*", child_name):
                    continue
                child = None
                if child_name in routers.get(fs.sf.rel, set()):
                    child = (fs.sf.rel, child_name)
                else:
                    imports = imports if imports is not None else self.imports(fs)
                    target = self._resolve_imported_module(fs, child_name, imports, by_rel)
                    if target in routers and len(routers[target]) == 1:
                        child = (target, next(iter(routers[target])))
                if child is None:
                    continue
                parent_obj = m.group(1)
                parent = (fs.sf.rel, parent_obj) if parent_obj in routers.get(fs.sf.rel, set()) else None
                mounts.setdefault(child, []).append((parent, prefix))

        def full(router: Tuple[str, str], depth: int = 0) -> Optional[str]:
            found = mounts.get(router, [])
            if len(found) != 1 or depth > 8 or found[0][1] is None:
                return None
            parent, prefix = found[0]
            base = "" if parent is None else full(parent, depth + 1)
            return None if base is None else join_path(base, prefix or "")

        for r in self.routes:
            if r.framework != "express":
                r.prefix_resolved = True  # type: ignore[attr-defined]  # file-based and other frameworks
                continue
            fs_route = by_rel.get(r.file)
            line = fs_route.sf.line(r.line) if fs_route else ""
            m_route = ROUTE_CALL.search(line)
            obj = m_route.group(1) if m_route else None
            if obj and obj in routers.get(r.file, set()):
                prefix = full((r.file, obj))
                if prefix is not None:
                    r.path = join_path(prefix, r.path)
                r.prefix_resolved = prefix is not None  # type: ignore[attr-defined]
            else:
                r.prefix_resolved = True  # type: ignore[attr-defined]  # on the app itself

    def _load(self, sf: SourceFile) -> None:
        v = sf.cache.get("js_views")
        if v is None:
            src = sf.text or ""
            v = js_views(blank_html_code_blocks(src) if sf.kind == "html" else src)
        sf.cache["views"] = sf.cache["js_views"] = v
        sf.is_client = self.is_client(sf, v)
        cached = sf.cache.get("js_state")
        signature = H.CUSTOM.signature()
        if isinstance(cached, tuple) and cached[0] == signature:
            fs = cached[1]
            fs.handled = set()  # per scan: which sinks this scan already reported
        else:
            fs = FileState(sf, v)
            sf.cache["js_state"] = (signature, fs)
        if not fs.is_framework and self.server_framework and ROUTER_PARAM.search(v.code):
            fs.is_framework = True  # routes registered on an app passed in: `module.exports = (app, db) => { app.get(...) }`
        self.files.append(fs)

    def _check_file(self, fs: FileState) -> None:
        self.check_tools(fs)
        self.check_sinks(fs)
        self.check_html_sinks(fs)
        self.check_llm(fs)
        self.check_misc(fs)
        self.check_comments(fs)
        self.extract_routes(fs)

    # ------------------------------------------------------------- indexing
    def index_functions(self, fs: FileState) -> None:
        if fs.defs is not None:
            for name, a, b in fs.defs:
                self.func_index.setdefault(name, []).append((fs, a, b))
            return
        defs: List[Tuple[str, int, int]] = []
        self._index_functions(fs, defs)
        fs.defs = defs
        for name, a, b in defs:
            self.func_index.setdefault(name, []).append((fs, a, b))

    @staticmethod
    def _js_lang(rel: str) -> Optional[str]:
        low = rel.lower()
        if low.endswith(".tsx"):
            return "tsx"
        if low.endswith((".ts", ".mts", ".cts")):
            return "ts"
        if low.endswith((".js", ".mjs", ".cjs", ".jsx")):
            return "js"
        return None

    def _index_functions(self, fs: FileState, defs: List[Tuple[str, int, int]]) -> None:
        bare = fs.v.bare
        lang = self._js_lang(fs.sf.rel)
        parsed = parse.js_functions(lang, fs.sf.text or "") if lang else None
        if parsed is not None:
            for name, a, po, pc, b in parsed:
                if name in NOT_FUNC or not bare[a:a + 1].strip():
                    continue
                defs.append((name, a, b))
                fs.scopes.append((a, b))
                if po >= 0 and pc >= po:
                    fs.param_spans[(a, b)] = (po, pc)
            return
        for rx in FUNC_DEFS:
            for m in finditer(rx, bare):
                name = m.group(1)
                if name in NOT_FUNC:
                    continue
                start = m.end()
                if bare[m.end() - 1] == "(":
                    close = match_close(bare, m.end() - 1)
                    if close < 0:
                        continue
                    start = close + 1
                k = start
                while k < len(bare) and bare[k] in " \t\n:=>":
                    k += 1
                if bare[m.end() - 1] == "{":
                    k = m.end() - 1
                elif k < len(bare) and bare[k] != "{":
                    # skip a TS return type annotation up to the body brace
                    brace = bare.find("{", k)
                    nl = bare.find("\n", k)
                    if brace != -1 and (nl == -1 or brace <= nl):
                        k = brace
                if k < len(bare) and bare[k] == "{":
                    end = match_close(bare, k)
                else:
                    end = stmt_end(bare, k)
                if end > m.start():
                    defs.append((name, m.start(), end + 1))
                    fs.scopes.append((m.start(), end + 1))

    def body_of(self, name: str, near: Optional[FileState] = None) -> Optional[str]:
        defs = self.func_index.get(name.split(".")[-1])
        if not defs:
            return None
        from .files import _read

        for fs, _a, _b in defs:
            _read(fs.sf)  # which definition is picked depends on every file that defines the name
        if near is not None:
            for fs, a, b in defs:
                if fs is near:
                    return fs.v.code[a:b]
        if len(defs) == 1:
            fs, a, b = defs[0]
            return fs.v.code[a:b]
        if near is not None and "." in name:
            spec = self.imports(near).get(name.split(".")[0])
            target = self.resolve_import(near, spec) if spec else None
            for fs, a, b in defs:
                if fs.sf.rel == target:
                    return fs.v.code[a:b]
        return None

    _NOOP_REJECT = re.compile(
        r"\b(?:if|else|switch|try|catch|throw|for|while|replace|replaceAll|test|match|exec"
        r"|parseInt|parseFloat|Number|Boolean|sanitize|escape|encode|decode|DOMPurify|validator|parse|safeParse|isNaN)\b"
    )

    def _is_noop_def(self, fs: FileState, a: int, b: int) -> bool:
        params = self._params(fs, a, b)
        pnames = {p for grp in params for p in grp}
        if not pnames:
            return False
        raw, bare = fs.v.code, fs.v.bare
        span = fs.param_spans.get((a, b))
        start_rel = (span[1] - a + 1) if span and span[1] >= a else 0
        sub_b = bare[a:b]
        brace_rel = sub_b.find("{", start_rel)
        arrow_rel = sub_b.find("=>", start_rel)

        def _is_cosmetic_expr(expr: str, known: Set[str]) -> bool:
            cur = expr.strip()
            for _ in range(8):
                if cur.startswith("(") and cur.endswith(")"):
                    cur = cur[1:-1].strip()
                    continue
                if cur.startswith("`${") and cur.endswith("}`"):
                    cur = cur[3:-2].strip()
                    continue
                if cur.startswith("String(") and cur.endswith(")"):
                    cur = cur[7:-1].strip()
                    continue
                m = re.match(r"^(.*)\.(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase)\s*\(\s*\)$", cur, re.S)
                if m:
                    cur = m.group(1).strip()
                    continue
                break
            return cur in known

        if arrow_rel != -1 and (brace_rel == -1 or arrow_rel < brace_rel):
            expr = raw[a + arrow_rel + 2:b].strip().rstrip(";").strip()
            if not expr or self._NOOP_REJECT.search(expr):
                return False
            return _is_cosmetic_expr(expr, pnames)
        if brace_rel == -1:
            return False
        close = match_close(bare, a + brace_rel)
        if close <= a + brace_rel:
            return False
        body = raw[a + brace_rel + 1:close].strip()
        if not body or self._NOOP_REJECT.search(body):
            return False
        stmts = [s.strip() for s in re.split(r"[;\n]+", body) if s.strip()]
        if not stmts:
            return False
        known = set(pnames)
        for idx, stmt in enumerate(stmts):
            if stmt.startswith("return "):
                return idx == len(stmts) - 1 and _is_cosmetic_expr(stmt[7:], known)
            if idx == len(stmts) - 1:
                return False
            m_as = re.match(r"^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.+)$", stmt)
            if m_as and _is_cosmetic_expr(m_as.group(2), known):
                known.add(m_as.group(1))
            else:
                return False
        return False

    def compute_noop_sanitizers(self) -> None:
        self.noop_defs.clear()
        by_rel = {fs.sf.rel: fs for fs in self.files}
        for fs in self.files:
            for name, a, b in fs.defs or ():
                if self._is_noop_def(fs, a, b):
                    self.noop_defs.add((fs.sf.rel, name))
        noop_by_file: Dict[str, Set[str]] = {}
        for rel, name in self.noop_defs:
            noop_by_file.setdefault(rel, set()).add(name)
        for fs in self.files:
            local_noops = set(noop_by_file.get(fs.sf.rel, ()))
            for m in finditer(IMPORT_NAMED, fs.v.code):
                target = self.resolve_import(fs, m.group(2))
                if target in by_rel:
                    for part in m.group(1).split(","):
                        bits = [x.strip() for x in part.split(" as ")]
                        orig = bits[0].replace("type ", "").strip()
                        alias = bits[-1]
                        resolved = self._resolve_export(by_rel[target], orig, by_rel)
                        if resolved is not None and (resolved[0].sf.rel, resolved[3]) in self.noop_defs:
                            local_noops.add(alias)
            for _imp_name, spec in self.imports(fs).items():
                target = self.resolve_import(fs, spec)
                if target and target in noop_by_file:
                    local_noops |= noop_by_file[target]
            fs.noop_calls = local_noops

    def _file_import_bindings(
        self, fs: FileState, by_rel: Dict[str, "FileState"]
    ) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, str], Dict[str, str]]:
        """Return (named_map, default_map, ns_map) for `fs`."""
        code = fs.v.code
        named: Dict[str, Tuple[str, str]] = {}
        defaults: Dict[str, str] = {}
        namespaces: Dict[str, str] = {}
        for m in finditer(IMPORT_DEFAULT, code):
            target = self.resolve_import(fs, m.group(2))
            if target in by_rel:
                defaults[m.group(1)] = target
        for m in finditer(IMPORT_NS, code):
            target = self.resolve_import(fs, m.group(2))
            if target in by_rel:
                namespaces[m.group(1)] = target
        for m in finditer(REQUIRE, code):
            target = self.resolve_import(fs, m.group(2))
            if target in by_rel:
                namespaces[m.group(1)] = target
                defaults.setdefault(m.group(1), target)
        for m in finditer(IMPORT_NAMED, code):
            target = self.resolve_import(fs, m.group(2))
            if target in by_rel:
                for part in m.group(1).split(","):
                    bits = [x.strip() for x in part.split(" as ")]
                    orig = bits[0].replace("type ", "").strip()
                    alias = bits[-1]
                    if orig and alias:
                        named[alias] = (target, orig)
        return named, defaults, namespaces

    def _resolve_imported_module(
        self, fs: FileState, local_name: str, imports: Dict[str, str], by_rel: Dict[str, "FileState"]
    ) -> Optional[str]:
        spec = imports.get(local_name)
        if not spec:
            return None
        target = self.resolve_import(fs, spec)
        if target not in by_rel:
            return None
        named, defaults, _ = self._file_import_bindings(fs, by_rel)
        if local_name in named:
            return self._resolve_module_file(by_rel[named[local_name][0]], named[local_name][1], by_rel)
        if local_name in defaults:
            return self._resolve_module_file(by_rel[defaults[local_name]], "default", by_rel)
        return target

    def _resolve_module_file(
        self, fs: FileState, name: str, by_rel: Dict[str, "FileState"],
        seen: Optional[Set[Tuple[str, str]]] = None, depth: int = 0
    ) -> Optional[str]:
        """Follow barrel re-exports to the file defining/exporting `name` (even non-function values)."""
        seen = seen if seen is not None else set()
        if depth > 4 or (fs.sf.rel, name) in seen:
            return fs.sf.rel
        seen.add((fs.sf.rel, name))
        for m in finditer(EXPORT_FROM_NAMED, fs.v.code):
            target = self.resolve_import(fs, m.group(2))
            if target not in by_rel:
                continue
            for part in m.group(1).split(","):
                bits = [x.strip() for x in part.split(" as ")]
                orig = bits[0].replace("type ", "").strip()
                exported = bits[-1]
                if exported == name and orig:
                    return self._resolve_module_file(by_rel[target], orig, by_rel, seen, depth + 1)
        return fs.sf.rel

    def _resolve_default_export(
        self, fs: FileState, by_rel: Dict[str, "FileState"],
        seen: Optional[Set[Tuple[str, str]]] = None, depth: int = 0
    ) -> Optional[Tuple["FileState", int, int, str]]:
        seen = seen if seen is not None else set()
        if depth > 3 or (fs.sf.rel, "default") in seen:
            return None
        seen.add((fs.sf.rel, "default"))
        code, bare = fs.v.code, fs.v.bare
        m_fn = EXPORT_DEFAULT_FN.search(code)
        if m_fn:
            fn_name = m_fn.group(1) or "default"
            if m_fn.group(1):
                span = next(((a, b) for n, a, b in fs.defs or [] if n == fn_name and a >= m_fn.start()), None)
                if span is not None:
                    return fs, span[0], span[1], fn_name
            brace = bare.find("{", m_fn.end() - 1)
            end = match_close(bare, brace) if brace >= 0 else -1
            if end > m_fn.start():
                return fs, m_fn.start(), end + 1, fn_name
        m_id = EXPORT_DEFAULT_IDENT.search(code)
        if m_id:
            ident = m_id.group(1)
            span = next(((a, b) for n, a, b in fs.defs or [] if n == ident), None)
            if span is not None:
                return fs, span[0], span[1], ident
            named, defaults, _ = self._file_import_bindings(fs, by_rel)
            if ident in named:
                return self._resolve_export(by_rel[named[ident][0]], named[ident][1], by_rel, seen, depth + 1)
            if ident in defaults:
                return self._resolve_default_export(by_rel[defaults[ident]], by_rel, seen, depth + 1)
        for m in finditer(EXPORT_FROM_NAMED, code):
            target = self.resolve_import(fs, m.group(2))
            if target not in by_rel:
                continue
            for part in m.group(1).split(","):
                bits = [x.strip() for x in part.split(" as ")]
                orig = bits[0].replace("type ", "").strip()
                if bits[-1] == "default" and orig:
                    got = self._resolve_export(by_rel[target], orig, by_rel, seen, depth + 1)
                    if got is not None:
                        return got
        return None

    def _resolve_export(self, fs: FileState, name: str, by_rel: Dict[str, "FileState"],
                        seen: Optional[Set[Tuple[str, str]]] = None, depth: int = 0) -> Optional[Tuple["FileState", int, int, str]]:
        seen = seen if seen is not None else set()
        if name == "default":
            return self._resolve_default_export(fs, by_rel, seen, depth)
        if depth > 3 or (fs.sf.rel, name) in seen:
            return None
        seen.add((fs.sf.rel, name))
        span = next(((a, b) for n, a, b in fs.defs or [] if n == name), None)
        if span is not None:
            return fs, span[0], span[1], name
        for m in finditer(CJS_EXPORTS_PROP, fs.v.code):
            if m.group(1) == name:
                local_span = next(((a, b) for n, a, b in fs.defs or [] if n == m.group(2)), None)
                if local_span is not None:
                    return fs, local_span[0], local_span[1], m.group(2)
        for m in finditer(CJS_EXPORTS_OBJ, fs.v.code):
            close = match_close(fs.v.bare, m.end() - 1)
            if close > m.end() - 1:
                for item in fs.v.code[m.end():close].split(","):
                    kv = [p.strip() for p in item.split(":", 1)]
                    key = kv[0]
                    val = kv[1] if len(kv) == 2 else key
                    if key == name and re.fullmatch(r"[A-Za-z_$][\w$]*", val):
                        local_span = next(((a, b) for n, a, b in fs.defs or [] if n == val), None)
                        if local_span is not None:
                            return fs, local_span[0], local_span[1], val
        for m in finditer(EXPORT_FROM_NAMED, fs.v.code):
            target = self.resolve_import(fs, m.group(2))
            if target not in by_rel:
                continue
            for part in m.group(1).split(","):
                bits = [x.strip() for x in part.split(" as ")]
                orig = bits[0].replace("type ", "").strip()
                exported = bits[-1]
                if exported == name and orig:
                    got = self._resolve_export(by_rel[target], orig, by_rel, seen, depth + 1)
                    if got is not None:
                        return got
        for m in finditer(EXPORT_STAR, fs.v.code):
            target = self.resolve_import(fs, m.group(1))
            if target in by_rel:
                got = self._resolve_export(by_rel[target], name, by_rel, seen, depth + 1)
                if got is not None:
                    return got
        return None

    def compute_classes(self) -> None:
        """Index ES/TS classes, inheritance, constructor DI fields, `new Class()` vars, singletons, and factories."""
        self.classes.clear()
        self.var_classes.clear()
        self.factory_classes.clear()
        by_rel = {fs.sf.rel: fs for fs in self.files}
        for fs in self.files:
            code, bare = fs.v.code, fs.v.bare
            for m in finditer(CLASS_DEF, bare):
                cls_name = m.group(1)
                base_name = m.group(2)
                brace = m.end() - 1
                end = match_close(bare, brace)
                if end <= brace:
                    continue
                methods: Dict[str, Tuple[FileState, int, int]] = {}
                for dname, da, db in fs.defs or ():
                    if brace <= da < db <= end + 1 and dname != cls_name:
                        methods.setdefault(dname, (fs, da, db))
                ctor_fields: Dict[str, str] = {}
                cm = re.search(r"\bconstructor\s*\(", bare[brace:end])
                if cm:
                    po = brace + cm.end() - 1
                    pc = match_close(bare, po)
                    ctor_sig = code[po + 1:pc] if pc > po else ""
                    param_types: Dict[str, str] = {}
                    for part in ctor_sig.split(","):
                        pm = re.search(
                            r"(?:\b(?:private|protected|public|readonly)\b\s+)*([A-Za-z_$][\w$]*)\s*(?:\?\s*)?:\s*([A-Za-z_$][\w$]*)",
                            part,
                        )
                        if pm:
                            param_types[pm.group(1)] = pm.group(2)
                            if re.search(r"\b(?:private|protected|public|readonly)\b", part):
                                ctor_fields[pm.group(1)] = pm.group(2)
                    c_brace = bare.find("{", pc, end) if pc > po else -1
                    cb_end = match_close(bare, c_brace) if c_brace >= 0 else -1
                    cbody = code[c_brace + 1:cb_end] if cb_end > c_brace else ""
                    for fm in re.finditer(r"\bthis\.([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+([A-Za-z_$][\w$]*)\s*\(|([A-Za-z_$][\w$]*)\s*;)", cbody):
                        if fm.group(2):
                            ctor_fields[fm.group(1)] = fm.group(2)
                        elif fm.group(3) and fm.group(3) in param_types:
                            ctor_fields[fm.group(1)] = param_types[fm.group(3)]
                self.classes[(fs.sf.rel, cls_name)] = {
                    "fs": fs, "start": m.start(), "end": end + 1, "base_name": base_name,
                    "base_key": None, "methods": methods, "ctor_fields": ctor_fields,
                }

        def _find_class(fs: FileState, cname: str) -> Optional[Tuple[str, str]]:
            if (fs.sf.rel, cname) in self.classes:
                return fs.sf.rel, cname
            named, defaults, _ = self._file_import_bindings(fs, by_rel)
            if cname in named:
                rel, orig = named[cname]
                rel = self._resolve_module_file(by_rel[rel], orig, by_rel) or rel
                if (rel, orig) in self.classes:
                    return rel, orig
            if cname in defaults:
                rel = self._resolve_module_file(by_rel[defaults[cname]], "default", by_rel) or defaults[cname]
                for (r, cn) in self.classes:
                    if r == rel:
                        return r, cn
            return None

        for (_rel, _cname), info in self.classes.items():
            if info["base_name"]:
                info["base_key"] = _find_class(info["fs"], info["base_name"])

        for fs in self.files:
            for m in finditer(NEW_ASSIGN, fs.v.code):
                cls_key = _find_class(fs, m.group(2))
                if cls_key is not None:
                    self.var_classes[(fs.sf.rel, m.group(1))] = cls_key
            for fname, a, b in fs.defs or ():
                rm = re.search(r"\breturn\s+new\s+([A-Za-z_$][\w$]*)\s*\(", fs.v.code[a:b])
                if rm:
                    cls_key = _find_class(fs, rm.group(1))
                    if cls_key is not None:
                        self.factory_classes[(fs.sf.rel, fname)] = cls_key

        for _ in range(3):
            for fs in self.files:
                named, _, _ = self._file_import_bindings(fs, by_rel)
                for alias, (target, orig) in named.items():
                    resolved_rel = self._resolve_module_file(by_rel[target], orig, by_rel) or target
                    if (resolved_rel, orig) in self.var_classes:
                        self.var_classes[(fs.sf.rel, alias)] = self.var_classes[(resolved_rel, orig)]
                    if (resolved_rel, orig) in self.factory_classes:
                        self.factory_classes[(fs.sf.rel, alias)] = self.factory_classes[(resolved_rel, orig)]

    def _resolve_class_method(self, cls_key: Tuple[str, str], method: str, depth: int = 0) -> Optional[Tuple[FileState, int, int]]:
        if depth > 4:
            return None
        info = self.classes.get(cls_key)
        if info is None:
            return None
        hit = info["methods"].get(method)
        if hit is not None:
            return hit
        if info["base_key"]:
            return self._resolve_class_method(info["base_key"], method, depth + 1)
        return None

    def compute_func_summaries(self) -> None:
        """Compute lightweight per-function return-sanitizer, request-source, callback, and tool-wrapper summaries."""
        self.func_summaries.clear()
        by_rel = {fs.sf.rel: fs for fs in self.files}
        all_sinks = {"nosql", *SINK_SANITIZERS}
        coerced_rx = re.compile(
            r"^\s*(?:Number|parseInt|parseFloat|BigInt|Boolean|Math\.\w+)\s*\([^;\n]+\)\s*$"
            r"|^\s*\+\s*[A-Za-z_$][\w$.]*(?:\s*\(\s*[^;\n]+\s*\))?\s*$"
        )

        def _return_exprs(fs: FileState, a: int, b: int) -> List[Tuple[str, str]]:
            raw, bare = fs.v.code, fs.v.bare
            span = fs.param_spans.get((a, b))
            start_rel = (span[1] - a + 1) if span and span[1] >= a else 0
            sub_b = bare[a:b]
            brace_rel = sub_b.find("{", start_rel)
            arrow_rel = sub_b.find("=>", start_rel)
            if arrow_rel != -1 and (brace_rel == -1 or arrow_rel < brace_rel):
                expr_c = raw[a + arrow_rel + 2:b].strip().rstrip(";").strip()
                expr_b = bare[a + arrow_rel + 2:b].strip().rstrip(";").strip()
                return [(expr_c, expr_b)] if expr_c else []
            if brace_rel == -1:
                return []
            close = match_close(bare, a + brace_rel)
            if close <= a + brace_rel:
                return []
            body_c = raw[a + brace_rel + 1:close]
            body_b = bare[a + brace_rel + 1:close]
            exprs: List[Tuple[str, str]] = []
            for rm in re.finditer(r"\breturn\s+", body_b):
                end = stmt_end(body_b, rm.end())
                ec = body_c[rm.end():end].strip().rstrip(";").strip()
                eb = body_b[rm.end():end].strip().rstrip(";").strip()
                if ec:
                    exprs.append((ec, eb))
            return exprs

        for fs in self.files:
            for _fname, a, b in fs.defs or ():
                params = self._params(fs, a, b)
                pnames = [p for grp in params for p in grp]
                exprs = _return_exprs(fs, a, b)
                ret_safe: Set[str] = set()
                if exprs:
                    safe_sets: List[Set[str]] = []
                    for ec, eb in exprs:
                        cur_safe: Set[str] = set()
                        if coerced_rx.match(eb) or (
                            re.search(UNIVERSAL_SANITIZER, ec) and not _has_real_sanitizer(ec, eb, "", fs.noop_calls) ^ _has_real_sanitizer(ec, eb, "", fs.noop_calls)
                        ):
                            if _has_real_sanitizer(ec, eb, "", fs.noop_calls) or coerced_rx.match(eb):
                                cur_safe = set(all_sinks)
                        if cur_safe != all_sinks:
                            for s in all_sinks:
                                if _has_real_sanitizer(ec, eb, s, fs.noop_calls):
                                    cur_safe.add(s)
                        safe_sets.append(cur_safe)
                    ret_safe = set.intersection(*safe_sets) if safe_sets else set()

                ret_src: Set[str] = set()
                ret_src_safe: Set[str] = set()
                src_rx_extra = None
                if pnames:
                    joined = "|".join(re.escape(p) for p in pnames)
                    src_rx_extra = re.compile(rf"\b(?:{joined})\s*\.\s*(?:body|query|params|headers|cookies|files?|nextUrl)\b")
                for ec, eb in exprs:
                    if USER_SRC.search(ec) or (src_rx_extra is not None and src_rx_extra.search(ec)):
                        ret_src.add("user")
                        ret_src_safe = {s for s in all_sinks if _has_real_sanitizer(ec, eb, s, fs.noop_calls)}
                if ret_src:
                    ret_safe = set()

                ret_param_idxs: Set[int] = set()
                if ret_safe != all_sinks:
                    for i, grp in enumerate(params):
                        for p in grp:
                            rxp = ident_re(p)
                            if any(rxp.search(eb) for _ec, eb in exprs):
                                ret_param_idxs.add(i)

                cb_flows: List[Tuple[int, int]] = []
                body_b = fs.v.bare[a:b]
                for j, grp in enumerate(params):
                    for cb_name in grp:
                        for cm in finditer(rf"(?<![\w$.]){re.escape(cb_name)}\s*\(", body_b):
                            c_args = split_args(body_b, cm.end(), max(cm.end(), match_close(body_b, cm.end() - 1)))
                            for ax, ay in c_args:
                                arg_b = body_b[ax:ay]
                                for i, sgrp in enumerate(params):
                                    if i != j and any(ident_re(sp).search(arg_b) for sp in sgrp):
                                        cb_flows.append((i, j))

                tool_idx: Optional[int] = None
                for tm in finditer(TOOL_REGISTRATION, body_b):
                    t_open = body_b.find("(", tm.start(), tm.end() + 1)
                    t_close = match_close(body_b, t_open) if t_open >= 0 else -1
                    if t_close > t_open:
                        for ax, ay in split_args(body_b, t_open + 1, t_close):
                            t_arg = body_b[ax:ay].strip()
                            for j, grp in enumerate(params):
                                if t_arg in grp:
                                    tool_idx = j
                                    break
                        if tool_idx is not None:
                            break

                self.func_summaries[(fs.sf.rel, a, b)] = {
                    "returns_safe_for": ret_safe,
                    "returns_source": ret_src,
                    "return_source_safe": ret_src_safe,
                    "returns_param": ret_param_idxs,
                    "callback_flows": cb_flows,
                    "tool_wrapper_param": tool_idx,
                }

        def _bind_summary(dst_fs: FileState, local_name: str, target_fs: FileState, sa: int, sb: int) -> None:
            summ = self.func_summaries.get((target_fs.sf.rel, sa, sb))
            if not summ:
                return
            if summ["returns_safe_for"]:
                dst_fs.func_sanitizers[local_name] = set(summ["returns_safe_for"])
            if summ["returns_source"]:
                dst_fs.source_funcs[local_name] = set(summ["return_source_safe"])
            if summ["returns_param"]:
                dst_fs.pass_through_funcs[local_name] = set(summ["returns_param"])
            if summ["callback_flows"]:
                dst_fs.callback_funcs[local_name] = list(summ["callback_flows"])
            if summ["tool_wrapper_param"] is not None:
                dst_fs.tool_wrappers[local_name] = summ["tool_wrapper_param"]

        for fs in self.files:
            fs.func_sanitizers = {}
            fs.source_funcs = {}
            fs.pass_through_funcs = {}
            fs.callback_funcs = {}
            fs.tool_wrappers = {}

            for name, a, b in fs.defs or ():
                _bind_summary(fs, name, fs, a, b)
            named, defaults, _ = self._file_import_bindings(fs, by_rel)
            for alias, (target, orig) in named.items():
                resolved = self._resolve_export(by_rel[target], orig, by_rel)
                if resolved is not None:
                    _bind_summary(fs, alias, resolved[0], resolved[1], resolved[2])
            for alias, target in defaults.items():
                resolved = self._resolve_default_export(by_rel[target], by_rel)
                if resolved is not None:
                    _bind_summary(fs, alias, resolved[0], resolved[1], resolved[2])

    @staticmethod
    def _is_auth_guard_body(body: str) -> bool:
        if H.AUTH_EVIDENCE.search(body) or H.ADMIN_ROLE_EVIDENCE.search(body):
            return True
        if re.search(r"\b40[13]\b|\bUnauthorized\w*|\bForbidden\w*", body) and re.search(
                r"\b(?:req|request|context|ctx|headers|authorization|cookie|session|token|user|auth)\b", body, re.I):
            return True
        return False

    def _middleware_auth_status(self, fs: FileState, expr: str, by_rel: Dict[str, "FileState"]) -> bool:
        """Determine whether middleware/guard expression `expr` enforces authentication."""
        not_auth = re.compile(r"(?:session|cookieSession|expressSession|passport\s*\.\s*(?:initialize|session))\s*\(")
        if not expr.strip():
            return False
        if H.CUSTOM.is_auth(expr):
            return True
        named, defaults, _ = self._file_import_bindings(fs, by_rel)
        local_defs = {n: (a, b) for n, a, b in fs.defs or ()}
        tokens = re.findall(r"\b([A-Za-z_$][\w$]*)\b", expr)
        for tok in tokens:
            if tok in ("new", "async", "function", "return", "true", "false", "null", "undefined",
                       "req", "res", "next", "useGlobalGuards", "UseGuards", "APP_GUARD", "provide"):
                continue
            body: Optional[str] = None
            if tok in local_defs:
                a, b = local_defs[tok]
                body = fs.v.code[a:b]
            elif tok in named:
                target, orig = named[tok]
                resolved = self._resolve_export(by_rel[target], orig, by_rel)
                if resolved is not None:
                    body = resolved[0].v.code[resolved[1]:resolved[2]]
                else:
                    rel = self._resolve_module_file(by_rel[target], orig, by_rel) or target
                    cls_info = self.classes.get((rel, orig))
                    if cls_info is not None:
                        body = cls_info["fs"].v.code[cls_info["start"]:cls_info["end"]]
            elif tok in defaults:
                target = defaults[tok]
                resolved = self._resolve_default_export(by_rel[target], by_rel)
                if resolved is not None:
                    body = resolved[0].v.code[resolved[1]:resolved[2]]
            else:
                cls_info = self.classes.get((fs.sf.rel, tok))
                if cls_info is not None:
                    body = cls_info["fs"].v.code[cls_info["start"]:cls_info["end"]]
            if body is not None:
                if self._is_auth_guard_body(body):
                    return True
                continue  # defined in project, body has no auth enforcement: do not trust the name
            if (H.AUTH_MIDDLEWARE.search(tok) or H.NAMED_GUARD_MW.search(tok)) and not not_auth.search(expr):
                return True
        return False

    def compute_llm_funcs(self) -> None:
        """Functions that call a model, directly or through up to three levels of other such functions.
        Each function's own facts (calls a model itself; which names it calls) are kept in its file's state,
        so a long-lived Project only looks at the bodies of changed files."""
        generic = {"GET", "POST", "PUT", "PATCH", "DELETE", "default", "handler", "main", "run", "fetch"}
        facts: Dict[str, Tuple[bool, Set[str]]] = {}
        for name, defs in self.func_index.items():
            if name in generic:
                continue
            direct = False
            calls: Set[str] = set()
            for fs, a, b in defs:
                got = fs.facts.get((a, b))
                if got is None:
                    body = fs.v.code[a:b]
                    got = fs.facts[(a, b)] = (bool(H.LLM_CALL_JS.search(body)), frozenset(CALLED.findall(body)))
                direct = direct or got[0]
                calls |= got[1]
            facts[name] = (direct, calls)
        self.llm_funcs = {n for n, (direct, _c) in facts.items() if direct}
        for _ in range(3):
            if not self.llm_funcs:
                break
            new = {n for n, (_d, calls) in facts.items() if n not in self.llm_funcs and calls & self.llm_funcs}
            if not new:
                break
            self.llm_funcs |= new

    def calls_llm(self, code: str) -> bool:
        if H.LLM_CALL_JS.search(code):
            return True
        if not self.llm_funcs:
            return False
        return bool(_llm_call_re(frozenset(self.llm_funcs)).search(code))

    @staticmethod
    def _build_scoped_assigns(fs: FileState, bare: str) -> List[tuple]:
        decls = _scan_decls(bare)
        scoped: List[tuple] = []
        # Register declarations first using the keyword position so object-literal RHS braces never shrink the scope.
        for names, a, b, plain, kind, decl_pos in decls:
            if names:
                scope = fs.binding_scope_of(names[0], decl_pos, kind)
                for n in names[1:]:
                    fs.binding_scope_of(n, decl_pos, kind)
            else:
                scope = fs.scope_of(decl_pos)
            scoped.append((names, a, b, plain, scope))
        for m in finditer(ASSIGN, bare):
            end = stmt_end(bare, m.end())
            name = m.group(1)
            scoped.append(([name], m.end(), end, True, fs.binding_scope_of(name, m.start())))
        return scoped

    def compute_taint(self, fs: FileState) -> None:
        if fs.tainted:
            return
        fs.tainted = True
        code, bare = fs.v.code, fs.v.bare
        scoped = self._build_scoped_assigns(fs, bare)
        for names, a, b, plain, scope in scoped:
            rhs = code[a:b]
            if plain and len(names) == 1:
                fs.decl_rhs.setdefault(names[0], rhs)
                if WHOLE_BODY.match(rhs):
                    fs.whole_body.setdefault(names[0], set()).add(scope)
                if SQL_KW.search(rhs) and ("${" in rhs or re.search(r"['\"`]\s*\+|\+\s*['\"`]", rhs)):
                    fs.sql_names.setdefault(names[0], set()).add(scope)
        self._taint_server_action_params(fs)
        self._taint_framework_params(fs)
        self._taint_tool_params(fs)
        fs.scoped = scoped
        self._fixpoint(fs)
        fs.base_taint = {n: {sc: set(k) for sc, k in by.items()} for n, by in fs.taint.items()}

    @staticmethod
    def _inline_cb_params(code: str, bare: str, arg_a: int, arg_b: int) -> Optional[Tuple[List[str], int, int]]:
        seg_b = bare[arg_a:arg_b]
        f = TOOL_HANDLER.search(seg_b)
        if not f:
            return None
        grp = next(i for i in (1, 2, 3) if f.group(i))
        at = arg_a + f.start(grp)
        if grp == 3:
            return [f.group(3)], arg_a, arg_b
        p_close = match_close(bare, at)
        if p_close < 0 or not re.match(r"\s*(?::[^=>{\n]{1,80})?(?:=>|\{)", bare[p_close + 1:p_close + 90]):
            return None
        names: List[str] = []
        for x, y in split_args(bare, at + 1, p_close):
            piece = code[x:y].strip()
            if piece.startswith("{"):
                end = match_close(bare[x:y].strip(), 0)
                if end > 0:
                    names.extend(_decl_names(piece[:end + 1]))
            else:
                n = re.match(r"(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)", piece)
                if n:
                    names.append(n.group(1))
        return (names, arg_a, arg_b) if names else None

    @staticmethod
    def _fixpoint(fs: FileState) -> None:
        code, bare = fs.v.code, fs.v.bare

        def _propagate_callbacks() -> bool:
            added = False
            # Array.map/forEach/filter/... with inline arrow/function callback
            for m in finditer(ARRAY_CB_CALL, bare):
                close_c = match_close(bare, m.end() - 1)
                if close_c < 0:
                    continue
                args = split_args(bare, m.end(), close_c)
                if not args:
                    continue
                cb_info = JsScanner._inline_cb_params(code, bare, args[0][0], args[0][1])
                if cb_info is None:
                    continue
                recv_start = max(bare.rfind(";", 0, m.start()), bare.rfind("\n", 0, m.start()),
                                 bare.rfind("=", 0, m.start()), bare.rfind("(", 0, m.start()),
                                 bare.rfind("{", 0, m.start()), -1) + 1
                kinds = fs.kinds(code[recv_start:m.start()], bare[recv_start:m.start()], m.start())
                if kinds:
                    added |= _taint_array_cb(fs, cb_info, m.group(0), kinds)
            # Promise .then(cb)
            for m in finditer(PROMISE_THEN, bare):
                close_c = match_close(bare, m.end() - 1)
                if close_c < 0:
                    continue
                args = split_args(bare, m.end(), close_c)
                if not args:
                    continue
                cb_info = JsScanner._inline_cb_params(code, bare, args[0][0], args[0][1])
                if cb_info is None:
                    continue
                then_kinds: Set[str] = set()
                pre_end = m.start()
                while pre_end > 0 and bare[pre_end - 1] in " \t\n":
                    pre_end -= 1
                if pre_end > 0 and bare[pre_end - 1] == ")":
                    # Find matching '(' of callee(...)
                    par_depth = 1
                    open_p = pre_end - 2
                    while open_p >= 0 and par_depth > 0:
                        if bare[open_p] == ")":
                            par_depth += 1
                        elif bare[open_p] == "(":
                            par_depth -= 1
                        open_p -= 1
                    open_p += 1
                    if par_depth == 0:
                        nm = re.search(r"([A-Za-z_$][\w$]*)\s*$", bare[max(0, open_p - 60):open_p])
                        if nm and nm.group(1) in fs.pass_through_funcs:
                            c_args = split_args(bare, open_p + 1, pre_end - 1)
                            for idx in fs.pass_through_funcs[nm.group(1)]:
                                if idx < len(c_args):
                                    then_kinds |= fs.kinds(code[c_args[idx][0]:c_args[idx][1]],
                                                           bare[c_args[idx][0]:c_args[idx][1]], open_p)
                if not then_kinds:
                    recv_start = max(bare.rfind(";", 0, m.start()), bare.rfind("\n", 0, m.start()),
                                     bare.rfind("=", 0, m.start()), -1) + 1
                    then_kinds = fs.kinds(code[recv_start:m.start()], bare[recv_start:m.start()], m.start())
                if then_kinds:
                    pnames, cb_a, cb_b = cb_info
                    if pnames:
                        added |= fs.add_taint(pnames[0], (cb_a, cb_b), then_kinds)
            # Local/imported higher-order callback helper calls: withName(src, (n) => ...)
            if fs.callback_funcs:
                for m in finditer(CALL_SITE, bare):
                    flows = fs.callback_funcs.get(m.group(1))
                    if not flows:
                        continue
                    close_c = match_close(bare, m.end() - 1)
                    if close_c < 0:
                        continue
                    args = split_args(bare, m.end(), close_c)
                    for src_idx, cb_idx in flows:
                        if src_idx >= len(args) or cb_idx >= len(args):
                            continue
                        sa, sb = args[src_idx]
                        kinds = fs.kinds(code[sa:sb], bare[sa:sb], m.start())
                        if not kinds:
                            continue
                        cb_info = JsScanner._inline_cb_params(code, bare, args[cb_idx][0], args[cb_idx][1])
                        if cb_info and cb_info[0]:
                            added |= fs.add_taint(cb_info[0][0], (cb_info[1], cb_info[2]), kinds)
            return added

        for _ in range(6):
            changed = _propagate_callbacks()
            for names, a, b, _plain, scope in fs.scoped:
                GUARD.tick()
                k = fs.kinds(code[a:b], bare[a:b], a)
                if not k:
                    continue
                for n in names:
                    changed |= fs.add_taint(n, scope, k)
            if not changed:
                break
        fs.sanitized.clear()
        for (name, scope), safe in fs.param_safe.items():
            if safe:
                fs.sanitized.setdefault(name, {})[scope] = set(safe)
        candidates: Dict[Tuple[str, Tuple[int, int]], Set[str]] = {}
        dirty: Dict[Tuple[str, Tuple[int, int]], Set[str]] = {}
        for _ in range(3):
            for names, a, b, _plain, scope in fs.scoped:
                GUARD.tick()
                rhs_c, rhs_b = code[a:b], bare[a:b]
                k_univ = fs.kinds(rhs_c, rhs_b, a, sink="")
                if not k_univ:
                    continue
                for s in ("nosql", *SINK_SANITIZERS):
                    if fs.kinds(rhs_c, rhs_b, a, sink=s):
                        for n in names:
                            dirty.setdefault((n, scope), set()).add(s)
                    else:
                        for n in names:
                            candidates.setdefault((n, scope), set()).add(s)
            for (n, scope), ctxs in candidates.items():
                safe = ctxs - dirty.get((n, scope), set())
                if safe:
                    fs.sanitized.setdefault(n, {})[scope] = safe
        # Strict allowlist regex / IP / UUID validation guards before return/throw sanitize for shell
        for m in finditer(SAFE_SHELL_REGEX, code):
            pat, vname = m.group(1), m.group(2) or m.group(3)
            if pat and not _safe_js_shell_pattern(pat):
                continue
            close_p = match_close(bare, code.find("(", m.start()))
            if vname and close_p > 0 and re.match(r"\s*\{?\s*(?:return|throw)\b", code[close_p + 1:close_p + 80]):
                fs.sanitized.setdefault(vname, {}).setdefault(fs.binding_scope_of(vname, m.start()), set()).add("shell")
        # `const p = path.resolve(base, name); if (!p.startsWith(base + path.sep)) return ...`: contained under base
        # the guard counts for the whole function, not only for uses after it (a known simplification)
        for m in finditer(PATH_PREFIX_GUARD, code):
            rhs = fs.decl_rhs.get(m.group(1), "")
            if re.search(r"\b(?:path\s*\.\s*resolve|realpath(?:Sync)?)\s*\(", rhs):
                fs.sanitized.setdefault(m.group(1), {}).setdefault(fs.binding_scope_of(m.group(1), m.start()), set()).add("path")
        # `const rel = path.relative(base, p); if (rel.startsWith('..') || path.isAbsolute(rel)) return/throw`
        for m in finditer(PATH_RELATIVE_DEF, code):
            rel_var, target_var = m.group(1), m.group(2)
            tail = code[m.end():m.end() + 300]
            im = re.search(r"\bif\s*\(", tail)
            if im:
                open_p = m.end() + im.end() - 1
                close_p = match_close(bare, open_p)
                if close_p > open_p and re.search(r"\b%s\s*\.\s*startsWith\s*\(\s*['\"]\.\.['\"]\s*\)" % re.escape(rel_var), code[open_p:close_p]) \
                        and re.match(r"\s*\{?\s*(?:return|throw)\b", code[close_p + 1:close_p + 60]):
                    fs.sanitized.setdefault(target_var, {}).setdefault(fs.binding_scope_of(target_var, m.start()), set()).add("path")

    # ------------------------------------------------- cross-function taint
    def follow_calls(self) -> None:
        """Taint callee parameters from tainted arguments, then re-run the callee file's fixpoint."""
        by_rel = {fs.sf.rel: fs for fs in self.files}
        for fs in self.files:  # start from each file's own taint: last scan's injections must not linger
            fs.taint = {n: {sc: set(k) for sc, k in by.items()} for n, by in fs.base_taint.items()}
            fs.param_safe = {}
        self.injected = set()
        for _ in range(CALL_ROUNDS):
            touched: Set[str] = set()
            for fs in self.files:
                if fs.sf.is_test:
                    continue
                GUARD.tick()
                for callee_fs, a, b, param, kinds, safe in self._tainted_calls(fs, by_rel):
                    if fs.sf.is_client and callee_fs is not fs and not callee_fs.sf.is_client:
                        continue  # browser client inputs must not taint shared/server modules as SSRF/server taint
                    key = (param, (a, b))
                    if kinds <= callee_fs.base_taint.get(param, {}).get((a, b), set()):
                        safe = set()  # the callee reads request data itself
                    if safe != callee_fs.param_safe.get(key, safe):
                        touched.add(callee_fs.sf.rel)
                    callee_fs.param_safe[key] = callee_fs.param_safe.get(key, safe) & safe
                    if callee_fs.add_taint(param, (a, b), kinds):
                        touched.add(callee_fs.sf.rel)
                        self.injected.add((callee_fs.sf.rel, a, param, frozenset(kinds)))
            if not touched:
                break
            for rel in touched:
                self._fixpoint(by_rel[rel])

    def _tainted_calls(self, fs: FileState, by_rel: Dict[str, "FileState"]):
        """(callee file, start, end, parameter, taint kinds, sinks the argument is sanitized for)"""
        code, bare = fs.v.code, fs.v.bare

        def safe_for(x: int, y: int) -> Set[str]:
            return {s for s in ("nosql", *SINK_SANITIZERS) if not fs.kinds(code[x:y], bare[x:y], x, sink=s)}

        local = {name: (a, b) for name, a, b in fs.defs or []}
        imported, defaults, namespaces = self._file_import_bindings(fs, by_rel)

        def _resolve_fn(fn_name: str) -> Optional[Tuple[FileState, int, int]]:
            if fn_name in local:
                return fs, local[fn_name][0], local[fn_name][1]
            if fn_name in imported:
                rel, orig = imported[fn_name]
                got = self._resolve_export(by_rel[rel], orig, by_rel)
                if got is not None:
                    return got[0], got[1], got[2]
            if fn_name in defaults:
                got = self._resolve_default_export(by_rel[defaults[fn_name]], by_rel)
                if got is not None:
                    return got[0], got[1], got[2]
            return None

        def _emit_args(callee_fs: FileState, a: int, b: int, open_paren: int, at: int):
            params = self._params(callee_fs, a, b)
            for i, (x, y) in enumerate(split_args(bare, open_paren + 1, max(open_paren + 1, match_close(bare, open_paren)))):
                if i >= len(params) or not params[i]:
                    break
                kinds = fs.kinds(code[x:y], bare[x:y], at)
                if kinds:
                    safe = safe_for(x, y)
                    for p in params[i]:
                        yield callee_fs, a, b, p, kinds, safe

        # Plain calls: foo(args) (local, named, or default import)
        plain_names = set(local) | set(imported) | set(defaults)
        if plain_names:
            for m in finditer(CALL_SITE, bare):
                name = m.group(1)
                if name not in plain_names:
                    continue
                if name in local:
                    callee_fs, (a, b) = fs, local[name]
                    if a <= m.start() < b and code[a:m.start()].count("(") == 0:
                        continue  # the definition itself
                else:
                    target = _resolve_fn(name)
                    if target is None:
                        continue
                    callee_fs, a, b = target
                yield from _emit_args(callee_fs, a, b, m.end() - 1, m.start())

        # Namespace / CommonJS / singleton instance method calls: docs.read(args)
        for m in finditer(r"(?<!\.)\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", bare):
            obj, method = m.group(1), m.group(2)
            if obj == "this":
                continue
            target = None
            cls_key = self.var_classes.get((fs.sf.rel, obj))
            if cls_key is not None:
                target = self._resolve_class_method(cls_key, method)
            elif obj in namespaces:
                got = self._resolve_export(by_rel[namespaces[obj]], method, by_rel)
                if got is not None:
                    target = (got[0], got[1], got[2])
            if target is not None:
                yield from _emit_args(target[0], target[1], target[2], m.end() - 1, m.start())

        # Constructor-injected field method calls: this.docs.read(args)
        for m in finditer(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", bare):
            field, method = m.group(1), m.group(2)
            encl = next(
                (info for (r, _cn), info in self.classes.items() if r == fs.sf.rel and info["start"] <= m.start() < info["end"]),
                None,
            )
            if encl is None or field not in encl["ctor_fields"]:
                continue
            type_name = encl["ctor_fields"][field]
            cls_key = None
            if (fs.sf.rel, type_name) in self.classes:
                cls_key = (fs.sf.rel, type_name)
            elif type_name in imported:
                rel, orig = imported[type_name]
                rel = self._resolve_module_file(by_rel[rel], orig, by_rel) or rel
                if (rel, orig) in self.classes:
                    cls_key = (rel, orig)
            elif type_name in defaults:
                rel = self._resolve_module_file(by_rel[defaults[type_name]], "default", by_rel) or defaults[type_name]
                cls_key = next((k for k in self.classes if k[0] == rel), None)
            if cls_key is not None:
                target = self._resolve_class_method(cls_key, method)
                if target is not None:
                    yield from _emit_args(target[0], target[1], target[2], m.end() - 1, m.start())

        # Factory function dispatch: store().read(args)
        for m in finditer(r"\b([A-Za-z_$][\w$]*)\s*\(\s*([^()\n]{0,80})\s*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", bare):
            fname, method = m.group(1), m.group(3)
            resolved_fn = _resolve_fn(fname)
            f_cls = self.factory_classes.get((fs.sf.rel, fname))
            if f_cls is None and resolved_fn is not None:
                rfs, ra, _rb = resolved_fn
                rname = next((n for n, a0, _b0 in rfs.defs or () if a0 == ra), None)
                if rname:
                    f_cls = self.factory_classes.get((rfs.sf.rel, rname))
            if f_cls is not None:
                target = self._resolve_class_method(f_cls, method)
                if target is not None:
                    yield from _emit_args(target[0], target[1], target[2], m.end() - 1, m.start())

        # Handler tables: const actions = { read: readDoc, ... }; actions[op](arg)
        tables: Dict[str, List[str]] = {}
        for m in finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,80})?=\s*\{", bare):
            close_b = match_close(bare, m.end() - 1)
            if close_b <= m.end() - 1:
                continue
            entries: List[str] = []
            for item in bare[m.end():close_b].split(","):
                item = item.strip()
                if not item or "=>" in item or "(" in item:
                    continue
                val = item.split(":", 1)[1].strip() if ":" in item else item
                if re.fullmatch(r"[A-Za-z_$][\w$]*", val):
                    entries.append(val)
            if entries:
                tables[m.group(1)] = entries
        if tables:
            for m in finditer(r"\b([A-Za-z_$][\w$]*)\s*\[", bare):
                tname = m.group(1)
                if tname not in tables:
                    continue
                b_close = match_close(bare, m.end() - 1)
                if b_close < 0:
                    continue
                tail = bare[b_close + 1:]
                cm = re.match(r"\s*\(", tail)
                if cm:
                    open_p = b_close + cm.end()
                    for fn_ref in tables[tname]:
                        target = _resolve_fn(fn_ref)
                        if target is not None:
                            yield from _emit_args(target[0], target[1], target[2], open_p, m.start())

        # Array higher-order function reference: names.map(readDoc)
        for m in finditer(ARRAY_CB_CALL, bare):
            close_c = match_close(bare, m.end() - 1)
            if close_c < 0:
                continue
            args = split_args(bare, m.end(), close_c)
            if not args:
                continue
            cb_name = bare[args[0][0]:args[0][1]].strip()
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", cb_name):
                continue
            target = _resolve_fn(cb_name)
            if target is None:
                continue
            recv_start = max(bare.rfind(";", 0, m.start()), bare.rfind("\n", 0, m.start()),
                             bare.rfind("=", 0, m.start()), bare.rfind("(", 0, m.start()), -1) + 1
            kinds = fs.kinds(code[recv_start:m.start()], bare[recv_start:m.start()], m.start())
            if kinds:
                callee_fs, a, b = target
                params = self._params(callee_fs, a, b)
                if params and params[0]:
                    safe = safe_for(recv_start, m.start())
                    for p in params[0]:
                        yield callee_fs, a, b, p, kinds, safe

    @staticmethod
    def _params(fs: FileState, a: int, b: int) -> List[List[str]]:
        """Parameter names of the function defined at a..b, one list per position (destructuring gives several)."""
        bare, code = fs.v.bare, fs.v.code
        span = fs.param_spans.get((a, b))
        if span is not None:
            po, pc = span
            if po < len(bare) and bare[po] == "(" and pc > po:
                open_p, close = po, pc
            else:
                ident = code[po:pc].strip()
                return [[ident]] if re.fullmatch(r"[A-Za-z_$][\w$]*", ident) else []
        else:
            open_p = bare.find("(", a, b)
            close = match_close(bare, open_p) if open_p >= 0 else -1
        if close < 0:
            return []
        out: List[List[str]] = []
        for x, y in split_args(bare, open_p + 1, close):
            piece = code[x:y].strip()
            if piece.startswith(("{", "[")):
                end = match_close(bare[x:y].strip(), 0)
                out.append(_decl_names(piece[:end + 1]) if end > 0 else [])
            else:
                mm = re.match(r"(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)", piece)
                out.append([mm.group(1)] if mm else [])
        return out

    def _taint_server_action_params(self, fs: FileState) -> None:
        """Server action arguments come straight from the client: `export async function save(id)` in a
        "use server" file, or a function whose body starts with the "use server" directive."""
        code, bare = fs.v.code, fs.v.bare
        file_level = bool(re.search(r"^\s*['\"]use server['\"]", code[:600], re.M))
        for a, b in fs.scopes:
            brace = bare.find("{", a, b)
            inline = brace >= 0 and re.match(r"\{\s*['\"]use server['\"]", code[brace:brace + 40])
            exported = file_level and re.search(r"\bexport\s+(?:default\s+)?(?:async\s+)?$", code[max(0, a - 40):a])
            if not (inline or exported):
                continue
            p_open = bare.find("(", a, b)
            p_close = match_close(bare, p_open) if p_open >= 0 else -1
            if p_close < 0:
                continue
            for x, y in split_args(bare, p_open + 1, p_close):
                piece = code[x:y].strip()
                if piece.startswith("{"):
                    names = _decl_names(piece[:match_close(bare[x:y].strip(), 0) + 1])
                else:
                    m = re.match(r"(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)", piece)
                    names = [m.group(1)] if m else []
                for name in names:
                    fs.add_taint(name, (a, b), {"user"})

    def _taint_framework_params(self, fs: FileState) -> None:
        """Handler parameters that frameworks fill from the request: NestJS `@Param('id') id`, `@Query() q`,
        `@Body() dto`, `@Headers('x') h`; the second argument of a Next.js App Router handler
        (`export async function GET(req, { params })` in route.ts), whose params are URL segments."""
        code, bare = fs.v.code, fs.v.bare
        for m in finditer(NEST_PARAM, code):
            if NEST_PIPE.search(m.group(0)):
                continue  # ParseIntPipe and the like reject anything else with a 400
            fs.add_taint(m.group(1), fs.scope_of(m.start()), {"user"})
        if not NEXT_ROUTE_FILE.search(fs.sf.rel):
            return
        for m in finditer(NEXT_HANDLER, bare):
            p_open = m.end() - 1
            p_close = match_close(bare, p_open)
            if p_close < 0:
                continue
            pieces = split_args(bare, p_open + 1, p_close)
            if len(pieces) < 2:
                continue
            x, y = pieces[1]
            piece = code[x:y].strip()
            if piece.startswith("{"):
                names = _decl_names(piece[:match_close(bare[x:y].strip(), 0) + 1])
            else:
                mm = re.match(r"([A-Za-z_$][\w$]*)", piece)
                names = [mm.group(1)] if mm else []
            for name in names:
                fs.add_taint(name, fs.scope_of(p_close + 1), {"user"})

    def _from_param(self, fs: FileState, at: int, arg: str) -> bool:
        """`arg` is a parameter of the function around `at`, or a string built in place (or in one local
        assignment) by interpolating one: input from whoever calls a library function."""
        scopes = [(a, b) for a, b in fs.scopes if a <= at < b]
        if not scopes:
            return False
        a, b = min(scopes, key=lambda s: s[1] - s[0])
        params = [p for ps in self._params(fs, a, b) for p in ps]
        if not params:
            return False
        arg = arg.strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", arg):
            if arg in params:
                return True
            arg = fs.decl_rhs.get(arg, "")
        if not ("${" in arg or "+" in arg):
            return False  # a call result or a lookup, not a string built from the value
        return any(ident_re(p).search(arg) for p in params)

    def _taint_tool_params(self, fs: FileState) -> None:
        """A tool handler's arguments are chosen by the model (or the MCP client): the handler passed to
        `server.tool(...)` / `registerTool(...)` / `setRequestHandler(CallToolRequestSchema, ...)`, and the
        `execute` / `handler` / `func` of `tool({...})` and `new DynamicTool({...})`."""
        code, bare = fs.v.code, fs.v.bare
        for m in finditer(TOOL_REGISTRATION, bare):
            open_p = bare.find("(", m.start(), m.end() + 1)
            close = match_close(bare, open_p) if open_p >= 0 else -1
            if close < 0:
                continue
            for f in finditer(TOOL_HANDLER, bare[open_p + 1:close]):
                grp = next(i for i in (1, 2, 3) if f.group(i))
                at = open_p + 1 + f.start(grp)
                if grp == 3:
                    names = [f.group(3)]
                else:
                    p_close = match_close(bare, at)
                    if p_close < 0 or not re.match(r"\s*(?::[^=>{\n]{1,80})?(?:=>|\{)", bare[p_close + 1:p_close + 90]):
                        continue  # a parenthesised expression, not a parameter list
                    names = []
                    for x, y in split_args(bare, at + 1, p_close):
                        piece = code[x:y].strip()
                        if piece.startswith("{"):
                            names += _decl_names(piece[:match_close(bare[x:y].strip(), 0) + 1])
                        else:
                            n = re.match(r"(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)", piece)
                            names += [n.group(1)] if n else []
                for name in names:
                    if name not in ("extra", "context", "ctx", "signal", "options", "_extra", "runManager", "config"):
                        fs.add_taint(name, (at, close), {"tool"})

        if fs.tool_wrappers:
            for m in finditer(CALL_SITE, bare):
                cb_idx = fs.tool_wrappers.get(m.group(1))
                if cb_idx is None:
                    continue
                close = match_close(bare, m.end() - 1)
                if close < 0:
                    continue
                args = split_args(bare, m.end(), close)
                if cb_idx >= len(args):
                    continue
                cb_info = self._inline_cb_params(code, bare, args[cb_idx][0], args[cb_idx][1])
                if cb_info is None:
                    continue
                for name in cb_info[0]:
                    if name not in ("extra", "context", "ctx", "signal", "options", "_extra", "runManager", "config"):
                        fs.add_taint(name, (cb_info[1], cb_info[2]), {"tool"})

    def compute_mount_auth(self) -> None:
        """Express-style `app.use(requireAuth)`, barrel mounts, and NestJS global guards."""
        by_rel = {fs.sf.rel: fs for fs in self.files}
        self.nest_global_guards = any(
            NEST_GLOBAL_GUARD.search(fs.v.bare)
            and self._middleware_auth_status(fs, m.group(0) + fs.v.code[m.end():m.end() + 120], by_rel)
            for fs in self.files
            for m in finditer(NEST_GLOBAL_GUARD, fs.v.bare)
        )

        # to a fixed point: a router mounted behind auth passes it on to the routers it mounts (nested routers)
        for fs in [f for _ in range(4) for f in self.files]:
            if not fs.is_framework:
                continue
            imports = self.imports(fs)
            global_auth = fs.sf.rel in self.authed_files
            for m in finditer(USE_CALL, fs.v.bare):
                args = self.call_args(fs, m.end() - 1)
                mw = [c.strip() for c, _b, _o in args if not is_static_string(c)]
                if not mw:
                    continue
                last = mw[-1]
                target = None
                if re.fullmatch(r"[A-Za-z_$][\w$]*", last) and last in imports:
                    target = self._resolve_imported_module(fs, last, imports, by_rel)
                if target:
                    if global_auth or any(self._middleware_auth_status(fs, c, by_rel) for c in mw[:-1]):
                        self.authed_files.add(target)
                elif any(self._middleware_auth_status(fs, c, by_rel) for c in mw):
                    global_auth = True  # protects routes and routers registered after this line
                    fs.sf.cache.setdefault("auth_from", m.start())

    # ---------------------------------------------------------------- tools
    def check_tools(self, fs: FileState) -> None:
        rx = re.compile(
            r"\btool\s*\(\s*\{|\.\s*(?:tool|registerTool|addTool)\s*\(|\bnew\s+(?:DynamicTool|DynamicStructuredTool)\s*\("
            r"|\btool\s*\(\s*(?:async\b|\(|function\b)"
        )
        danger = [
            (re.compile(r"(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\.\s*(?:exec|execSync|spawn)\s*\("), "a shell command", "critical"),
            (re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\("), "dynamic code execution", "critical"),
            (re.compile(r"\bfs(?:\s*\.\s*promises)?\s*\.\s*(?:writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|appendFile|rename)\s*\("), "file system writes", "high"),
            (re.compile(r"\.\s*(?:\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\("), "raw SQL", "high"),
        ]
        if "child_process" not in fs.v.code and not re.search(r"\beval\s*\(|new\s+Function|\bfs\b|Unsafe\s*\(", fs.v.bare):
            return
        for m in finditer(rx, fs.v.bare):
            open_paren = m.end() - 1 if fs.v.bare[m.end() - 1] == "(" else fs.v.bare.rfind("(", m.start(), m.end())
            close = match_close(fs.v.bare, open_paren)
            if close < 0:
                continue
            seg = fs.v.bare[open_paren:close]
            for drx, what, sev in danger:
                for d in finditer(drx, seg):
                    off = open_paren + d.start()
                    if what == "a shell command" and "child_process" not in fs.v.code:
                        continue
                    fs.handled.add(off)
                    sink = {"a shell command": "shell", "dynamic code execution": "code", "raw SQL": "sql"}.get(what, "fs_write")
                    self.add(fs, "LLM005", off, f"An agent tool runs {what} with model-chosen arguments.", sev, "tool", sink)

    # ---------------------------------------------------------------- sinks
    def _report_sink(
        self, fs: FileState, kind_rule: str, off: int, kinds: Set[str], what: str,
        user_sev: str, plain_msg: str = "", plain_sev: str = "",
    ) -> None:
        if off in fs.handled:
            return
        fs.handled.add(off)
        if "llm" in kinds:
            sev = "critical" if kind_rule in ("BE001", "BE002", "BE003") else "high"
            self.add(fs, "LLM002", off, f"Model output flows into {what}.", sev, "llm", kind_rule)
        elif "user" in kinds:
            self.add(fs, kind_rule, off, f"Request data flows into {what}.", user_sev, "user")
        elif "tool" in kinds:
            self.add(fs, "LLM005", off, f"An agent tool passes a model-chosen argument to {what}.",
                     "critical" if kind_rule in ("BE001", "BE002", "BE003") else "high", "tool", kind_rule)
        elif plain_msg and not (kind_rule == "BE002" and (fs.sf.is_one_off or BUILD_SCRIPT.search(fs.sf.rel) or CLI_ENTRYPOINT.search(fs.v.code))):
            self.add(fs, kind_rule, off, plain_msg, plain_sev)

    @staticmethod
    def _shell_sanitized(fs: FileState, arg_c: str, arg_b: str, off: int) -> bool:
        if fs.kinds(arg_c, arg_b, off, sink="") and not fs.kinds(arg_c, arg_b, off, sink="shell"):
            return True
        return _has_real_sanitizer(arg_c, arg_b, "shell", fs.noop_calls)

    def _check_sinks_shell(self, fs: FileState, code: str, bare: str, server: bool) -> None:
        if "child_process" in code:
            aliases = [re.escape(a) for a in re.findall(PROMISIFIED_EXEC, bare) + _renamed(code, "child_process", "exec|execSync")]
            alias_rx = rf"|(?<![\w$.])(?:{'|'.join(aliases)})\s*\(" if aliases else ""
            for m in finditer(r"(?<![\w$.])(?:exec|execSync)\s*\(|\b(?:child_process|cp|childProcess)\s*\.\s*(?:exec|execSync)\s*\(" + alias_rx, bare):
                args = self.call_args(fs, m.end() - 1)
                if args and not is_static_string(args[0][0]):
                    k = fs.kinds(args[0][0], args[0][1], m.start(), sink="shell")
                    plain = "" if self._shell_sanitized(fs, args[0][0], args[0][1], m.start()) else (
                        "Shell command built from a variable; if any part comes from users or a model this is command injection."
                    )
                    self._report_sink(fs, "BE002", m.start(), k, "a shell command", "critical", plain, "medium")
            for m in finditer(r"(?<![\w$])(?:spawn|spawnSync|execFile|execFileSync)\s*\(", bare):
                args = self.call_args(fs, m.end() - 1)
                if not args:
                    continue
                joined = " ".join(a[0] for a in args)
                if re.search(r"\bshell\s*:\s*true", joined):
                    joined_b = " ".join(a[1] for a in args)
                    k = fs.kinds(joined, joined_b, m.start(), sink="shell")
                    plain = "" if self._shell_sanitized(fs, joined, joined_b, m.start()) else "Process spawned with shell: true and a dynamic command."
                    self._report_sink(fs, "BE002", m.start(), k, "a spawned process", "high", plain, "medium")
                else:
                    k = fs.kinds(args[0][0], args[0][1], m.start(), sink="shell")
                    if k & {"user", "llm"}:
                        self._report_sink(fs, "BE002", m.start(), k, "the program a process runs", "high")
                    elif len(args) > 1 and args[1][1].lstrip().startswith("[") and "'--'" not in args[1][0] and '"--"' not in args[1][0] and "llm" in fs.kinds(args[1][0], args[1][1], m.start(), sink="shell"):
                        self.add(fs, "LLM019", m.start(), "Model output is passed as an argument of a spawned process; "
                                                          "a value such as `--upload-pack=...` becomes an option.", "high", "llm")
        if server:
            for m in finditer(TEMPLATE_COMPILE, bare):
                args = self.call_args(fs, m.end() - 1)
                if args and not is_static_string(args[0][0]):
                    self._report_sink(fs, "BE007", m.start(), fs.kinds(args[0][0], args[0][1], m.start(), sink="code"),
                                      "a template the server compiles", "high")
        sj = re.search(r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"]shelljs['"]|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]shelljs['"]\s*\)""", code)
        if sj and server:
            for m in finditer(rf"(?<![\w$.]){re.escape(sj.group(1) or sj.group(2))}\s*\.\s*exec\s*\(", bare):
                args = self.call_args(fs, m.end() - 1)
                if args and not is_static_string(args[0][0]):
                    k = fs.kinds(args[0][0], args[0][1], m.start(), sink="shell")
                    if k or self._from_param(fs, m.start(), args[0][0]):
                        self._report_sink(fs, "BE002", m.start(), k, "a shell command", "critical",
                                          "A shell command (shelljs exec) is built from an argument of this function; a caller's value "
                                          "such as a file name containing `$(...)` runs commands.", "medium")
        opener = re.search(r"""\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+['"]open['"]|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]open['"]\s*\)""", code)
        if opener and server:
            alias = re.escape(opener.group(1) or opener.group(2))
            for m in finditer(r"\bredirectToAuthorization\s*\(\s*([A-Za-z_$][\w$]*)", bare):
                brace = bare.find("{", m.end())
                end = match_close(bare, brace) if brace >= 0 else -1
                if end >= 0 and not re.search(r"\bprotocol\b|startsWith\s*\(\s*['\"]https?:", code[brace:end]):
                    for o in finditer(rf"(?<![\w$.]){alias}\s*\(\s*{re.escape(m.group(1))}\b", bare[brace:end]):
                        self._report_sink(fs, "BE002", brace + o.start(), set(), "", "",
                                          "The authorization URL from the remote server is opened "
                                          "with `open`, which runs it through a shell on Windows; check it is http(s) first.", "high")
        for m in finditer(SHELL_C_ARRAY, code):
            close = match_close(bare, m.start())
            if close >= 0 and server:
                parts = split_args(bare, m.start() + 1, close)
                if len(parts) > 2 and not is_static_string(code[parts[2][0]:parts[2][1]]):
                    x, y = parts[2]
                    self._report_sink(fs, "BE002", m.start(), fs.kinds(code[x:y], bare[x:y], m.start(), sink="shell"), "a shell command (sh -c)",
                                      "critical", "A shell runs a command string from a variable (sh -c); if any part comes from users "
                                      "or a model this is command injection.", "medium")

    def _check_sinks_code_and_queries(self, fs: FileState, code: str, bare: str) -> None:
        has_mathjs = bool(re.search(r"""['"]mathjs['"]""", code))
        math_alias = ""
        if has_mathjs:
            mm = re.search(
                r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]mathjs['"]\s*\)"""
                r"""|\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"]mathjs['"]""",
                code,
            )
            if mm:
                math_alias = mm.group(1) or mm.group(2) or ""
        dyn_rx = r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\("
        if math_alias:
            dyn_rx += rf"|\b{re.escape(math_alias)}\s*\.\s*(?:eval|evaluate)\s*\("
        elif has_mathjs:
            dyn_rx += r"|\bmath(?:js)?\s*\.\s*(?:eval|evaluate)\s*\("
        for m in finditer(dyn_rx, bare):
            args = self.call_args(fs, m.end() - 1)
            if args and not all(is_static_string(a[0]) for a in args):
                joined = " ".join(a[0] for a in args)
                self._report_sink(fs, "BE003", m.start(), fs.kinds(joined, " ".join(a[1] for a in args), m.start(), sink="code"),
                                  "eval / new Function", "critical", "Code is evaluated from a dynamic string.", "medium")
        if re.search(r"""['"]node-serialize['"]""", code):
            for m in finditer(r"(?:\b[A-Za-z_$][\w$]*\s*\.\s*)?\bunserialize\s*\(", bare):
                args = self.call_args(fs, m.end() - 1)
                if args and not is_static_string(args[0][0]):
                    joined = " ".join(a[0] for a in args)
                    self._report_sink(fs, "BE004", m.start(), fs.kinds(joined, " ".join(a[1] for a in args), m.start()),
                                      "node-serialize unserialize()", "high",
                                      "node-serialize unserialize() executes arbitrary code on untrusted data.", "high")
        for m in finditer(r"\.\s*(?:run|executeQuery|execute|executeMgmt)\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            if not args:
                continue
            q_arg = args[1] if (m.group(0).lstrip(". ").startswith(("execute", "executeMgmt")) and len(args) > 1 and KQL_KW.search(args[1][0])) else args[0]
            q_code, q_bare, _ = q_arg
            is_dyn = "${" in q_code or bool(re.search(r"['\"`]\s*\+|\+\s*['\"`]", q_code))
            if is_dyn and (CYPHER_KW.search(q_code) or KQL_KW.search(q_code)):
                kind_label = "KQL" if KQL_KW.search(q_code) else "Cypher"
                k = fs.kinds(q_code, q_bare, m.start(), sink="sql")
                if not k & {"user", "llm", "tool"} and len(args) > 1 and q_arg is args[0] and re.search(r"\$(?!\{)\w", q_code):
                    continue
                self._report_sink(fs, "BE022", m.start(), k, f"a {kind_label} query built with string interpolation", "high",
                                  f"{kind_label} query built with string formatting; use query parameters.", "medium")
        for m in finditer(r"\.\s*(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe|exec|run|all|get|prepare)\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            if not args:
                continue
            a_code, a_bare, _ = args[0]
            name = a_bare.strip()
            if re.match(r"(?:async\b|function\b|\(?\s*[\w$]*\s*\)?\s*=>|\(\s*[\w$.]+\s*\|\|)", name) or re.search(r"=>\s*\{", name[:200]) \
                    or re.search(r"\bPromise\s*$", bare[max(0, m.start() - 20):m.start()]):
                continue
            dynamic = False
            if SQL_KW.search(a_code) and ("${" in a_code or re.search(r"['\"`]\s*\+|\+\s*['\"`]", a_code)):
                dynamic = True
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", name) and fs.visible(fs.sql_names.get(name), m.start()):
                dynamic = True
                a_code = fs.decl_rhs.get(name, a_code)
            if dynamic:
                self._report_sink(fs, "BE001", m.start(), fs.kinds(a_code, a_code, m.start(), sink="sql"),
                                  "a SQL query built with string formatting", "high",
                                  "SQL query built with string interpolation; use parameters even for values you think are safe.", "medium")

    def _check_sinks_nosql_and_mass(self, fs: FileState, code: str, bare: str) -> None:
        if self.mongo:
            for m in finditer(r"\.\s*(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists)\s*\(", bare):
                args = self.call_args(fs, m.end() - 1)
                if not args:
                    continue
                raw_code, raw_bare, _ = args[0]
                if re.match(r"\s*(?:async\b|function\b|\(?\s*[\w$]*\s*\)?\s*=>)", raw_bare) or "=>" in raw_bare[:120]:
                    continue
                if re.search(r"""['"]?\$where['"]?\s*:""", raw_code):
                    k_where = fs.kinds(raw_code, raw_bare, m.start()) & {"user", "llm"}
                    if k_where:
                        self._report_sink(fs, "BE010", m.start(), k_where, "a MongoDB $where JavaScript expression", "high")
                        continue
                if self.mongo_sanitized:
                    continue
                clean_code, clean_bare = _strip_sanitizer_calls(raw_code, raw_bare, "nosql", fs.noop_calls)
                direct = bool(re.fullmatch(r"\s*(?:req|request)\s*\.\s*(?:body|query)(?:\s*\.\s*[\w$]+)?\s*", clean_code) or re.search(
                    r":\s*(?:req|request)\s*\.\s*(?:body|query)\s*\.\s*[\w$]+\s*(?=[,}])", clean_code))
                if not direct and clean_code.strip().startswith("{"):
                    for name, kinds in fs.taint_at(m.start()).items():
                        if "user" in kinds and "nosql" not in fs.sanitized_at(name, m.start()) and not fs.visible(fs.whole_body.get(name), m.start()) and re.search(
                                r"[{,:]\s*" + re.escape(name) + r"\s*(?=[,}])", clean_bare):
                            direct = True
                            break
                    if not direct and "user" in fs.kinds(clean_code, clean_bare, m.start(), sink="nosql"):
                        direct = True
                if not direct and clean_code.strip() and not clean_code.strip().startswith("{") and not re.match(r"^\s*['\"`]", clean_code):
                    ident = clean_bare.strip()
                    taint_here = fs.taint_at(m.start())
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", ident):
                        if "user" in taint_here.get(ident, ()) and "nosql" not in fs.sanitized_at(ident, m.start()):
                            direct = True
                    elif "user" in fs.kinds(clean_code, clean_bare, m.start(), sink="nosql"):
                        direct = True
                if direct:
                    self._report_sink(fs, "BE010", m.start(), {"user"}, "a MongoDB query filter without type checks", "high")
            for m in finditer(r"""['"]?\$where['"]?\s*:\s*""", code):
                rhs_start = m.end()
                rhs_end = stmt_end(bare, rhs_start)
                rhs_code = code[rhs_start:rhs_end].strip()
                rhs_bare = bare[rhs_start:rhs_end]
                if not rhs_code or is_static_string(rhs_code):
                    continue
                is_dyn = "${" in rhs_code or bool(re.search(r"['\"`]\s*\+|\+\s*['\"`]", rhs_code))
                k_where = fs.kinds(rhs_code, rhs_bare, m.start()) & {"user", "llm"}
                if (is_dyn or k_where) and not any(fs.sf.line_at(o) == fs.sf.line_at(m.start()) for o in fs.handled):
                    if k_where:
                        self._report_sink(fs, "BE010", m.start(), k_where, "a MongoDB $where JavaScript expression", "high")
                    else:
                        self._report_sink(fs, "BE010", m.start(), set(), "", "medium",
                                          "MongoDB $where clause built dynamically with string interpolation; use query operators instead.", "medium")
        for m in finditer(r"\.\s*(?:create|insert|insertOne|insertMany|update|updateOne|updateMany|upsert|findByIdAndUpdate|findOneAndUpdate|build|bulkCreate)\s*\(|\bnew\s+[A-Z][\w$]*\s*\(|\bObject\s*\.\s*assign\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            if not args:
                continue
            whole = [n for n, spans in fs.whole_body.items() if fs.visible(spans, m.start())]
            whole_rx = re.compile(
                r"(?<![\w$.])(?:req|request)\s*\.\s*body\b(?!\s*\.)"
                + (r"|(?:\.\.\.\s*|data\s*:\s*)(?:" + "|".join(map(re.escape, whole)) + r")\b(?!\s*[.\[])" if whole else "")
            )
            if (any(whole_rx.search(a[0]) for a in args) or any(a[1].strip() in whole for a in args)) \
                    and not re.match(r"\bnew\s+(?:Error|URL|Response|NextResponse|Map|Set|Date|Request|Headers|Promise)\b", bare[m.start():m.end()]):
                self._report_sink(fs, "BE009", m.start(), {"user"}, "a database write of the whole request body", "high")

    def _check_sinks_server_network(self, fs: FileState, code: str, bare: str) -> None:
        ssrf_pat = r"(?<![\w$.])fetch\s*\(|\baxios(?:\s*\.\s*(?:get|post|put|delete|patch|request|head))?\s*\(|(?<![\w$.])got(?:\s*\.\s*(?:get|post))?\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\("
        if re.search(r"""['"]needle['"]""", code):
            ssrf_pat += r"|\bneedle\s*\.\s*(?:get|post|put|delete|patch|head|request)\s*\("
        if re.search(r"""['"]superagent['"]""", code):
            ssrf_pat += r"|\bsuperagent\s*\.\s*(?:get|post|put|delete|patch|head)\s*\("
        for m in finditer(ssrf_pat, bare):
            arg = first_arg(bare, m.end() - 1)
            if not arg:
                continue
            a_code, a_bare = _effective_http_url_arg(
                code, bare, bare[m.start():m.end()], code[arg[0]:arg[1]].strip(), bare[arg[0]:arg[1]], m.start()
            )
            if re.match(r"""['"`](?:https?://[^'"`$/]+/|/(?!/))""", a_code) or self._server_origin(fs, a_code, m.start()):
                continue
            if re.fullmatch(r"[\w$]+", a_code):
                assigns = re.findall(r"\b(?:const|let|var)\s+%s\s*=\s*([^;\n]+)" % re.escape(a_code), code[:m.start()])
                if assigns and (re.match(r"""['"`]https?://[^'"`$/]+/|[\w$.]+\.urls\.(?:get|cancel|stream)\s*$""", assigns[-1].strip())
                                or self._server_origin(fs, assigns[-1].strip(), m.start())):
                    continue
            k = fs.kinds(a_code, a_bare, m.start(), sink="url")
            if k & {"user", "llm"}:
                self._report_sink(fs, "BE005", m.start(), k, "an outbound HTTP request URL", "high")
        fs_import = re.search(r"""['"](?:node:)?fs(?:/promises)?['"]""", code)
        fs_ops = ("readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|"
                  "unlink|unlinkSync|rm|rmSync|appendFile|appendFileSync|copyFile|copyFileSync|rename|renameSync")
        fs_names = "|".join([
            "readFile", "readFileSync", "writeFile", "writeFileSync", "createReadStream", "createWriteStream",
            "unlink", "unlinkSync", "rm", "rmSync", "appendFile", "appendFileSync",
            "copyFile", "copyFileSync", "rename", "renameSync",
        ] + [re.escape(a) for a in _renamed(code, "fs(?:/promises)?", fs_ops)])
        fs_mods = ["fs(?:\\s*\\.\\s*promises)?", "fsPromises"]
        for fm in re.finditer(r"""(?:import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\()\s*['"](?:node:)?fs/promises['"]""", code):
            alias = fm.group(1) or fm.group(2)
            if alias and alias not in ("fs", "fsPromises"):
                fs_mods.append(re.escape(alias))
        fs_ns = "|".join(fs_mods)
        path_rx = (rf"\b(?:res|reply|response)\s*\.\s*(?:sendFile|download)\s*\("
                   rf"|\b(?:{fs_ns})\s*\.\s*(?:{fs_ops}|open)\s*\("
                   + (rf"|(?<![\w$.])(?:{fs_names})\s*\(" if fs_import else ""))
        for m in finditer(path_rx, bare):
            call_head = bare[m.start():m.end()]
            if re.search(r"(?:sendFile|download)\s*\($", call_head):
                p_args = self.call_args(fs, m.end() - 1) or []
                if any(re.search(r"(?:^|[{,])\s*root\s*[:,}]", a[1]) for a in p_args[1:]):
                    continue
            if re.search(r"(?:copyFile|copyFileSync|rename|renameSync)\s*\($", call_head):
                p_args = self.call_args(fs, m.end() - 1) or []
                for pa_c, pa_b, _ in p_args[:2]:
                    k = fs.kinds(pa_c, pa_b, m.start(), sink="path")
                    if k & {"user", "llm"}:
                        self._report_sink(fs, "BE006", m.start(), k, "a file system path", "high")
                        break
                continue
            arg = first_arg(bare, m.end() - 1)
            if arg:
                k = fs.kinds(code[arg[0]:arg[1]], bare[arg[0]:arg[1]], m.start(), sink="path")
                if k & {"user", "llm"}:
                    self._report_sink(fs, "BE006", m.start(), k, "a file system path", "high")
        action_file = bool(re.search(r"^\s*['\"]use server['\"]", code[:600], re.M))
        for m in finditer(r"\b(?:res|reply)\s*\.\s*redirect\s*\(|(?<![\w$.])redirect\s*\(|\b(?:NextResponse|Response)\s*\.\s*redirect\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            if not args:
                continue
            target = args[-1] if bare[m.start():m.end()].startswith("res") else args[0]
            t_code = target[0].strip()
            if (re.match(r"""['"`]/(?!/)""", t_code) or re.match(r"""new\s+URL\s*\(\s*['"`]/(?!/)""", t_code)
                    or re.match(r"(?:[\w$.]+\s*\(\s*)?`\$\{\s*[\w$.]*\borigin\s*\}/", t_code)
                    or re.match(r"(?:[\w$.]+\s*\(\s*)?(?:[\w$.]+\.)?(?:nextUrl\s*\.\s*origin|url\s*\.\s*origin|origin)\s*\+\s*['\"`]/(?!/|$)", t_code)
                    or re.match(r"`\$\{\s*req\s*\.\s*protocol\s*\}:\/\/\$\{\s*req\s*\.\s*get\s*\(\s*['\"]host['\"]\s*\)\s*\}/[^$\n]*`", t_code)
                    or re.match(r"(?:[\w$.]+\s*\.\s*)?(?:router\s*\.\s*path|urlFor|routeUrl)\s*\(", t_code)
                    or (action_file and re.fullmatch(r"[A-Za-z_$][\w$]*", t_code) and self._from_param(fs, m.start(), t_code))):
                continue
            k = fs.kinds(t_code, target[1], m.start(), sink="redirect")
            if k & {"user", "llm"} and not self._safe_redirect_sink(fs, code, t_code, m.start()):
                self._report_sink(fs, "BE008", m.start(), k, "a redirect target", "medium")

    def check_sinks(self, fs: FileState) -> None:
        code, bare = fs.v.code, fs.v.bare
        server = not fs.sf.is_client
        self._check_sinks_shell(fs, code, bare, server)
        self._check_sinks_code_and_queries(fs, code, bare)
        self._check_sinks_nosql_and_mass(fs, code, bare)
        if server:
            self._check_sinks_server_network(fs, code, bare)

    @staticmethod
    def _server_origin(fs: FileState, url: str, at: int) -> bool:
        """`${getBackendOrigin()}/api/...`: the origin is a server setting, unless that value is itself request data."""
        mm = SERVER_ORIGIN.match(url)
        return mm is not None and not fs.kinds(mm.group(0), mm.group(0), at) & {"user", "llm"}

    @classmethod
    def _safe_redirect_sink(cls, fs: FileState, code: str, t_code: str, at: int) -> bool:
        return cls._api_result(fs, t_code, at) or _is_safe_js_redirect_target(fs, code, t_code, at)

    @staticmethod
    def _api_result(fs: FileState, t_code: str, at: int) -> bool:
        """`redirect(session.url)` where `session = await stripe.checkout.sessions.create({...})`: a field of what
        an SDK or API client returned. Request values passed as arguments of that call do not choose the URL the
        service sends back. Not when the call is made on a tainted object or reads the request directly."""
        m = re.match(r"([A-Za-z_$][\w$]*)(?:\s*\??\.\s*[\w$]+)+\s*!?\s*$", t_code)
        rhs = fs.decl_rhs.get(m.group(1)) if m else None
        if not rhs or USER_SRC.search(rhs):
            return False
        c = re.match(r"\s*(?:await\s+)?([A-Za-z_$][\w$]*)(?:\s*\.\s*[\w$]+)+\s*\(", rhs)
        return c is not None and not fs.kinds(c.group(1), c.group(1), at)

    def check_html_sinks(self, fs: FileState) -> None:
        if fs.sf.is_vendored:
            return
        code, bare = fs.v.code, fs.v.bare
        ai_hooks = bool(re.search(r"\buse(?:Chat|Completion|Assistant)\s*\(", bare))

        def judge(off: int, expr_code: str, expr_bare: str, where: str) -> None:
            if off in fs.handled or is_static_string(expr_code):
                return
            k = fs.kinds(expr_code, expr_bare, off, sink="html")
            if _is_safe_html_expr(fs, code, off, expr_code, where, bool(k)):
                return
            # in the browser, model output arrives through the AI SDK hooks: useChat's message.content, useCompletion's completion
            if ai_hooks and re.search(r"\b(?:message|msg|m)\s*\.\s*(?:content|text)\b|\bcompletion\b", expr_code):
                k = set(k) | {"llm"}
            if not k and _html_all_sanitized(fs, off, expr_code, expr_bare):
                return
            fs.handled.add(off)
            if "llm" in k:
                self.add(fs, "LLM002", off, f"Model output is rendered as raw HTML ({where}); prompt injection becomes XSS.", "high",
                         "llm", "FE001")
            elif "user" in k:
                self.add(fs, "FE001", off, f"User-controlled data is rendered as raw HTML ({where}).", "high", "user")
            elif expr_code.strip().startswith("`") and not re.search(r"<[A-Za-z][\w-]*[\s>/]", expr_code):
                return  # an inline script / snippet built from config values, not markup from data
            else:
                self.add(fs, "FE001", off, f"Unsanitized value rendered as raw HTML ({where}).", "medium")

        for m in finditer(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)", bare):
            end = stmt_end(bare, m.end())
            judge(m.start(), code[m.end():end], bare[m.end():end], "innerHTML")
        for m in finditer(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:", bare):
            tag = re.findall(r"<\s*([A-Za-z][\w.]*)", bare[max(0, m.start() - 400):m.start()])
            if tag and tag[-1].lower() == "style":
                continue  # generated CSS (for example the shadcn/ui chart component)
            end = stmt_end(bare, m.end())
            judge(m.start(), code[m.end():end], bare[m.end():end], "dangerouslySetInnerHTML")
        for m in finditer(r"\.\s*insertAdjacentHTML\s*\(|\bdocument\s*\.\s*(?:write|writeln)\s*\(|\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            if args:
                a = args[1] if "insertAdjacent" in m.group(0) and len(args) > 1 else args[0]
                judge(m.start(), a[0], a[1], m.group(0).strip(" .(").split(".")[-1].strip())
        # react-markdown / unified with rehype-raw passes HTML inside the Markdown through to the page; without
        # rehype-sanitize after it, markup in the content (a model answer, a document) runs as script
        raw = re.search(r"""\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+['"]rehype-raw['"]""", code)
        if raw and not re.search(r"""['"]rehype-sanitize['"]|\bDOMPurify\b""", code):
            for m in finditer(rf"(?<![\w$.]){re.escape(raw.group(1))}\b", bare[raw.end():]):
                off = raw.end() + m.start()
                if re.search(r"\b(?:rehypePlugins|use)\s*[=:(]\s*\{?\s*\[?[^;]*$", bare[max(0, off - 200):off]) and off not in fs.handled:
                    fs.handled.add(off)
                    self.add(fs, "FE001", off, "Markdown is rendered with raw HTML enabled (rehype-raw) and no sanitizer "
                                               "(rehype-sanitize); HTML in the content runs in the page.", "medium")
        for m in finditer(r"\bv-html\s*=\s*\"([^\"]*)\"", code):
            judge(m.start(), m.group(1), m.group(1), "v-html")
        for m in finditer(r"\{@html\s+([^}]*)\}", code):
            judge(m.start(), m.group(1), m.group(1), "{@html}")
        if not fs.sf.is_client:
            for m in finditer(r"\b(?:res|reply)\s*\.\s*send\s*\(", bare):
                arg = first_arg(bare, m.end() - 1)
                if arg and re.search(r"<\w", code[arg[0]:arg[1]]):
                    k = fs.kinds(code[arg[0]:arg[1]], bare[arg[0]:arg[1]], m.start(), sink="html")
                    if k & {"user", "llm"}:
                        judge(m.start(), code[arg[0]:arg[1]], bare[arg[0]:arg[1]], "HTML response")
        if not fs.sf.is_client:
            # res.render("search", { term: req.query.q }) and the EJS view prints <%- term %>: reflected XSS
            for m in finditer(r"\bres\s*\.\s*render\s*\(\s*['\"]([\w/.-]+)['\"]", code):
                lo, hi = fs.scope_of(m.start())
                keys = set(re.findall(r"(\w+)\s*:\s*(?:req|request)\s*\.\s*(?:body|query|params)\b", code[lo:hi]))
                view = m.group(1) if m.group(1).endswith(".ejs") else m.group(1) + ".ejs"
                tpl = next((f for f in self.p.files if f.rel == view or f.rel.endswith("/" + view)), None) if keys else None
                text = (tpl.text or "") if tpl is not None else ""
                for t in re.finditer(r"<%-([^%]*)%>", text):
                    if t.group(1).strip().startswith("include"):
                        continue  # <%- include(view) %> renders another template, it prints nothing raw
                    hit = next((k for k in sorted(keys) if re.search(r"\b" + k + r"\b", t.group(1))), None)
                    if hit and tpl is not None:
                        self.emit(Finding(rule_id="FE001", file=tpl.rel, line=text.count("\n", 0, t.start()) + 1,
                                          message=f"{hit} comes from the request ({fs.sf.rel}) and is printed unescaped "
                                                  "with <%- %>; use <%= %>.", severity="high"))
        if fs.sf.kind == "html":
            # |safe on staff-authored CMS fields or generated docs is the intent (benchmark: 26 of 26 such findings
            # on djangoproject.com and others were false), so only values named like user or model input are reported
            for m in finditer(r"\{\{([^}\n]*)\|\s*safe\b[^}\n]*\}\}", code):
                if USER_TEMPLATE_VALUE.search(m.group(1)):
                    self.add(fs, "FE001", m.start(), "Template output marked safe, so it is not HTML-escaped.", "medium")
            if not re.search(r"(?i)e-?mail|\.txt$", fs.sf.rel):  # plain-text email templates turn escaping off on purpose
                for m in finditer(r"\{%\s*autoescape\s+(?:false|off)\s*%\}", code):
                    self.add(fs, "FE001", m.start(), "Template autoescaping is turned off.", "medium")

    # ------------------------------------------------------------------ llm
    def check_llm(self, fs: FileState) -> None:
        code, bare = fs.v.code, fs.v.bare
        has_llm = bool(H.LLM_CALL_JS.search(code))
        # direct provider calls from the browser
        for m in finditer(r"\bdangerouslyAllowBrowser\s*:\s*true", code):
            if self._own_backend(fs, m.start()):
                continue
            self.add(fs, "FE002", m.start(), "dangerouslyAllowBrowser: true ships the API key to the browser.")
        if fs.sf.is_client and not re.search(r"(?i)(?:^|/)[^/]*(?:prototype|mockup)s?[^/]*/", fs.sf.rel):  # design mockups are not shipped
            seen_lines = set()
            for m in finditer(H.LLM_HOSTS.pattern + r"|\bnew\s+(?:OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI|Groq|Mistral|CohereClient|ChatOpenAI|ChatAnthropic)\s*\(", code):
                line = fs.sf.line_at(m.start())
                if line in seen_lines or "dangerouslyAllowBrowser" in fs.sf.line(line):
                    continue
                if PLACEHOLDER_OPEN.search(code, max(0, m.start() - 220), m.start()):
                    continue  # an example shown in an input (placeholder="e.g. https://api.openai.com/v1"), not a call
                if re.search(r"(?i)\b\w*(?:url|endpoint)\s*:\s*[\w$.?]+\s*(?:\|\||\?\?)\s*['\"`](?:https?://)?$",
                             code[max(0, m.start() - 120):m.start()]):
                    continue  # apiUrl: form.apiUrl || 'https://api.openai.com/v1': a form default, not a call
                seen_lines.add(line)
                self.add(fs, "FE002", m.start(), "AI provider called directly from browser code; the key is exposed to every visitor.")
            m_sp = re.search(r"\brole\s*:\s*['\"]system['\"]\s*,\s*content\s*:\s*['\"`][^'\"`]{20,}"
                             r"|\b(?:systemPrompt|SYSTEM_PROMPT|systemMessage|system_prompt|systemInstruction)\s*[:=]\s*['\"`][^'\"`]{40,}"
                             r"|['\"`]You are (?:a|an|the)\b[^'\"`]{80,}", code)
            if m_sp and bare[m_sp.start()] == code[m_sp.start()]:
                self.add(fs, "LLM007", m_sp.start(), "A system prompt is defined in code that ships to the browser.")
        # untrusted text in the system prompt
        if has_llm:
            for m in finditer(r"\brole\s*:\s*['\"]system['\"]", code):
                start = self._enclosing_brace(bare, m.start())
                if start < 0:
                    continue
                end = match_close(bare, start)
                obj_code = code[start:end]
                cm = re.search(r"\bcontent\s*:\s*", obj_code)
                if cm:
                    a = start + cm.end()
                    self._system_prompt(fs, m.start(), code[a:stmt_end(bare, a)], bare[a:stmt_end(bare, a)])
            for m in finditer(r"(?<![\w$.])(?:system|systemInstruction|instructions)\s*:\s*", bare):
                a = m.end()
                b = stmt_end(bare, a)
                self._system_prompt(fs, m.start(), code[a:b], bare[a:b])
        # JSON.parse of model output outside a try block
        for m in finditer(r"\bJSON\s*\.\s*parse\s*\(", bare):
            arg = first_arg(bare, m.end() - 1)
            # JSON mode is looked for earlier in the enclosing function; it is not traced back to the call itself
            if (arg and "llm" in fs.kinds(code[arg[0]:arg[1]], bare[arg[0]:arg[1]], m.start()) and not self._inside_try(bare, m.start())
                    and not H.JSON_MODE.search(code, max(fs.scope_of(m.start())[0], m.start() - 3000), m.start())):
                self.add(fs, "LLM011", m.start(), "Model output is parsed with JSON.parse() without handling invalid JSON.")
        # token limits
        for m in finditer(r"\.\s*(?:chat\s*\.\s*completions\s*\.\s*(?:create|parse)|completions\s*\.\s*create|responses\s*\.\s*create)\s*\(|\b(?:generateText|streamText|generateObject|streamObject)\s*\(", bare):
            arg = first_arg(bare, m.end() - 1)
            if not arg:
                continue
            a_code = code[arg[0]:arg[1]].strip()
            if a_code.startswith("{"):
                bounded = MAXTOK.search(a_code) or re.search(r"\.\.\.\s*[\w$]", a_code)
            else:
                bounded = MAXTOK.search(fs.decl_rhs.get(a_code, "max_tokens"))
            if not bounded:
                self.add(fs, "LLM003", m.start(), "Model call has no output token limit.")
        if not MAXTOK.search(code):
            m_tok = re.search(r"\.\s*generateContent(?:Stream)?\s*\(|\bfetch\s*\(\s*['\"`]" + H.LLM_HOSTS.pattern
                              + r"[^'\"`]*(?:completions|/messages|generateContent|/responses)", code)
            if m_tok:
                self.add(fs, "LLM003", m_tok.start(), "Model call has no output token limit (maxOutputTokens / max_tokens).")
        # unbounded agent loops
        for m in finditer(r"\bwhile\s*\(\s*true\s*\)|\bfor\s*\(\s*;\s*;\s*\)", bare):
            brace = bare.find("{", m.end())
            if brace < 0:
                continue
            body = code[brace:match_close(bare, brace)]
            if self.calls_llm(body) and not BOUND.search(body):
                self.add(fs, "LLM009", m.start(), "Loop calls a model with no step or budget limit.")
        # agent loops: run while the model keeps asking for tools (LLM020)
        for m in finditer(r"\bwhile\s*\(", bare):
            if re.match(r"\s*true\s*\)", bare[m.end():m.end() + 10]):
                continue  # LLM009's
            close = match_close(bare, m.end() - 1)
            if close < 0 or not AGENT_LOOP_TEST.search(code[m.end():close]):
                continue
            after = bare[close + 1:close + 40].lstrip()
            if after.startswith("{"):
                brace = close + 1 + bare[close + 1:].find("{")
                body = code[brace:match_close(bare, brace)]
            else:  # `do { ... } while (cond);`
                start = bare.rfind("do", 0, m.start())
                body = code[start:m.start()] if start >= 0 and m.start() - start < 20000 else ""
            if body and self.calls_llm(body) and not BOUND.search(code[m.end():close] + body):
                self.add(fs, "LLM020", m.start(), "Agent loop calls the model until it stops asking for tools, with no step limit.")
        for m in finditer(H.DANGEROUS_AGENT_OPTIONS, code):
            if bare[m.start()] != code[m.start()]:
                continue  # inside a string literal
            self.add(fs, "LLM006", m.start(), f"Dangerous agent option: {m.group(0).strip()[:60]}")

    def _own_backend(self, fs: FileState, off: int) -> bool:
        """The client options object sets baseURL to something other than an AI provider (a proxy)."""
        start = self._enclosing_brace(fs.v.bare, off)
        if start < 0:
            return False
        obj = fs.v.code[start:match_close(fs.v.bare, start) + 1]
        m = re.search(r"\bbase_?ur[li]\s*:\s*([^,}\n]+)", obj, re.I)
        return m is not None and not H.LLM_HOSTS.search(m.group(1))

    @staticmethod
    def _inside_try(bare: str, pos: int) -> bool:
        depth = 0
        for k in range(pos, -1, -1):
            ch = bare[k]
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    if re.search(r"\btry\s*$", bare[max(0, k - 20):k]):
                        return True
                else:
                    depth -= 1
        return False

    @staticmethod
    def _enclosing_brace(bare: str, pos: int) -> int:
        depth = 0
        for k in range(pos, -1, -1):
            ch = bare[k]
            if ch in ")]}":
                depth += 1
            elif ch in "([{":
                if depth == 0:
                    return k if ch == "{" else -1
                depth -= 1
        return -1

    def _system_prompt(self, fs: FileState, off: int, expr_code: str, expr_bare: str) -> None:
        if is_static_string(expr_code):
            return
        parts = re.findall(r"\$\{([^}]*)\}", expr_code)
        if re.search(r"['\"`]\s*\+|\+\s*['\"`]", expr_code):
            parts.append(expr_bare)
        if not parts:
            return
        joined = " ".join(parts)
        k = fs.kinds(joined, joined, off, sink="prompt")
        if "user" in k:
            self.add(fs, "LLM001", off, "Request data is interpolated into the system prompt.", "high")
            return
        idents = set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)", joined))
        if any(H.USERISH_NAME.match(i) for i in idents):
            self.add(fs, "LLM001", off, "A user-supplied value appears to be interpolated into the system prompt.", "medium")

    def _check_client_misc(self, fs: FileState, code: str, bare: str, sf: SourceFile) -> None:
        for m in finditer(r"\b(?:local|session)Storage\s*\.\s*(?:getItem|setItem)\s*\(\s*['\"`](?:is_?admin|admin|role|user_?role|roles|permissions?|is_?premium|is_?pro|plan|tier|credits|subscription|is_?paid|access_?level|is_?verified)['\"`]", code, re.I):
            self.add(fs, "FE003", m.start(), "Authorization state is read from or written to browser storage.")
        for m in finditer(r"\blocalStorage\s*\.\s*setItem\s*\(\s*['\"`](?:[^'\"`]*(?:token|jwt|bearer|session_?id|credential)[^'\"`]*|(?:[^'\"`]*[._-])?(?:auth|session))['\"`]", code, re.I):
            if re.search(r"(?i)credential_?(?:id|public_?key)\b", m.group(0)):
                continue  # a WebAuthn credential id or public key is not a secret
            self.add(fs, "FE005", m.start(), "Auth token stored in localStorage.")
        for m in finditer(r"""['"`]https?://(?:localhost|127\.0\.0\.1)(?::\d+)?[/'"`]""", code):
            line = sf.line(sf.line_at(m.start()))
            if PLACEHOLDER_OPEN.search(code, max(0, m.start() - 220), m.start() + 1):  # the match opens the quote
                continue  # an example in an input: placeholder="http://localhost:9117/..."
            if re.search(r"typeof\s+window\s*===?\s*['\"]undefined['\"]", line):
                continue
            if _is_non_request_localhost(code, m, line, is_html=sf.kind == "html"):
                continue
            if not re.search(r"process\.env|import\.meta\.env|NODE_ENV|\bdev\b|__DEV__|isDev|development", line, re.I):
                self.add(fs, "FE007", m.start(), "Hardcoded localhost URL in frontend code.")
        for m in finditer(r"\b(?:SUPABASE_)?SERVICE_ROLE(?:_KEY)?\b|\bserviceRoleKey\b", code):
            if not _is_service_role_code_ref(code, bare, m):
                continue
            self.add(fs, "SEC009", m.start(), "Supabase service_role key referenced in browser code.")
            break

    # ----------------------------------------------------------------- misc
    def check_misc(self, fs: FileState) -> None:
        code, bare, sf = fs.v.code, fs.v.bare, fs.sf
        rel = sf.rel
        if sf.is_client:
            self._check_client_misc(fs, code, bare, sf)
        for m in finditer(r"addEventListener\s*\(\s*['\"]message['\"]\s*,", code):
            before = code[max(0, m.start() - 40):m.start()]
            if re.search(r"(?i)(?:worker\w*|self|port\d*|socket\w*|ws\w*|web_?socket\w*|server|client|conn\w*|channel|event_?source|sse)\s*(?:\.\s*current)?\s*\??\.\s*$", before) or (
                    re.search(r"(?i)(?:^|/)(?:workers?|websockets?)/|(?:worker|websocket|ws)\.[cm]?[jt]s$", sf.rel) and not re.search(r"\bwindow\s*\.\s*$", before)):
                continue  # Web Worker / WebSocket / server-socket channels have no foreign browser origin to check
            close = match_close(bare, bare.find("(", m.start()))
            seg = code[m.start():close]
            handler = re.search(r",\s*([A-Za-z_$][\w$]*)\s*\)?\s*$", seg)
            if handler and not re.search(r"=>|function", seg):
                seg += self.body_of(handler.group(1), fs) or ".origin"
            if ".origin" not in seg:
                self.add(fs, "FE004", m.start(), "message event handler does not check event.origin.")
        if re.search(r"(?:^|/)next\.config\.[cm]?[jt]s$", rel):
            for m in finditer(r"\bproductionBrowserSourceMaps\s*:\s*true", code):
                self.add(fs, "FE006", m.start(), "productionBrowserSourceMaps is enabled.")
        if re.search(r"(?:^|/)vite\.config\.[cm]?[jt]s$", rel):
            for m in finditer(r"\bsourcemap\s*:\s*true", code):
                self.add(fs, "FE006", m.start(), "Vite build emits public source maps.")
        # CORS: an open origin only matters together with credentials; without them the browser sends no
        # cookies, so another site cannot act as the logged-in user (benchmark: 34 of 35 were wildcard-only)
        for m in finditer(r"\bcors\s*\(", bare):
            args = self.call_args(fs, m.end() - 1)
            a = args[0][0] if args else ""
            if re.search(r"\borigin\s*:\s*(?:['\"]\*['\"]|true\b)", a) and re.search(r"\bcredentials\s*:\s*true", a):
                self.add(fs, "BE012", m.start(), "CORS allows any origin together with credentials.", "high")
        if re.search(r"Access-Control-Allow-Credentials['\"`]\s*[,:]\s*['\"`]?true", code, re.I):
            for m in finditer(r"Access-Control-Allow-Origin['\"`]\s*[,:]\s*(?:['\"`]\*['\"`]|(?:req|request)\s*\.\s*headers\s*(?:\.\s*origin|\[\s*['\"]origin['\"]\s*\]|\.get\s*\(\s*['\"]origin['\"]\s*\)))", code, re.I):
                self.add(fs, "BE012", m.start(), "CORS header allows any (or a reflected) origin together with credentials.", "high")
        for m in finditer(r"\brejectUnauthorized\s*:\s*false|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", code):
            self.add(fs, "BE013", m.start(), "TLS certificate verification is disabled.")
        for m in finditer(r"createHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)\s*\.\s*update\s*\(\s*[^)]*pass", code, re.I):
            self.add(fs, "BE014", m.start(), "Password hashed with a fast hash instead of bcrypt/argon2.")
        for m in finditer(r"\.\s*password\s*(?:===?|!==?)\s*(?:(?:req|request)\s*\.\s*body\s*\.\s*password|password|body\s*\.\s*password|input\s*\.\s*password|credentials\s*\.\s*password|data\s*\.\s*password)\b|(?<![\w$.])password\s*(?:===?|!==?)\s*[\w$]+\s*\.\s*password\b", bare):
            self.add(fs, "BE014", m.start(), "Password compared in plaintext; passwords appear to be stored unhashed.")
        for m in finditer(r"Math\s*\.\s*random\s*\(\s*\)", bare):
            if not _is_anonymous_random_fallback(code, bare, m.start()):
                self.add(fs, "BE015", m.start(), "Math.random() used to generate a secret value.")
        for m in finditer(r"\balgorithms\s*:\s*\[[^\]]*['\"]none['\"]", code, re.I):
            self.add(fs, "BE016", m.start(), "JWT verification accepts the 'none' algorithm.")
        for m in finditer(r"\bignoreExpiration\s*:\s*true", code):
            self.add(fs, "BE016", m.start(), "JWT expiry is ignored.", "medium")
        if not sf.is_client and re.search(r"\bjwt\s*\.\s*decode\s*\(", bare) and not re.search(r"\b(?:jwt\s*\.\s*verify|jwtVerify)\s*\(", bare):
            m_jwt = re.search(r"\bjwt\s*\.\s*decode\s*\(", bare)
            if m_jwt:
                self.add(fs, "BE016", m_jwt.start(), "jwt.decode() does not verify the signature, and jwt.verify() is not used in this file.", "medium")
        for m in finditer(r"\b(?:res|reply)\s*(?:\.\s*status\s*\([^)]*\))?\s*\.\s*(?:json|send)\s*\([^;]*?\b(?:err|error|e|ex)\s*\.\s*stack\b", bare):
            self.add(fs, "BE017", m.start(), "Stack trace returned to the client.")
        # auth stubs
        for m in finditer(AUTH_STUB, code):
            stub_name = m.group(1)
            if stub_name.lower() in ("isauthenticated", "isanonymous", "isactive", "requireauthentication"):
                continue
            if re.search(r"\(\s*\)\s*(?::|\{|=>)", m.group(0)):
                continue  # zero-arg getter/property stub (e.g. User.isAuthenticated())
            self.add(fs, "AUTH008", m.start(), f"`{stub_name}` always returns true.")
        # ReDoS nested quantifiers in regex literals or new RegExp("...")
        if not fs.sf.is_vendored and not fs.sf.secrets_only and not fs.sf.rel.endswith(".min.js") and fs.sf.kind == "js":
            for m in finditer(r"\bnew\s+RegExp\s*\(\s*(['\"])((?:\\.|[^'\"\\]){4,300})\1", code):
                if H.has_nested_quantifier(m.group(2)):
                    self.add(fs, "BE023", m.start(), "Regular expression contains a nested quantifier (ReDoS risk).")
            # Regex literals have their body blanked in `bare` (`/` ... `/`); recover original pattern from `code`
            if "/" in code:
                pos = 0
                n_code = len(code)
                while pos < n_code:
                    sl = code.find("/", pos)
                    if sl < 0:
                        break
                    if bare[sl] == "/" and sl + 1 < n_code and bare[sl + 1] != "/":
                        # Check if bare blanked the interior (confirming lexer treated it as a regex literal)
                        end_sl = code.find("\n", sl + 1)
                        limit = n_code if end_sl < 0 else end_sl
                        j = sl + 1
                        in_cls = False
                        while j < limit:
                            ch = code[j]
                            if ch == "\\":
                                j += 2
                                continue
                            if ch == "[":
                                in_cls = True
                            elif ch == "]":
                                in_cls = False
                            elif ch == "/" and not in_cls:
                                break
                            j += 1
                        if j < limit and code[j] == "/" and bare[j] == "/" and j - sl > 2 and bare[sl + 1:j].strip() == "":
                            pat = code[sl + 1:j]
                            if H.has_nested_quantifier(pat):
                                self.add(fs, "BE023", sl, "Regular expression contains a nested quantifier (ReDoS risk).")
                            pos = j + 1
                            continue
                    pos = sl + 1
        # swallowed errors
        for m in finditer(r"\bcatch\s*(?:\(\s*[\w$]*\s*(?::\s*\w+)?\s*\))?\s*\{\s*\}|\.\s*catch\s*\(\s*(?:\(\s*[\w$]*\s*\)|[\w$]+)\s*=>\s*\{\s*\}\s*\)", code):
            if re.search(r"//|/\*", (sf.text or "")[m.start():m.end()]) or _is_benign_empty_catch(fs.sf.rel, code, m):
                continue  # explanatory comment, dev/screenshot tool, UI confirm cancel, or best-effort storage
            self.add(fs, "QA003", m.start(), "Error is caught and ignored.")
        # secrets printed to logs
        for m in finditer(r"\bconsole\s*\.\s*(?:log|info|debug|warn|error)\s*\(", bare):
            close = match_close(bare, m.end() - 1)
            seg_code = code[m.end():close]
            seg_bare = bare[m.end():close]
            if re.search(r"process\s*\.\s*env\s*\.\s*\w*(?:KEY|SECRET|TOKEN|PASSWORD|PASS)\w*", seg_code) or re.search(
                    r"(?<![\w$])(?:[\w$]+\s*\.\s*)?(?:apiKey|api_key|secretKey|secret|password|passwd|accessToken|access_token|privateKey|private_key|serviceRoleKey|token)\b(?!\s*[.(\[])", seg_bare):
                self.add(fs, "SEC010", m.start(), "A secret value is written to the console.")

    def check_comments(self, fs: FileState) -> None:
        for a, b in fs.v.comments:
            text = (fs.sf.text or "")[a:b]
            m = security_todo_match(text)
            if m:
                self.add(fs, "QA004", a + m.start(), f"Comment: {text.strip()[:120]}")

    # --------------------------------------------------------------- routes
    def _route(self, fs: FileState, off: int, path: str, methods: List[str], body: str, framework: str,
               middleware: str = "", known: bool = True) -> None:
        sf = fs.sf
        by_rel = {f.sf.rel: f for f in self.files}
        mw_auth = self._middleware_auth_status(fs, middleware, by_rel) if middleware else False
        auth = bool(H.AUTH_EVIDENCE.search(body) or mw_auth or H.CUSTOM.is_auth(middleware + body))
        if sf.rel in self.authed_files or off > sf.cache.get("auth_from", 10 ** 12):
            auth = True
        if framework == "nestjs" and self.nest_global_guards:
            auth = True
        if DEV_ONLY.search(body):
            auth = True  # throws outside development: not reachable in production
        if framework == "supabase-edge" and re.search(r"""headers\s*\.\s*get\s*\(\s*['"]authorization['"]""", body, re.I) \
                and not self._jwt_check_disabled(path.rsplit("/", 1)[-1]):
            auth = True  # requires a bearer token and the platform verifies it before the function runs
        if not known:
            auth = True  # handler body not found; do not guess
        params = re.findall(r"(?:<(?:\w+:)?(\w+)>|\{(\w+)\}|:(\w+)|\[(?:\.\.\.)?(\w+)\])", path)
        GUARD.publish("js routes", self.routes, Route(
            file=sf.rel, line=sf.line_at(off), path=path, methods=methods, body=middleware + "\n" + body,
            framework=framework, lang="js", has_auth=auth, calls_llm=known and self.calls_llm(body),
            reads_body=bool(re.search(r"\b(?:req|request)\s*\.\s*body\b|\b(?:req|request)\s*\.\s*(?:json|formData)\s*\(|\bc\s*\.\s*req\s*\.\s*(?:json|parseBody)\s*\(|\bevent\s*\.\s*body\b", body)),
            params=[next(x for x in p if x) for p in params], resolved=known,
        ))

    def _nest_routes(self, fs: FileState) -> None:
        code, bare = fs.v.code, fs.v.bare
        if "@Controller" not in code:
            return
        by_rel = {f.sf.rel: f for f in self.files}
        named, defaults, _ = self._file_import_bindings(fs, by_rel)
        for m_ctrl in finditer(NEST_CTRL_DECORATOR, code):
            raw_prefix = (m_ctrl.group(1) or "").strip("'\"`")
            ctrl_prefix = "/" + raw_prefix.strip("/") if raw_prefix else "/"
            m_cls = CLASS_DEF.search(bare, m_ctrl.end())
            if not m_cls or m_cls.start() - m_ctrl.end() > 400:
                continue
            cls_name = m_cls.group(1)
            cls_info = self.classes.get((fs.sf.rel, cls_name))
            brace = m_cls.end() - 1
            cls_end = match_close(bare, brace)
            if cls_end <= brace:
                continue
            cls_header = code[m_ctrl.start():m_cls.start()]
            cls_guards = " ".join(re.findall(r"@UseGuards\s*\(([^()\n]{0,200})\)", cls_header))
            for m_rt in finditer(NEST_ROUTE_DECORATOR, code[brace:cls_end]):
                dec_off = brace + m_rt.start()
                verb = m_rt.group(1).upper()
                sub = (m_rt.group(3) or "").strip("/")
                path = join_path(ctrl_prefix, sub) if sub else ctrl_prefix
                # Guards immediately before or after the route decorator on this method
                prev_end = max(brace + 1, code.rfind("}", brace, dec_off), code.rfind(";", brace, dec_off))
                ctx_before = code[max(prev_end, dec_off - 300):dec_off]
                p_open = bare.find("(", brace + m_rt.end())
                p_close = match_close(bare, p_open) if p_open >= 0 else -1
                m_brace = bare.find("{", p_close) if p_close >= 0 else -1
                m_end = match_close(bare, m_brace) if m_brace >= 0 else -1
                if m_end <= m_brace:
                    continue
                ctx_between = code[brace + m_rt.end():p_open] if p_open > brace + m_rt.end() else ""
                m_guards = " ".join(re.findall(r"@UseGuards\s*\(([^()\n]{0,200})\)", ctx_before + "\n" + ctx_between))
                mw = (cls_guards + " " + m_guards).strip()
                m_body = code[dec_off:m_end + 1]
                # Follow `this.service.method(...)` into DI service bodies so writes & LLM calls are visible
                if cls_info is not None:
                    extra_bodies: List[str] = []
                    for fm in re.finditer(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", m_body):
                        type_name = cls_info["ctor_fields"].get(fm.group(1))
                        if not type_name:
                            continue
                        cls_key: Optional[Tuple[str, str]] = None
                        if (fs.sf.rel, type_name) in self.classes:
                            cls_key = (fs.sf.rel, type_name)
                        elif type_name in named:
                            rel_t, orig = named[type_name]
                            rel_t = self._resolve_module_file(by_rel[rel_t], orig, by_rel) or rel_t
                            if (rel_t, orig) in self.classes:
                                cls_key = (rel_t, orig)
                        elif type_name in defaults:
                            rel_t = self._resolve_module_file(by_rel[defaults[type_name]], "default", by_rel) or defaults[type_name]
                            cls_key = next((k for k in self.classes if k[0] == rel_t), None)
                        if cls_key is not None:
                            s_target = self._resolve_class_method(cls_key, fm.group(2))
                            if s_target is not None:
                                extra_bodies.append(s_target[0].v.code[s_target[1]:s_target[2]])
                    if extra_bodies:
                        m_body += "\n" + "\n".join(extra_bodies)
                self._route(fs, dec_off, path, [verb], m_body, "nestjs", mw, True)

    def extract_routes(self, fs: FileState) -> None:
        sf, code, bare = fs.sf, fs.v.code, fs.v.bare
        rel = sf.rel
        self._nest_routes(fs)
        if fs.is_framework:
            for m in finditer(ROUTE_CALL, code):
                if not ROUTER_NAME.match(m.group(1)) or bare[m.start():m.end()].count("(") != 1:
                    continue
                open_paren = code.index("(", m.end(2))
                args = self.call_args(fs, open_paren)
                if len(args) < 2:
                    continue
                handler = args[-1][0].strip()
                middleware = " ".join(a[0] for a in args[1:-1])
                if "=>" in handler or handler.startswith(("function", "async")):
                    body, known = handler, True
                elif re.fullmatch(r"[A-Za-z_$][\w$.]*", handler):
                    found = self.body_of(handler, fs)
                    body, known = (found or ""), found is not None
                else:
                    body, known = handler, True
                self._route(fs, m.start(), m.group(4), [m.group(2).upper()], body, "express", middleware, known)
            for m in finditer(ROUTE_CHAIN, code):
                if not ROUTER_NAME.match(m.group(1)):
                    continue
                path = m.group(3)
                pos = m.end()
                chain_mw = ""
                for _ in range(10):
                    cm = re.match(r"\s*\.\s*(get|post|put|patch|delete|all)\s*\(", bare[pos:pos + 60])
                    if not cm:
                        break
                    open_paren = pos + cm.end() - 1
                    close = match_close(bare, open_paren)
                    if close < 0:
                        break
                    args = self.call_args(fs, open_paren)
                    method = cm.group(1).upper()
                    if args:
                        handler = args[-1][0].strip()
                        mw = (chain_mw + " " + " ".join(a[0] for a in args[:-1])).strip()
                        if method == "ALL":
                            chain_mw = (chain_mw + " " + " ".join(a[0] for a in args)).strip()
                        else:
                            if "=>" in handler or handler.startswith(("function", "async")):
                                body, known = handler, True
                            elif re.fullmatch(r"[A-Za-z_$][\w$.]*", handler):
                                found = self.body_of(handler, fs)
                                body, known = (found or ""), found is not None
                            else:
                                body, known = handler, True
                            self._route(fs, pos + cm.start(), path, [method], body, "express", mw, known)
                    pos = close + 1
        app_route = re.search(r"(?:^|/)app/(.*?)/?route\.[cm]?[jt]sx?$", rel)
        kit_route = re.search(r"(?:^|/)src/routes/(.*?)/?\+server\.[jt]s$", rel)
        route_m = app_route or kit_route
        if route_m:
            segs = route_m.group(1)
            path = "/" + "/".join(s for s in segs.split("/") if s and not (s.startswith("(") and s.endswith(")")))
            for m in finditer(r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*(?::[^=]+)?=", bare):
                method = m.group(1) or m.group(2)
                if m.group(1):
                    p_open = bare.find("(", m.end())
                    p_close = match_close(bare, p_open) if p_open >= 0 else -1
                    brace = bare.find("{", p_close) if p_close >= 0 else -1
                    end = match_close(bare, brace) if brace >= 0 else -1
                    body = code[m.start():end + 1] if end > 0 else code[m.start():]
                else:
                    body = code[m.start():stmt_end(bare, m.end())]
                helpers = self._local_helpers(fs, body)
                self._route(fs, m.start(), path, [method], body + helpers, "next-app" if app_route else "sveltekit")
        pages_api = re.search(r"(?:^|/)pages/api/(.+?)\.[cm]?[jt]sx?$", rel)
        if pages_api:
            path = "/api/" + re.sub(r"(?:^|/)index$", "", pages_api.group(1))
            methods = sorted(set(re.findall(r"\bmethod\s*(?:===?|!==?)\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", code))) or ["ALL"]
            m_def = re.search(r"\bexport\s+default\b", bare)
            self._route(fs, m_def.start() if m_def else 0, path, methods, code, "next-pages")
        if re.search(r"^\s*['\"]use server['\"]", code[:600], re.M):
            for m in finditer(r"\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|\bexport\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*async\b", bare):
                name = m.group(1) or m.group(2)
                brace = bare.find("{", m.end())
                end = match_close(bare, brace) if brace >= 0 else -1
                body = code[m.start():end + 1] if end > 0 else ""
                if H.MUTATION_EVIDENCE.search(body):
                    self._route(fs, m.start(), "server action " + name, ["POST"], body + self._local_helpers(fs, body), "next-server-action")
        edge = re.search(r"(?:^|/)supabase/functions/([^/_][^/]*)/index\.[jt]s$", rel)
        if edge:
            m_srv = re.search(r"\b(?:Deno\s*\.\s*)?serve\s*\(", bare)
            self._route(fs, m_srv.start() if m_srv else 0, "/functions/v1/" + edge.group(1), ["ALL"], code, "supabase-edge")
        for m in finditer(r"\bonRequest\s*\(", bare):
            close = match_close(bare, m.end() - 1)
            self._route(fs, m.start(), "firebase function", ["ALL"], code[m.start():close], "firebase-functions")
        for m in finditer(r"\bonCall\s*\(", bare):
            close = match_close(bare, m.end() - 1)
            self._route(fs, m.start(), "firebase callable", ["POST"], code[m.start():close], "firebase-functions")

    def _jwt_check_disabled(self, function: str) -> bool:
        for f in self.p.files:
            if f.rel.endswith("supabase/config.toml") and f.text:
                block = re.search(r"\[functions\." + re.escape(function) + r"\]([^\[]*)", f.text)
                if block and re.search(r"verify_jwt\s*=\s*false", block.group(1)):
                    return True
        return False

    def _local_helpers(self, fs: FileState, body: str) -> str:
        """Bodies of helpers the handler calls (same file, or imported from the project), one level deep,
        so `const user = await getServerProfile()` implemented in lib/ counts as an auth check."""
        out = []
        for name in sorted(set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", body))):
            if name in ("GET", "POST", "PUT", "PATCH", "DELETE") or name in NOT_FUNC:
                continue
            found = self.body_of(name, fs)
            if found and len(found) < 20000:
                out.append(found)
                out.extend(self._same_file_callees(name, fs, found))
        return "\n".join(out)

    def _same_file_callees(self, name: str, near: FileState, body: str) -> List[str]:
        """Private functions the helper calls in its own module (validateUploadedImage -> deleteRejectedUpload)."""
        defs = self.func_index.get(name.split(".")[-1]) or []
        home = next((d[0] for d in defs if d[0] is near), defs[0][0] if len(defs) == 1 else None)
        if home is None:
            return []
        out = []
        for callee in sorted(set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", body)) - {name}):
            for fs, a, b in self.func_index.get(callee) or []:
                # only for the write or model call it adds; its auth or ownership text stays one level out
                callee_body = fs.v.code[a:b]
                if fs is home and b - a < 20000 and (H.MUTATION_EVIDENCE.search(callee_body) or H.LLM_CALL_JS.search(callee_body)):
                    out.append(callee_body)
        return out
