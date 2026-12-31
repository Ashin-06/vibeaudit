"""Python analysis on the real AST, with taint tracking inside functions and through calls.

A call that passes tainted values to a function of the project (in the same file, a method of `self`, or a
function imported from another module of the project) is followed: the function is walked again with those
parameters tainted, up to CALL_DEPTH calls deep, so a sink in a helper is reported where it is, with the call
it came through. Calls whose callee cannot be resolved statically (dynamic dispatch, instances of other classes,
`*args`) are not followed.

Taint kinds:
  user - data from an HTTP request (Flask, FastAPI, Django, Starlette) or a route parameter
  llm  - text returned by a model call
  tool - arguments of an agent tool function (the model chooses them)
"""
from __future__ import annotations

import ast
import re
from typing import AbstractSet, Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from . import heuristics as H
from .files import Project, SourceFile, production_overrides, py_tree, source_segment, walk
from .guard import GUARD
from .lexer import py_views
from .model import Finding, Route, join_path, make_evidence

Emit = Callable[[Finding], None]
# a database read returns stored rows, not the request data that was passed as a query parameter
DB_READS = {"fetchrow", "fetchval", "fetchone", "fetchall", "fetchmany", "scalar", "scalars", "scalar_one",
            "scalar_one_or_none", "one_or_none"}
# SQLAlchemy statement builders: execute(select(...).where(...)) runs a parameterised statement object
ORM_BUILDERS = {"select", "where", "filter", "filter_by", "limit", "offset", "order_by", "join", "outerjoin", "values",
                "select_from", "returning", "group_by", "having", "options", "distinct", "with_only_columns", "in_"}
FIXED_HOST = re.compile(r"https?://[^/{%]+/")
VECTOR_METHODS = {"similarity_search", "similarity_search_with_score", "similarity_search_with_relevance_scores",
                  "max_marginal_relevance_search", "asimilarity_search", "query", "search", "get", "delete", "query_points"}
VECTOR_FILTER_KWS = {"filter", "filters", "where", "where_document", "query_filter", "expr"}
NON_DB_RECEIVER = re.compile(r"(?i)(?:registry|tools?$|tool_|executor|dispatcher|handler)")
# raw-SQL entry points of drivers and wrappers (SQLAlchemy, asyncpg, databases, Spark, DB-API helpers); the
# ambiguous names only count on a receiver named like a database handle (`db_conn.query(sql)`, not `index.query(q)`)
RAW_SQL_METHODS = {"exec_driver_sql", "execute_sql", "exec_sql", "run_sql", "raw_query", "fetchrow", "fetchval", "query_df",
                   "mogrify", "execute_raw", "raw_sql"}
DB_ONLY_METHODS = {"query", "query_ex", "fetch", "fetch_all", "fetch_one", "fetch_val", "sql", "run_query", "execute_query"}
DB_RECEIVER = re.compile(r"(?i)^(?:\w*_)?(?:db|database|conn|connection|connector|cursor|cur|engine|dbo|pool|spark|duckdb|sqlite|pg|"
                         r"mysql|postgres|psql|clickhouse|ch_client|snowflake|bq|bigquery)(?:_\w*)?$|^(?:db|conn)\w*$")
CONTAINER_ADDS = {"append", "extend", "insert", "add", "appendleft"}
CALL_DEPTH = 6  # calls followed from a route, tool or model output to a sink
Taint = Dict[str, int]  # kind -> line where it entered
Step = Tuple[str, int, str]  # (file, line, note): one propagation step of a flow trace
MAX_STEPS = 24

HTTP_HANDLER_BASES = {"BaseHTTPRequestHandler", "SimpleHTTPRequestHandler", "CGIHTTPRequestHandler"}
USER_ATTRS = {
    "args", "form", "json", "get_json", "data", "get_data", "values", "files", "cookies", "headers",
    "query_params", "path_params", "body", "stream", "POST", "GET", "FILES", "COOKIES", "META", "query_string",
    # the URL and Host header are attacker-chosen too (`'%s' % request.url` in an error page is a classic SSTI)
    "url", "base_url", "url_root", "host_url", "host", "full_path", "path", "referrer",
    # Flask URL variables, aiohttp path and query (`request.rel_url.query`), Starlette / Django REST query
    "view_args", "match_info", "rel_url", "query", "raw_path",
}
# Django class-based views and DRF views: `self.kwargs` holds the URL captures, `self.request` the request
DJANGO_VIEW_BASE = re.compile(r"(?:^|\.)\w*(?:View|ViewSet|APIView|Mixin)$")
PLAIN_DJANGO_CBV = {"View", "TemplateView", "FormView", "CreateView", "UpdateView", "DeleteView", "DetailView", "ListView"}
PLAIN_DJANGO_MIXINS = {"CsrfExemptMixin", "JSONResponseMixin", "ContextMixin", "FormMixin", "TemplateResponseMixin", "object"}
DJANGO_URL_AUTH = re.compile(
    r"(login_required|staff_member_required|permission_required|user_passes_test|superuser_required|admin_view)"
    r"\s*\(\s*([A-Z]\w*)\s*\.\s*as_view\s*\(")
UNIVERSAL_SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "UUID", "uuid4",
    "ip_address", "IPv4Address", "IPv6Address",
    "hexdigest", "isdigit", "isalnum", "count",
    "startswith", "endswith", "type", "isinstance", "hash", "id",
}
SANITIZERS = UNIVERSAL_SANITIZERS | {"literal_eval", "secure_filename", "escape", "quote", "basename", "clean", "urlencode", "quote_plus"}
_SINK_CONTEXTS = ("html", "shell", "path", "path_rw", "url", "redirect", "sql", "code", "deser", "nosql", "prompt")
MONGO_METHODS = {
    "find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
    "update_one", "update_many", "delete_one", "delete_many", "count_documents", "aggregate",
}
MONGO_MARKERS = ("pymongo", "motor", "mongoengine", "beanie", "MongoClient", "AsyncIOMotorClient")
MONGO_OP_RE = re.compile(r"""['"]\$(?:where|in|nin|or|and|not|nor|regex|gt|gte|lt|lte|ne|eq|exists|expr)['"]""")
MONGO_QUERY_NAME = re.compile(r"(?i)^(?:query|filter|mongo_?query|mongo_?filter|criteria|selector)$")
PATH_VAR_NAME = re.compile(r"(?i)^(?:p|path|file_?path|fpath|target|dest|src_?path|out_?path|doc_?path|resolved|candidate)$")
HTTP_CLIENT_CTORS = ("requests.Session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "urllib3.PoolManager")
CYPHER_KW = re.compile(r"(?i)\b(?:OPTIONAL\s+)?MATCH\s*\([^)\n]{0,120}\)|\bDETACH\s+DELETE\b|\bMERGE\s*\([^)\n]{0,120}\)")
KQL_KW = re.compile(
    r"(?i)(?:\|\s*(?:where|project|summarize|take|limit|extend|join|order\s+by|sort\s+by|count"
    r"|getschema|sample|distinct|top|parse|evaluate|mv-expand|render|union)\b"
    r"|(?:^|\s)\.(?:show|drop|alter|create|set|append|ingest|clear|delete)\s+"
    r"(?:table|tables|database|databases|function|policy|extent|ingestion)\b)"
)


def _sanitizer_contexts(call: ast.Call, mod_imports: Dict[str, Tuple[str, Optional[str], int]]) -> Set[str]:
    d = dotted(call.func)
    name = last_name(call.func) or ""
    if name in UNIVERSAL_SANITIZERS or name in H.CUSTOM.sanitizers:
        return {"*"}
    ctxs: Set[str] = set()
    low_full = f"{d}.{name}".lower()
    if name == "literal_eval":
        ctxs.add("code")
    if name in ("secure_filename", "basename") or re.match(r"(?i)^(?:sanitize_?(?:file|path)|clean_?path)", name):
        ctxs.add("path")
    q_mod = mod_imports.get("quote", ("",))[0] if d == "quote" else ""
    if d.endswith(("shlex.quote", "pipes.quote")) or q_mod in ("shlex", "pipes") \
            or re.match(r"(?i)^(?:shell_?escape|escape_?shell|quote_?shell)", name):
        ctxs.add("shell")
    if name in ("urlencode", "quote_plus") or d.endswith(("urllib.parse.quote", "parse.quote")) \
            or "urllib" in q_mod:
        ctxs.add("url")
    if name in ("urlencode", "quote_plus"):
        ctxs.add("redirect")
    if name in ("escape_string", "sql_escape", "escape_identifier", "Identifier", "Literal") \
            or d.endswith(("sql.Identifier", "sql.Literal", "pymysql.converters.escape_string")) \
            or re.match(r"(?i)^(?:sql_?escape|escape_?sql)", name):
        ctxs.add("sql")
    if name in ("escape", "escape_html", "html_escape", "bleach_clean", "clean") or (
            re.match(r"(?i)^(?:sanitize|escape|clean)", name)
            and not any(k in low_full for k in ("sql", "shell", "cmd", "path", "file", "url", "cypher"))):
        ctxs.add("html")
    return ctxs


def _safe_mongo_filter(node: ast.AST) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    if not node.values:
        return True
    for k, v in zip(node.keys, node.values, strict=True):
        key_name = const_str(k) if k is not None else None
        if k is None or key_name is None or key_name == "$where":
            return False
        if isinstance(v, ast.Dict) and len(v.keys) == 1 and const_str(v.keys[0]) == "$eq":
            continue
        if isinstance(v, ast.Call) and last_name(v.func) in ("str", "int", "float", "bool", "ObjectId"):
            continue
        if isinstance(v, ast.Constant):
            continue
        return False
    return True
ROUTE_ATTRS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket", "head", "options"}
LLM_SUFFIXES = (
    "chat.completions.create", "chat.completions.parse", "completions.create", "responses.create", "responses.parse",
    "messages.create", "messages.stream", "generate_content", "generate_content_async", "generate_content_stream",
    "chat.complete", "chat.stream", "ChatCompletion.create", "ChatCompletion.acreate", "Completion.create",
    "litellm.completion", "litellm.acompletion", "ollama.chat", "ollama.generate", "Runner.run", "Runner.run_sync",
    "invoke_model", "converse", "send_message",
)
LLM_RECEIVER = re.compile(r"(?i)(llm|chain|agent|chat|executor|crew|graph|runnable|gemini|gpt|claude|openai|assistant|rag|qa_)")
TOKEN_LIMIT_CALLS = (
    "chat.completions.create", "chat.completions.parse", "completions.create", "responses.create", "responses.parse",
    "ChatCompletion.create", "litellm.completion", "litellm.acompletion",
)
TOKEN_KW = {"max_tokens", "max_completion_tokens", "max_output_tokens", "max_new_tokens", "generation_config", "config"}
LC_CTORS = {"ChatOpenAI", "AzureChatOpenAI", "ChatGoogleGenerativeAI", "ChatGroq", "ChatMistralAI", "ChatDeepSeek",
            "ChatXAI", "ChatTogether", "ChatFireworks"}
STUB_NAME = re.compile(
    r"(?i)^_?(?:verify|authenticate|authorize|check_auth|check_permission|has_permission|is_admin|is_authori[sz]ed"
    r"|is_authenticated|validate_token|validate_api_key|check_password|check_api_key|require_auth|is_logged_in)"
    r"|^_?(?:is|has|check|validate|can|require|ensure)_\w*(?:auth|token|admin|permission|signature|password|login|jwt"
    r"|credential|api_?key|role|access|webhook)"
)
SECRETISH = re.compile(r"(?i)(token|secret|passw|otp|\bpin\b|reset|verif|nonce|salt|api_?key|session|invite|magic)")
SECRET_VAR = re.compile(
    r"(?i)^(?:api_?key|secret|secret_key|password|passwd|token|access_token|auth_token|private_key|client_secret"
    r"|service_role_key|\w+_api_key|\w+_secret|\w+_token|\w+_password)$"
)
AUTH_ANNOTATION = re.compile(r"(?i)^(?:Authed|Authenticated|Current|Verified|LoggedIn|Logged_in|Admin)\w*$|Depends\(\s*[\w.]*(?:auth|user|token|current|admin|verify)")
BOUND_NAME = re.compile(r"(?i)(max|limit|step|iter|turn|count|attempt|round|budget|tries|retries|n_)")
# a loop that runs until the model stops asking for tools (or says it is done): an agent loop
AGENT_LOOP_TEST = re.compile(r"(?i)tool_?calls?|tool_?use|stop_?reason|finish_?reason|function_?call|requires_?action"
                             r"|\b(?:not\s+)?(?:done|finished|is_done|is_finished|complete|completed)\b")


AUTH_DEP_NAME = re.compile(r"(?i)user|auth|token|verify|current|admin|security|api_?key|principal")


def auth_deps(src: str) -> bool:
    """A FastAPI `dependencies=[...]` list that checks the caller."""
    return bool(src) and bool(AUTH_DEP_NAME.search(src) or H.AUTH_EVIDENCE.search(src) or H.CUSTOM.is_auth(src))


def _class_base_names(node: ast.ClassDef) -> List[str]:
    names: List[str] = []
    for b in node.bases:
        d = dotted(b)
        if d != "?":
            names.append(d.split(".")[0])
    return names


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func) + "()"
    if isinstance(node, ast.Subscript):
        return dotted(node.value) + "[]"
    return "?"


def last_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def root_name(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Call, ast.Subscript)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else ""


def is_llm_call(call: ast.Call, llm_funcs: Set[str]) -> bool:
    d = dotted(call.func)
    if d.endswith(LLM_SUFFIXES) and not (d.endswith("send_message") and not LLM_RECEIVER.search(d)):
        return True
    name = last_name(call.func)
    root = root_name(call.func)
    if name in ("invoke", "ainvoke", "stream", "astream", "batch", "kickoff", "kickoff_async") and LLM_RECEIVER.search(root + "." + d):
        return True
    if name in ("predict", "run", "arun", "chat", "generate", "complete") and isinstance(call.func, ast.Attribute) and LLM_RECEIVER.search(root):
        return True
    if isinstance(call.func, ast.Name) and call.func.id in llm_funcs:
        return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in llm_funcs and root in ("self", "cls"):
        return True
    return False


def const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _leading_query_or_fragment(node: Optional[ast.AST], depth: int = 0) -> bool:
    """True when a formatted string expression always starts with `?` or `#` (query or fragment)."""
    if node is None or depth > 6:
        return False
    s = const_str(node)
    if s is not None:
        return s.startswith(("?", "#"))
    if isinstance(node, ast.JoinedStr) and node.values:
        first = const_str(node.values[0])
        return first is not None and first.startswith(("?", "#"))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _leading_query_or_fragment(node.left, depth + 1)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _leading_query_or_fragment(node.func.value, depth + 1)
    return False


def is_formatted(node: ast.AST) -> bool:
    """f-string / % / + / .format() with at least one non-constant part."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    return False


# Placeholder-only SQL formatting: `f"... IN ({','.join('?' * len(ids))})"` and friends only ever insert
# bind markers into the query text; the values themselves travel as parameters.
PLACEHOLDER_TOKEN = re.compile(r"^\s*(?:\?|%s|\$\d+|:\w+|@\w+)\s*$")
PLACEHOLDER_RUN = re.compile(r"^[\s,]*(?:(?:\?|%s|\$\d+|:\w+|@\w+)[\s,]*)+$")
JOIN_SEPARATOR = re.compile(r"^[\s,]*$")
NUMERIC_CALLS = {"len", "int", "min", "max", "sum"}


def interpolated(node: ast.AST) -> List[ast.AST]:
    """The non-constant pieces that a formatted string expression inserts into its text."""
    def operand(n: ast.AST) -> List[ast.AST]:
        if isinstance(n, ast.Constant):
            return []
        if is_formatted(n):
            return interpolated(n)
        return [n]

    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return operand(node.left) + operand(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        right = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return operand(node.left) + [r for r in right if not isinstance(r, ast.Constant)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return operand(node.func.value) + list(node.args) + [k.value for k in node.keywords]
    return [node]


def _placeholder_str(node: ast.AST) -> bool:
    s = const_str(node)
    return s is not None and bool(PLACEHOLDER_RUN.match(s))


def placeholder_safe(node: ast.AST, assigned: Dict[str, ast.AST], bound: AbstractSet[str] = frozenset(), depth: int = 0) -> bool:
    """True when `node` can only evaluate to SQL bind markers such as "?, ?, ?" or ":p0, :p1"."""
    if depth > 6:
        return False
    if isinstance(node, ast.Name):
        if node.id in bound:
            return True
        if node.id in assigned:
            return placeholder_safe(assigned[node.id], assigned, bound, depth + 1)
        return False
    if isinstance(node, ast.Constant):
        return _placeholder_str(node) or (isinstance(node.value, int) and not isinstance(node.value, bool))
    if isinstance(node, ast.Call):
        name = last_name(node.func)
        if name in NUMERIC_CALLS and isinstance(node.func, ast.Name):
            return True  # numbers cannot carry SQL
        if name == "join" and isinstance(node.func, ast.Attribute) and len(node.args) == 1 and not node.keywords:
            sep = const_str(node.func.value)
            return sep is not None and bool(JOIN_SEPARATOR.match(sep)) and _sequence_safe(node.args[0], assigned, bound, depth + 1)
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return any(_placeholder_str(side) for side in (node.left, node.right))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return all(placeholder_safe(s, assigned, bound, depth + 1) or const_str(s) is not None and JOIN_SEPARATOR.match(const_str(s) or "")
                   for s in (node.left, node.right))
    if isinstance(node, ast.JoinedStr):
        # f":p{i}" where i is a loop index: substitute a digit and check the result is one marker
        sample = "".join(str(v.value) if isinstance(v, ast.Constant) else "0" for v in node.values)
        values = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        return bool(PLACEHOLDER_RUN.match(sample)) and all(placeholder_safe(v, assigned, bound, depth + 1) for v in values)
    return False


def _allowlisted(name: str, text: str) -> bool:
    """`name` is checked against a fixed collection before use: `if key in allowed_fields:`."""
    return bool(re.search(r"\bif\s+%s\s+in\s+[A-Za-z_][\w.]*\s*:" % re.escape(name), text))


def _int_counter(name: str, text: str) -> bool:
    """Every assignment to `name` is an integer literal or an integer increment (a bind-marker counter)."""
    sets = re.findall(r"\b%s\s*(\+?=)(?!=)\s*([^\n]+)" % re.escape(name), text)
    return bool(sets) and all(re.fullmatch(r"\d+", v.strip()) for _op, v in sets)


def fragment_safe(node: ast.AST, assigned: Dict[str, ast.AST], depth: int = 0) -> bool:
    """True when `node` can only evaluate to fixed SQL text and bind markers, such as
    where = f"tx IN ({','.join('?' * len(chunk))})" + ("" if last is None else " AND id <= ?")."""
    if depth > 6:
        return False
    if placeholder_safe(node, assigned, depth=depth):
        return True
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)  # fixed SQL text written in the code
    if isinstance(node, ast.Name):
        return node.id in assigned and fragment_safe(assigned[node.id], assigned, depth + 1)
    if isinstance(node, ast.JoinedStr):
        return all(fragment_safe(v.value, assigned, depth + 1) for v in node.values if isinstance(v, ast.FormattedValue))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return fragment_safe(node.left, assigned, depth + 1) and fragment_safe(node.right, assigned, depth + 1)
    if isinstance(node, ast.IfExp):
        return fragment_safe(node.body, assigned, depth + 1) and fragment_safe(node.orelse, assigned, depth + 1)
    return False


def _ident_only(pattern: str) -> bool:
    """True when a regex accepts a plain SQL identifier and rejects quotes, spaces and separators."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return False
    return bool(rx.fullmatch("users")) and not any(rx.fullmatch(bad)
                                                   for bad in ("a b", "a'b", 'a"b', "a;b", "a-b", "a)b", "a\nb"))


def _safe_shell_pattern(pattern: str) -> bool:
    """True when an anchored regex pattern only permits safe non-metacharacter inputs (e.g. digits, dots, alnums)."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return False
    samples = ("127.0.0.1", "abc-123", "v1_2")
    if not any(rx.fullmatch(s) for s in samples):
        return False
    bad = ("a;b", "a&b", "a|b", "a`b", "a$b", "a$(b)", "a b", "a\nb", "a>b", "a<b", "a'b", 'a"b', "a\\b")
    return not any(rx.fullmatch(b) for b in bad)


def _shell_guarded(test: ast.AST, assigned: Optional[Dict[str, ast.AST]] = None,
                   mod_assigned: Optional[Dict[str, ast.AST]] = None) -> List[str]:
    """Names proven to contain only safe characters by an `if not re.fullmatch(SAFE, x): ...` or `ip_address(x)` guard."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        call = test.operand
        if isinstance(call, ast.Call):
            fn = last_name(call.func)
            if fn in ("fullmatch", "match") and len(call.args) >= 2:
                pat_node: ast.AST = call.args[0]
                target = call.args[1]
                if not isinstance(pat_node, ast.Constant) and isinstance(pat_node, ast.Name):
                    pat_node = (assigned or {}).get(pat_node.id) or (mod_assigned or {}).get(pat_node.id) or pat_node
                if isinstance(pat_node, ast.Constant) and isinstance(pat_node.value, str) and isinstance(target, ast.Name) \
                        and (fn == "fullmatch" or (pat_node.value.startswith("^") and pat_node.value.endswith("$"))) \
                        and _safe_shell_pattern(pat_node.value):
                    return [target.id]
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return [n for v in test.values for n in _shell_guarded(v, assigned, mod_assigned)]
    return []


def _ident_check(node: ast.AST) -> Optional[str]:
    """The name checked by `if not re.fullmatch(IDENT, name): raise ...`, with an identifier-only IDENT."""
    if not (isinstance(node, ast.If) and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)):
        return None
    call = node.test.operand
    if not (isinstance(call, ast.Call) and last_name(call.func) == "fullmatch" and len(call.args) >= 2):
        return None
    pat, name = call.args[0], call.args[1]
    if isinstance(pat, ast.Constant) and isinstance(pat.value, str) and isinstance(name, ast.Name)             and node.body and isinstance(node.body[-1], ast.Raise) and _ident_only(pat.value):
        return name.id
    return None


SAFE_REDIRECT_FN = re.compile(r"(?i)^(?:url_has_allowed_host_and_scheme|is_safe_(?:redirect_)?url|is_safe_redirect(?:_target)?|"
                              r"is_(?:local|internal|relative|same_origin|same_site)_(?:url|redirect)|same_origin|is_same_origin)$")


def _host_of(node: ast.AST) -> Optional[str]:
    """`x` in `urlparse(x).netloc` / `urlsplit(x).hostname`: the host part of a parsed URL."""
    if isinstance(node, ast.Attribute) and node.attr in ("netloc", "hostname", "host") and isinstance(node.value, ast.Call)             and last_name(node.value.func) in ("urlparse", "urlsplit", "URL", "urlsplit_") and node.value.args             and isinstance(node.value.args[0], ast.Name):
        return node.value.args[0].id
    return None


def _safe_redirect_test(test: ast.AST) -> List[str]:
    """Names a test proves to stay on an allowed host. Exact host comparisons and vetted helpers count; prefix,
    suffix and substring checks do not (`//evil.com`, `evil.com/?a.example.com`, `example.com.evil.com`)."""
    if isinstance(test, ast.Call) and SAFE_REDIRECT_FN.match(last_name(test.func) or "") and test.args             and isinstance(test.args[0], ast.Name):
        return [test.args[0].id]
    if isinstance(test, ast.Call) and test.keywords and SAFE_REDIRECT_FN.match(last_name(test.func) or ""):
        return [k.value.id for k in test.keywords if k.arg in ("url", "target") and isinstance(k.value, ast.Name)]
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        host = _host_of(test.left)
        other = test.comparators[0]
        if host and isinstance(test.ops[0], ast.Eq) and not (isinstance(other, ast.Constant) and not other.value):
            return [host]
        if host and isinstance(test.ops[0], ast.In) and not isinstance(other, ast.Constant):
            return [host]
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return [n for v in test.values for n in _safe_redirect_test(v)]
    return []


def _redirect_guard(test: ast.AST) -> Tuple[List[str], List[str]]:
    """(names safe inside the `if` body, names safe after it when the body bails out or rebinds them)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return [], _safe_redirect_test(test.operand)
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.NotEq, ast.NotIn)):
        flipped = ast.Compare(left=test.left, ops=[ast.Eq() if isinstance(test.ops[0], ast.NotEq) else ast.In()],
                              comparators=test.comparators)
        return [], _safe_redirect_test(flipped)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):  # if not next or not is_safe_url(next): ...
        return [], [n for v in test.values for n in _redirect_guard(v)[1]]
    return _safe_redirect_test(test), []


def _rebinds(body: List[ast.stmt], name: str) -> bool:
    return any(isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in st.targets) for st in body)


def _disjuncts(expr: ast.AST) -> List[ast.AST]:
    """Flatten top-level `or` expressions without descending into `and` or `not`."""
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        out: List[ast.AST] = []
        for v in expr.values:
            out.extend(_disjuncts(v))
        return out
    return [expr]


def _is_resolved_path(node: Optional[ast.AST], assigned: Dict[str, ast.AST], mod_assigned: Dict[str, ast.AST], depth: int = 0) -> bool:
    """True only when `node` comes from canonical `.resolve()` / `os.path.realpath()` resolution."""
    if node is None or depth > 6:
        return False
    if isinstance(node, ast.Name):
        nxt = assigned.get(node.id)
        if nxt is None:
            nxt = mod_assigned.get(node.id)
        return _is_resolved_path(nxt, assigned, mod_assigned, depth + 1) if nxt is not None else False
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
            return True
        if dotted(node.func) in ("os.path.realpath", "posixpath.realpath", "ntpath.realpath", "realpath"):
            return True
        if last_name(node.func) in ("Path", "str") and len(node.args) == 1 and not node.keywords:
            return _is_resolved_path(node.args[0], assigned, mod_assigned, depth + 1)
    return False


def _unwrap_str_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "str" \
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Name):
        return node.args[0].id
    return None


def _commonpath_guarded(d: ast.AST, loc: Dict[str, ast.AST], mod: Dict[str, ast.AST]) -> Set[str]:
    """Recognise canonical `os.path.commonpath([base, candidate]) != base` with both paths resolved."""
    if not (isinstance(d, ast.Compare) and len(d.ops) == 1 and isinstance(d.ops[0], ast.NotEq) and len(d.comparators) == 1):
        return set()
    pairs = [(d.left, d.comparators[0]), (d.comparators[0], d.left)]
    for call_node, base_cmp in pairs:
        if not (isinstance(call_node, ast.Call)
                and dotted(call_node.func) in ("os.path.commonpath", "posixpath.commonpath", "ntpath.commonpath", "commonpath")
                and len(call_node.args) == 1 and not call_node.keywords):
            continue
        seq = call_node.args[0]
        if not isinstance(seq, (ast.List, ast.Tuple)) or len(seq.elts) != 2:
            continue
        a, b = seq.elts
        if not (_is_resolved_path(a, loc, mod) and _is_resolved_path(b, loc, mod)):
            continue
        base_id = _unwrap_str_name(base_cmp)
        if not base_id:
            continue
        a_id, b_id = _unwrap_str_name(a), _unwrap_str_name(b)
        if a_id == base_id and b_id:
            return {b_id}
        if b_id == base_id and a_id:
            return {a_id}
    return set()


def _parent_eq_guarded(d: ast.AST, loc: Dict[str, ast.AST], mod: Dict[str, ast.AST]) -> Set[str]:
    """Recognise canonical `candidate.parent != base` (or `base != candidate.parent`) with both paths resolved."""
    if not (isinstance(d, ast.Compare) and len(d.ops) == 1 and isinstance(d.ops[0], ast.NotEq) and len(d.comparators) == 1):
        return set()
    for left, right in ((d.left, d.comparators[0]), (d.comparators[0], d.left)):
        if (isinstance(left, ast.Attribute) and left.attr == "parent" and isinstance(left.value, ast.Name)
                and _is_resolved_path(left.value, loc, mod) and _is_resolved_path(right, loc, mod)):
            return {left.value.id}
    return set()


def _safe_path_segment_pattern(pattern: str) -> bool:
    """True when `pattern` matches safe single-segment ids and rejects separators, dots, and NUL."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return False
    if not any(rx.fullmatch(s) for s in ("abc-123", "shadow_0123abcd", "v1_2", "12345")):
        return False
    bad = ("../a", "a/b", "a\\b", "..", ".", "a\x00b", "/etc/passwd")
    return not any(rx.fullmatch(b) for b in bad)


def _resolve_compiled_regex(node: ast.AST, loc: Dict[str, ast.AST], mod: Dict[str, ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Name):
        node = loc.get(node.id) or mod.get(node.id) or node
    if isinstance(node, ast.Call) and last_name(node.func) == "compile" and node.args:
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            return arg0.value
    return None


def _regex_path_guarded(d: ast.AST, loc: Dict[str, ast.AST], mod: Dict[str, ast.AST]) -> Set[str]:
    if not (isinstance(d, ast.UnaryOp) and isinstance(d.op, ast.Not) and isinstance(d.operand, ast.Call)):
        return set()
    call = d.operand
    fn = last_name(call.func)
    if fn not in ("match", "fullmatch"):
        return set()
    if len(call.args) == 1 and isinstance(call.func, ast.Attribute) and isinstance(call.args[0], ast.Name):
        pat = _resolve_compiled_regex(call.func.value, loc, mod)
        target = call.args[0].id
    elif len(call.args) >= 2 and isinstance(call.args[1], ast.Name):
        pat_node = loc.get(call.args[0].id) or mod.get(call.args[0].id) or call.args[0] if isinstance(call.args[0], ast.Name) else call.args[0]
        pat = pat_node.value if isinstance(pat_node, ast.Constant) and isinstance(pat_node.value, str) else None
        target = call.args[1].id
    else:
        return set()
    if not pat:
        return set()
    anchored = fn == "fullmatch" or (pat.startswith("^") and pat.endswith("$"))
    return {target} if anchored and _safe_path_segment_pattern(pat) else set()


def _path_guarded(test: ast.AST, assigned: Optional[Dict[str, ast.AST]] = None,
                  mod_assigned: Optional[Dict[str, ast.AST]] = None) -> Set[str]:
    """Names a traversal guard verifies with canonical path containment (`not resolved.is_relative_to(base)`
    or `os.path.commonpath([base, resolved]) != base`, requiring both paths to be canonically resolved).
    Lexical checks (`is_absolute()` / `'..' in parts`) are not accepted because symlinks inside `base` can
    still escape it; note that canonical user-space checks retain an inherent filesystem TOCTOU window."""
    contained: Set[str] = set()
    loc = assigned or {}
    mod = mod_assigned or {}
    for d in _disjuncts(test):
        if isinstance(d, ast.UnaryOp) and isinstance(d.op, ast.Not) and isinstance(d.operand, ast.Call):
            fn = d.operand.func
            if isinstance(fn, ast.Attribute) and fn.attr == "is_relative_to" and isinstance(fn.value, ast.Name) \
                    and len(d.operand.args) == 1 and not d.operand.keywords:
                if _is_resolved_path(fn.value, loc, mod) and _is_resolved_path(d.operand.args[0], loc, mod):
                    contained.add(fn.value.id)
            # `not full.startswith(os.path.realpath(base) + os.sep)`: a prefix check is sound only with the separator
            # appended (`/srv/files2` starts with `/srv/files`), and only on two canonical paths
            elif isinstance(fn, ast.Attribute) and fn.attr == "startswith" and len(d.operand.args) == 1:
                name = _unwrap_str_name(fn.value)
                prefix = d.operand.args[0]
                if name and isinstance(prefix, ast.BinOp) and isinstance(prefix.op, ast.Add) \
                        and (ast.unparse(prefix.right) in ("os.sep", "os.path.sep", "'/'", '"/"', "'\\\\'"))\
                        and _is_resolved_path(ast.Name(id=name), loc, mod) and _is_resolved_path(prefix.left, loc, mod):
                    contained.add(name)
            contained |= _regex_path_guarded(d, loc, mod)
        else:
            contained |= _commonpath_guarded(d, loc, mod)
            contained |= _parent_eq_guarded(d, loc, mod)
    return contained


def validated_idents(tree: ast.AST) -> Tuple[Set[str], List[Tuple[int, int, str]]]:
    """Identifiers checked against a strict pattern, safe to format into SQL: attributes set as
    `self.X = name` (or `self.a, self.X = a, name`) after the check, and the checked local names
    themselves, as (first line, last line, name) of the function that checks them."""
    attrs: Set[str] = set()
    local: List[Tuple[int, int, str]] = []
    for fn in walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        checked = {n for n in (_ident_check(x) for x in ast.walk(fn)) if n}
        local += [(fn.lineno, getattr(fn, "end_lineno", fn.lineno), n) for n in checked]
        for node in ast.walk(fn):
            if not isinstance(node, ast.Assign):
                continue
            for t in node.targets:
                pairs = zip(t.elts, node.value.elts, strict=False) if isinstance(t, (ast.Tuple, ast.List)) \
                    and isinstance(node.value, (ast.Tuple, ast.List)) else [(t, node.value)]
                for tgt, val in pairs:
                    if isinstance(val, ast.Name) and val.id in checked and isinstance(tgt, ast.Attribute)                             and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                        attrs.add(tgt.attr)
    return attrs, local


def _screened(tree: Optional[ast.AST], lineno: int, name: str) -> bool:
    """A raw value screened before use, in the function around `lineno`: an `if` that tests it (or a name derived from
    it) with a pattern or keyword check (`re.search(..)`, `any(k in s for k in deny)`) and returns or raises."""
    fns = [f for f in walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
           and f.lineno <= lineno <= getattr(f, "end_lineno", f.lineno)] if tree is not None else []
    if not fns:
        return False
    fn = max(fns, key=lambda f: f.lineno)
    names = {name}
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and node.lineno < lineno and any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(node.value)):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    for node in ast.walk(fn):
        if not isinstance(node, ast.If) or node.lineno >= lineno or not node.body \
                or not isinstance(node.body[-1], (ast.Return, ast.Raise)):
            continue
        used = {x.id for x in ast.walk(node.test) if isinstance(x, ast.Name)}
        checks = any(isinstance(x, ast.Call) and (dotted(x.func) in ("re.search", "re.match", "re.fullmatch") or last_name(x.func) in ("any", "all"))
                     for x in ast.walk(node.test))
        if checks and used & names:
            return True
    return False


def _sequence_safe(node: ast.AST, assigned: Dict[str, ast.AST], bound: AbstractSet[str], depth: int) -> bool:
    """True when every element of the iterable passed to str.join is a bind marker."""
    if isinstance(node, ast.Name) and node.id in assigned and depth <= 6:
        return _sequence_safe(assigned[node.id], assigned, bound, depth + 1)
    if isinstance(node, ast.Constant):
        return _placeholder_str(node)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        for seq, _count in ((node.left, node.right), (node.right, node.left)):
            if _placeholder_str(seq):
                return True
            if isinstance(seq, (ast.List, ast.Tuple)) and seq.elts and all(placeholder_safe(e, assigned, bound, depth) for e in seq.elts):
                return True
        return False
    if isinstance(node, (ast.List, ast.Tuple)):
        return bool(node.elts) and all(placeholder_safe(e, assigned, bound, depth) for e in node.elts)
    if isinstance(node, (ast.GeneratorExp, ast.ListComp)):
        inner = set(bound)
        for gen in node.generators:
            it = gen.iter
            fn = last_name(it.func) if isinstance(it, ast.Call) else ""
            if fn == "range" and isinstance(gen.target, ast.Name):
                inner.add(gen.target.id)  # an integer index
            elif fn == "enumerate" and isinstance(gen.target, ast.Tuple) and gen.target.elts and isinstance(gen.target.elts[0], ast.Name):
                inner.add(gen.target.elts[0].id)  # only the index, never the element
        return placeholder_safe(node.elt, assigned, inner, depth)
    return False


def _backticked(node: ast.AST) -> bool:
    """Every value an f-string formats in sits between backticks: a quoted Cypher label, type or property name."""
    if not isinstance(node, ast.JoinedStr):
        return False
    vals = node.values
    for i, v in enumerate(vals):
        if isinstance(v, ast.FormattedValue):
            before = vals[i - 1] if i else None
            after = vals[i + 1] if i + 1 < len(vals) else None
            if not (isinstance(before, ast.Constant) and str(before.value).endswith("`")
                    and isinstance(after, ast.Constant) and str(after.value).startswith("`")):
                return False
    return True


def _extracted_type(node: ast.AST, assigned: Dict[str, ast.AST], text: str) -> bool:
    """An entity or relation type read from graph documents (`node.type`, `rel.source.type`, or a loop variable
    unpacked from a list of them): an LLM extraction chose it, and a backtick in it breaks out of the quoting."""
    if isinstance(node, ast.Attribute):
        return node.attr == "type"
    if not isinstance(node, ast.Name):
        return False
    if node.id in assigned:
        return isinstance(assigned[node.id], ast.Attribute) and _extracted_type(assigned[node.id], {}, "")
    loop = re.search(r"\bfor\s+[^\n:]*\b%s\b[^\n:]*\s+in\s+(\w+)\s*:" % re.escape(node.id), text)
    return loop is not None and bool(re.search(r"\b%s\.append\(\(?[^\n]*\.type\b" % re.escape(loop.group(1)), text))


def _cypher_structure_only(qsrc: ast.AST, call: ast.Call, qnode: ast.AST, assigned: Dict[str, ast.AST], text: str) -> bool:
    """An untainted Cypher query whose values travel as `$param` parameters (or whose formatted parts are all
    backtick-quoted names) only formats in labels and property names from the code: the structure, not data.
    A type taken from extracted graph documents is data, wherever it lands."""
    if any(_extracted_type(p, assigned, text) for p in interpolated(qsrc)):
        return False
    if _backticked(qsrc):
        return True
    params = [a for a in call.args if a is not qnode] + [k for k in call.keywords if k.arg != "query"]
    return bool(params) and bool(re.search(r"\$\w", string_parts(qsrc)))


SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}


def _shell_c_script(argv: Sequence[ast.AST]) -> Optional[ast.AST]:
    """The script argument of `["sh", "-c", script]` (or `bash -lc`, `cmd /c`, `powershell -Command`), else None."""
    prog = const_str(argv[0]) if argv else None
    if prog is None or prog.replace("\\", "/").rsplit("/", 1)[-1].lower() not in SHELLS:
        return None
    for i, e in enumerate(argv[1:-1], 1):
        flag = const_str(e)
        if flag is not None and (re.fullmatch(r"-[a-z]*c", flag) or flag.lower() in ("/c", "-command")):
            return argv[i + 1]
    return None


def string_parts(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def walk_shallow(node: ast.AST) -> Iterator[ast.AST]:
    """ast.walk that does not enter nested functions or classes (they are analysed on their own).

    Lambda bodies are entered: they run with the enclosing function's variables.
    """
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        for child in ast.iter_child_nodes(n):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                todo.append(child)


def header_exprs(stmt: ast.stmt) -> List[ast.AST]:
    """Expressions evaluated by the statement itself (bodies of compound statements are separate)."""
    if isinstance(stmt, (ast.If, ast.While)):
        return [stmt.test]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [stmt.iter]
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [i.context_expr for i in stmt.items]
    if isinstance(stmt, (ast.Try, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or type(stmt).__name__ in ("TryStar", "Match"):
        return []
    return [stmt]


def _subscript_key(node: ast.Subscript) -> Optional[str]:
    """`name["key"]` as an env key, for taint tracked per constant key."""
    if isinstance(node.value, ast.Name) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, (str, int)):
        return f"{node.value.id}[{node.slice.value!r}]"
    return None


def _join_steps(*parts: Tuple[Step, ...]) -> Tuple[Step, ...]:
    """Concatenate step lists without repeats, keeping the latest MAX_STEPS."""
    out: List[Step] = []
    for part in parts:
        out += [s for s in part if s not in out]
    return tuple(out[-MAX_STEPS:])


def merge(*ts: Taint) -> Taint:
    out: Taint = {}
    for t in ts:
        for k, v in t.items():
            out[k] = min(v, out.get(k, v))
    return out


_ALLOW_ALL_CLASS = re.compile(
    r"(?i)^(?:base|abstract)\w*permission\w*$|^(?:allow_?any|permit_?all|open_?access|no_?auth|public_?access)\w*$"
)


def _kwarg_name(fn: ast.AST) -> str:
    args = getattr(fn, "args", None)
    kwarg = getattr(args, "kwarg", None)
    return kwarg.arg if kwarg is not None else ""


_OIDC_TOKEN_ENDPOINT_RE = re.compile(
    r"https://oauth2\.googleapis\.com/token"
    r"|https://login\.microsoftonline\.com/[^\s\"']+/oauth2/[^\s\"']*/token"
    r"|\bfetch_token\s*\("
)


def _is_server_oidc_id_token_decode(
    call: ast.Call, kws: Dict[str, ast.AST], t0: Dict[str, Any], file_text: str
) -> bool:
    if "user" in t0 or not _OIDC_TOKEN_ENDPOINT_RE.search(file_text):
        return False
    tok = kws.get("jwt") if "jwt" in kws else (call.args[0] if call.args else None)
    if tok is None:
        return False
    tok_src = ast.unparse(tok).strip().lower()
    return tok_src == "id_token" or tok_src.endswith(".id_token")


def _is_unverified_jwt_decode(
    call: ast.Call, kws: Dict[str, ast.AST], t0: Dict[str, Any], file_text: str
) -> bool:
    opts = ast.unparse(kws["options"]) if "options" in kws else ""
    algs = ast.unparse(kws["algorithms"]) if "algorithms" in kws else ""
    kw_ver = kws.get("verify")
    unverified = (
        (isinstance(kw_ver, ast.Constant) and kw_ver.value is False)
        or bool(re.search(r"verify_signature['\"]\s*:\s*False", opts))
        or bool(re.search(r"(?i)['\"]none['\"]", algs))
    )
    return unverified and not _is_server_oidc_id_token_decode(call, kws, t0, file_text)


_DB_READ_FN_RE = re.compile(r"^(?:get|fetch|find|load|select|read|query)_")


def _is_db_read_row(val: ast.AST, ctx: "Ctx") -> bool:
    if not isinstance(val, ast.Name):
        return False
    assigned = ctx.assigned.get(val.id)
    if isinstance(assigned, ast.Await):
        assigned = assigned.value
    if not isinstance(assigned, ast.Call):
        return False
    return bool(_DB_READ_FN_RE.match(last_name(assigned.func)))


def _skip_mass_kw_unpack(call: ast.Call, kw: ast.keyword, ctx: "Ctx") -> bool:
    if kw.arg is not None:
        return True
    if _is_cbv_kwarg_forward(call, kw.value, ctx):
        return True
    if _is_db_read_row(kw.value, ctx):
        return True
    return isinstance(kw.value, ast.Call) and last_name(kw.value.func) in ("dict", "model_dump", "dump", "validated_data")


def _is_cbv_kwarg_forward(call: ast.Call, kw_val: ast.AST, ctx: "Ctx") -> bool:
    return (
        bool(ctx.kwarg_name)
        and isinstance(kw_val, ast.Name)
        and kw_val.id == ctx.kwarg_name
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in ("self", "cls")
        and bool(call.args)
        and isinstance(call.args[0], ast.Name)
        and call.args[0].id in ("request", "req")
    )


class Ctx:
    def __init__(self, kind: str, params: Set[str]):
        self.kind = kind  # module | route | tool | plain
        self.env: Dict[str, Taint] = {}
        self.sanitized: Dict[str, Set[str]] = {}
        self.assigned: Dict[str, ast.AST] = {}
        self.http_clients: Set[str] = set()
        self.params = params
        self.except_names: Set[str] = set()
        self.try_depth = 0
        self.depth = 0  # calls followed to get here (cross-function taint)
        self.cli = False  # a click / Typer command the developer runs, not a request handler
        self.kwarg_name = ""  # name of the enclosing function's **kwargs parameter
        self.origin: Dict[str, int] = {}  # line where a name last took on tainted data
        self.steps: Dict[str, Tuple[Step, ...]] = {}  # name -> the assignments its tainted value went through

    def clone(self) -> "Ctx":
        copy = Ctx(self.kind, set(self.params))
        copy.env = {k: dict(v) for k, v in self.env.items()}
        copy.sanitized = {k: set(v) for k, v in self.sanitized.items()}
        copy.assigned = dict(self.assigned)
        copy.http_clients = set(self.http_clients)
        copy.except_names = set(self.except_names)
        copy.try_depth = self.try_depth
        copy.depth = self.depth
        copy.cli = self.cli
        copy.kwarg_name = self.kwarg_name
        copy.origin = dict(self.origin)
        copy.steps = dict(self.steps)
        return copy

    def copy_from(self, other: "Ctx") -> None:
        self.env = {k: dict(v) for k, v in other.env.items()}
        self.sanitized = {k: set(v) for k, v in other.sanitized.items()}
        self.assigned = dict(other.assigned)
        self.http_clients = set(other.http_clients)
        self.except_names = set(other.except_names)
        self.origin = dict(other.origin)
        self.steps = dict(other.steps)


def _rebinds_from_request(body: List[ast.stmt], name: str) -> bool:
    for st in body:
        if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in st.targets):
            if re.search(r"\b(?:request|req)\s*\.", ast.unparse(st.value)):
                return True
    return False


def _is_exit_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Return, ast.Raise)):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        fn = last_name(stmt.value.func)
        if fn in ("abort", "exit") or dotted(stmt.value.func) in ("sys.exit", "os._exit"):
            return True
    if isinstance(stmt, ast.If) and stmt.body and stmt.orelse:
        return _block_exits(stmt.body) and _block_exits(stmt.orelse)
    return False


def _block_exits(stmts: List[ast.stmt]) -> bool:
    return bool(stmts) and _is_exit_stmt(stmts[-1])


def _is_fallthrough_exit(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue)):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        fn = last_name(stmt.value.func)
        if fn in ("abort", "exit") or dotted(stmt.value.func) in ("sys.exit", "os._exit"):
            return True
    if isinstance(stmt, ast.If) and stmt.body and stmt.orelse:
        return _block_stops_fallthrough(stmt.body) and _block_stops_fallthrough(stmt.orelse)
    return False


def _block_stops_fallthrough(stmts: List[ast.stmt]) -> bool:
    return bool(stmts) and _is_fallthrough_exit(stmts[-1])


def _merge_branch_ctxs(dst: Ctx, branches: List[Tuple[Ctx, bool]]) -> None:
    live = [b for b, ex in branches if not ex]
    if not live:
        return
    if len(live) == 1:
        dst.copy_from(live[0])
        return
    merged_env: Dict[str, Taint] = {}
    merged_san: Dict[str, Set[str]] = {}
    merged_assigned: Dict[str, ast.AST] = dict(dst.assigned)
    merged_origin: Dict[str, int] = dict(dst.origin)
    merged_steps: Dict[str, Tuple[Step, ...]] = dict(dst.steps)
    merged_clients: Set[str] = set()
    merged_except: Set[str] = set()
    all_keys: Set[str] = set()
    for b in live:
        all_keys.update(b.env.keys())
        merged_clients.update(b.http_clients)
        merged_except.update(b.except_names)
        for k, expr in b.assigned.items():
            if k not in merged_assigned or (b.env.get(k) and not dst.env.get(k)):
                merged_assigned[k] = expr
    for k in sorted(all_keys):
        tainted_branches = [b for b in live if b.env.get(k)]
        if not tainted_branches:
            continue
        merged_env[k] = merge(*(b.env[k] for b in tainted_branches))
        common = set(tainted_branches[0].sanitized.get(k, set()))
        for b in tainted_branches[1:]:
            common &= b.sanitized.get(k, set())
        if common:
            merged_san[k] = common
        first_b = tainted_branches[0]
        if k in first_b.origin:
            merged_origin[k] = first_b.origin[k]
        if k in first_b.steps:
            merged_steps[k] = first_b.steps[k]
    dst.env = merged_env
    dst.sanitized = merged_san
    dst.assigned = merged_assigned
    dst.http_clients = merged_clients
    dst.except_names = merged_except
    dst.origin = merged_origin
    dst.steps = merged_steps


def _is_wildcard_case(case: object) -> bool:
    if getattr(case, "guard", None) is not None:
        return False
    pat = getattr(case, "pattern", None)
    return type(pat).__name__ == "MatchAs" and getattr(pat, "pattern", None) is None


class PyScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        self.trees: List[Tuple[SourceFile, ast.Module]] = []
        self.llm_funcs: Set[str] = set()
        self.routes: List[Route] = []
        self.global_auth = False
        self.global_roles = False  # that global auth hook also enforces roles
        self.file_auth: Set[str] = set()
        self.drf_default_auth = False
        self.url_authed_views: Set[str] = set()
        self.url_admin_views: Set[str] = set()
        self.sf: SourceFile = None  # type: ignore[assignment]
        self.reported: Set[tuple] = set()
        self.tool_methods: Set[int] = set()
        self.http_methods: Set[int] = set()  # do_GET / do_POST of http.server request handlers
        self.view_methods: Set[int] = set()  # methods of Django class-based views (get, post, dispatch, ...)
        self.method_owner: Dict[int, str] = {}  # id(method) -> enclosing class name
        self.cbv_routes: Dict[int, Tuple[str, List[str], str, str]] = {}  # id(method) -> (path, methods, fw, cls_ctx)
        self._idents: Dict[str, Tuple[Set[str], List[Tuple[int, int, str]]]] = {}
        self.auth_aliases: Set[str] = set()
        self.tool_lambda_nodes: Set[int] = set()
        # cross-function taint: per file, top-level functions, methods and imported names; calls to follow
        self.defs: Dict[str, Dict[str, ast.AST]] = {}
        self.methods: Dict[str, Dict[str, ast.AST]] = {}
        self.class_methods: Dict[str, Dict[str, Dict[str, ast.AST]]] = {}
        self.class_bases: Dict[str, Dict[str, List[str]]] = {}
        self.path_sanitizers: Set[Tuple[str, str]] = set()
        self.slug_sanitizers: Set[Tuple[str, str]] = set()
        self.noop_sanitizers: Set[Tuple[str, str]] = set()
        self.imports: Dict[str, Dict[str, Tuple[str, Optional[str], int]]] = {}
        self.star_imports: Dict[str, List[Tuple[str, int]]] = {}
        self.modules: Dict[str, str] = {}  # dotted module name (and its suffixes) -> file
        self.mod_candidates: Dict[str, List[str]] = {}  # dotted module suffix -> candidate files
        self.consts: Dict[str, Dict[str, str]] = {}  # per file: module-level NAME = "string"
        self.mod_assigned: Dict[str, Dict[str, ast.AST]] = {}  # per file: module-level NAME = expr
        self.calls: List[tuple] = []
        self.calls_resolved = 0
        self.calls_unresolved = 0
        self.py_ir: Any = None
        self.cur_fn: Optional[ast.AST] = None
        self.via: Optional[str] = None  # set while a callee is walked: how the tainted value got there
        self.flow_hops: List[str] = []  # full multi-hop call chain stored in Finding.evidence
        self.flow_steps: Tuple[Step, ...] = ()  # assignments and calls before the current callee (Finding trace)
        self.cur_ctx: Optional[Ctx] = None  # the context being walked, for the propagation steps of a sink

    def add(self, rule: str, node: ast.AST, msg: str, sev: str = "") -> None:
        line = getattr(node, "lineno", 1)
        # a finding reached through a followed call has its own key: scanner.finalize drops the plain finding on the
        # same line in its favour (also when the plain one is replayed by vibeaudit watch)
        key = (self.sf.rel, line, rule) + (("via",) if self.via else ())
        if key in self.reported:
            return
        self.reported.add(key)
        self.emit(Finding(rule, self.sf.rel, line, msg, sev, self.sf.line(line).strip()))

    # --------------------------------------------------------------- phases
    def run(self) -> List[Route]:
        for sf in self.p.of_kind("py"):
            if sf.text is not None:
                GUARD.run(sf.rel, "Python parsing", self._parse, sf)
        GUARD.run("<project>", "Python call graph", self.index)
        if GUARD.memo is not None:  # what the checks read besides their own file (see guard.NEEDS_CONTEXT)
            GUARD.sink("py routes", self.routes)
            GUARD.sink("py calls", self.calls)
            GUARD.memo.context["Python checks"] = (
                frozenset(self.llm_funcs), self.global_auth, self.global_roles, frozenset(self.file_auth), self.drf_default_auth,
                frozenset(self.url_authed_views), frozenset(self.url_admin_views), frozenset(self.auth_aliases), H.CUSTOM.signature())
        for sf, tree in self.trees:
            self.sf = sf
            GUARD.run(sf.rel, "Python checks", self._check_file, sf, tree)
        GUARD.run("<project>", "Python calls", self.follow_calls)
        self.p.call_stats = {"resolved": self.calls_resolved, "unresolved": self.calls_unresolved}  # type: ignore[attr-defined]
        GUARD.run("<project>", "Python router prefixes", self.resolve_prefixes)
        return self.routes

    def _parse(self, sf: SourceFile) -> None:
        try:  # kept between scans of a long-lived Project (vibeaudit watch); never mutated
            tree = py_tree(sf)
        except (SyntaxError, ValueError):
            return  # not valid Python (templates, Python 2, partial files): reported as unknown surface
        self.trees.append((sf, tree))

    def _check_file(self, sf: SourceFile, tree: ast.Module) -> None:
        self.check_comments(sf)
        if not sf.is_test:
            self.scan_module(tree)

    def index(self) -> None:
        bodies: Dict[str, List[ast.AST]] = {}
        for sf, tree in self.trees:
            GUARD.tick()
            self._index_callables(sf, tree)
            for node in walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    bodies.setdefault(node.name, []).append(node)
                elif isinstance(node, ast.Call):
                    d = dotted(node.func)
                    kws = {k.arg: k.value for k in node.keywords if k.arg}
                    deps = kws.get("dependencies")
                    if deps is not None and auth_deps(ast.unparse(deps)) and d.endswith("FastAPI"):
                        self.global_auth = True  # router-level dependencies are scoped in resolve_prefixes
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Flask's before_request, or a FastAPI / Starlette `@app.middleware("http")` that authenticates
                    if any(last_name(d.func if isinstance(d, ast.Call) else d) in ("before_request", "middleware")
                           for d in node.decorator_list):
                        seg = source_segment(sf.text or "", node) or ""
                        if H.AUTH_EVIDENCE.search(seg) or re.search(r"abort\s*\(\s*40[13]|redirect\s*\(", seg):
                            self.global_auth = True
                            self.global_roles = self.global_roles or bool(H.ADMIN_ROLE_EVIDENCE.search(seg))
            for node in tree.body:
                # AuthedUser = Annotated[User, Depends(get_current_user)]
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    if re.search(r"Depends\(\s*[\w.]*(?:auth|user|token|current|admin|verify|session)", ast.unparse(node.value), re.I):
                        self.auth_aliases.add(node.targets[0].id)
            if re.search(r"DEFAULT_PERMISSION_CLASSES[\s\S]{0,200}IsAuthenticated", sf.text or ""):
                self.drf_default_auth = True
            if "as_view" in (sf.text or ""):
                for m_u in DJANGO_URL_AUTH.finditer(sf.text or ""):
                    self.url_authed_views.add(m_u.group(2))
                    if m_u.group(1) in ("staff_member_required", "superuser_required", "admin_view"):
                        self.url_admin_views.add(m_u.group(2))
        calls = {id(fn): [n for n in walk_shallow(fn) if isinstance(n, ast.Call)]  # each body walked once
                 for nodes in bodies.values() for fn in nodes}
        direct = set()
        for name, nodes in bodies.items():
            for fn in nodes:
                if any(is_llm_call(n, set()) for n in calls[id(fn)]):
                    direct.add(name)
        self.llm_funcs = direct
        for _ in range(3):
            new = set()
            for name, nodes in bodies.items():
                if name in self.llm_funcs:
                    continue
                for fn in nodes:
                    for n in calls[id(fn)]:
                        if last_name(n.func) in self.llm_funcs and (
                                isinstance(n.func, ast.Name) or root_name(n.func) in ("self", "cls")):
                            new.add(name)
            if not new:
                break
            self.llm_funcs |= new

    # -------------------------------------------------- cross-function taint
    def _index_callables(self, sf: SourceFile, tree: ast.Module) -> None:
        defs: Dict[str, ast.AST] = {}
        methods: Dict[str, ast.AST] = {}
        cls_methods: Dict[str, Dict[str, ast.AST]] = {}
        cls_bases: Dict[str, List[str]] = {}
        imports: Dict[str, Tuple[str, Optional[str], int]] = {}
        consts: Dict[str, str] = {}
        mod_assigns: Dict[str, ast.AST] = {}

        def _is_canonical_path_helper(fn_node: ast.AST) -> bool:
            has_resolve = False
            has_contain = False
            for sub in ast.walk(fn_node):
                if isinstance(sub, ast.Call):
                    lname = last_name(sub.func)
                    if lname in ("resolve", "realpath"):
                        has_resolve = True
                    elif lname in ("relative_to", "is_relative_to", "commonpath"):
                        has_contain = True
            return has_resolve and has_contain

        def _is_slug_sanitizer(fn_node: ast.AST) -> bool:
            for sub in ast.walk(fn_node):
                if isinstance(sub, ast.Call) and dotted(sub.func) in ("re.sub", "sub") and sub.args:
                    pat = const_str(sub.args[0])
                    if pat and re.match(r"^\[\^[A-Za-z0-9_-]+\]\+?$", pat):
                        return True
            return False

        def _is_noop_sanitizer(fn_node: ast.AST) -> bool:
            """True when a helper simply returns its input unchanged or with cosmetic whitespace/case changes."""
            if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return False
            args = [*getattr(fn_node.args, "posonlyargs", ()), *fn_node.args.args, *fn_node.args.kwonlyargs]
            params = [a.arg for a in args if a.arg not in ("self", "cls")]
            if not params:
                return False
            tainted_local = set(params)
            body = [s for s in fn_node.body if not (isinstance(s, ast.Pass) or (
                isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str)))]
            if not body:
                return False
            cosmetic = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "casefold", "swapcase"}

            def _passes_param(expr: Optional[ast.AST]) -> bool:
                if expr is None:
                    return False
                if isinstance(expr, ast.Name):
                    return expr.id in tainted_local
                if isinstance(expr, ast.Call):
                    if isinstance(expr.func, ast.Name) and expr.func.id == "str" and len(expr.args) == 1 and not expr.keywords:
                        return _passes_param(expr.args[0])
                    if isinstance(expr.func, ast.Attribute) and expr.func.attr in cosmetic and not expr.keywords \
                            and (not expr.args or (len(expr.args) == 1 and const_str(expr.args[0]) is not None)):
                        return _passes_param(expr.func.value)
                    return False
                if isinstance(expr, ast.JoinedStr):
                    fvals = [v for v in expr.values if isinstance(v, ast.FormattedValue)]
                    return bool(fvals) and all(_passes_param(v.value) for v in fvals)
                return False

            for idx, stmt in enumerate(body):
                if isinstance(stmt, ast.Return):
                    return idx == len(body) - 1 and _passes_param(stmt.value)
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    if not _passes_param(stmt.value):
                        return False
                    tainted_local.add(stmt.targets[0].id)
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    if not _passes_param(stmt.value):
                        return False
                    tainted_local.add(stmt.target.id)
                else:
                    return False
            return False

        star_imports: List[Tuple[str, int]] = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                mod_assigns[node.targets[0].id] = node.value
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    consts[node.targets[0].id] = node.value.value
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs[node.name] = node
                if _is_canonical_path_helper(node):
                    self.path_sanitizers.add((sf.rel, node.name))
                if _is_slug_sanitizer(node):
                    self.slug_sanitizers.add((sf.rel, node.name))
                if _is_noop_sanitizer(node):
                    self.noop_sanitizers.add((sf.rel, node.name))
            elif isinstance(node, ast.ClassDef):
                cm: Dict[str, ast.AST] = {}
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        methods.setdefault(item.name, item)
                        cm.setdefault(item.name, item)
                        if _is_canonical_path_helper(item):
                            self.path_sanitizers.add((sf.rel, item.name))
                        if _is_slug_sanitizer(item):
                            self.slug_sanitizers.add((sf.rel, item.name))
                        if _is_noop_sanitizer(item):
                            self.noop_sanitizers.add((sf.rel, item.name))
                cls_methods[node.name] = cm
                cls_bases[node.name] = _class_base_names(node)
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if a.name == "*":
                        star_imports.append((node.module or "", node.level))
                    else:
                        imports[a.asname or a.name] = (node.module or "", a.name, node.level)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    imports[a.asname or a.name.split(".")[0]] = (a.name if a.asname else a.name.split(".")[0], None, 0)
        self.defs[sf.rel], self.methods[sf.rel], self.imports[sf.rel], self.consts[sf.rel] = defs, methods, imports, consts
        self.star_imports[sf.rel] = star_imports
        self.class_methods[sf.rel] = cls_methods
        self.class_bases[sf.rel] = cls_bases
        self.mod_assigned[sf.rel] = mod_assigns
        parts = sf.rel[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            mod_name = ".".join(parts[i:])
            if mod_name:
                self.modules.setdefault(mod_name, sf.rel)
                cands = self.mod_candidates.setdefault(mod_name, [])
                if sf.rel not in cands:
                    cands.append(sf.rel)

    def resolve_prefixes(self) -> None:
        """FastAPI `APIRouter(prefix=...)` and `include_router(r, prefix=...)`, Flask `Blueprint(url_prefix=...)` and
        `register_blueprint(bp, url_prefix=...)`, through imports and nested routers. A route gets its full path
        and `prefix_resolved`; when a prefix is not a string literal, or a router is mounted twice or not at all,
        the route keeps its own path and stays unresolved."""
        own: Dict[Tuple[str, str], Tuple[Optional[str], bool]] = {}  # router -> (own prefix, is a Flask blueprint)
        own_deps: Dict[Tuple[str, str], str] = {}  # router -> source of its `dependencies=[...]`
        mounts: Dict[Tuple[str, str], List[Tuple[Optional[Tuple[str, str]], Optional[str], str]]] = {}
        unresolved_auth = False
        apps: Set[Tuple[str, str]] = set()
        for sf, tree in self.trees:
            for node in walk(tree):
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0] if len(node.targets) == 1 else None
                if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                    call = node.value
                    kind = last_name(call.func)
                    kws = {k.arg: k.value for k in call.keywords if k.arg}
                    var = target.id
                    if kind == "APIRouter":
                        own[(sf.rel, var)] = (const_str(kws["prefix"]) if "prefix" in kws else "", False)
                        if "dependencies" in kws:
                            own_deps[(sf.rel, var)] = ast.unparse(kws["dependencies"])
                    elif kind == "Blueprint":
                        own[(sf.rel, var)] = (const_str(kws["url_prefix"]) if "url_prefix" in kws else "", True)
                    elif kind in ("FastAPI", "Flask", "APIFlask", "Quart"):
                        apps.add((sf.rel, var))
        for sf, tree in self.trees:
            for node in walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("include_router", "register_blueprint") and node.args):
                    continue
                kws = {k.arg: k.value for k in node.keywords if k.arg}
                key = "prefix" if node.func.attr == "include_router" else "url_prefix"
                prefix = const_str(kws[key]) if key in kws else ""
                deps = ast.unparse(kws["dependencies"]) if "dependencies" in kws else ""
                child = self._router_ref(sf.rel, node.args[0], own)
                parent_obj = node.func.value.id if isinstance(node.func.value, ast.Name) else None
                parent = (sf.rel, parent_obj) if parent_obj and (sf.rel, parent_obj) in own else None
                if child is not None:
                    mounts.setdefault(child, []).append((parent, prefix, deps))
                elif auth_deps(deps):
                    unresolved_auth = True  # an auth dependency on a router we cannot follow: trust it everywhere

        def full(router: Tuple[str, str], depth: int = 0) -> Optional[str]:
            prefix, blueprint = own[router]
            found = mounts.get(router, [])
            if prefix is None or len(found) != 1 or depth > 8:
                return None
            parent, mount, _ = found[0]
            if mount is None:
                return None
            base = "" if parent is None else full(parent, depth + 1)
            if base is None:
                return None
            if blueprint:  # register_blueprint(url_prefix=...) replaces the blueprint's own url_prefix
                return join_path(base, mount or prefix)
            return join_path(join_path(base, mount), prefix)

        def deps_of(router: Tuple[str, str], depth: int = 0) -> List[str]:
            """Dependencies every request to the router passes: its own, plus those of each mount when every mount
            (and the router it is mounted on) carries one. A router mounted once with and once without gets none."""
            out = [own_deps[router]] if router in own_deps else []
            found = mounts.get(router, [])
            if found and depth <= 8:
                per = [([d] if d else []) + (deps_of(p, depth + 1) if p else []) for p, _, d in found]
                if all(any(auth_deps(x) for x in m) for m in per):
                    out += [x for m in per for x in m]
            return out

        for r in self.routes:
            m = re.match(r"\s*@\s*([A-Za-z_]\w*)\s*\.", r.body)
            obj = m.group(1) if m else None
            if unresolved_auth:
                r.has_auth = True
            if obj is not None and (r.file, obj) in own:
                router_deps = deps_of((r.file, obj))
                if router_deps:  # the route carries its router's dependencies, as if declared on the route
                    r.body += "\n# router dependencies: " + "; ".join(dict.fromkeys(router_deps))
                    r.has_auth = r.has_auth or any(auth_deps(x) for x in router_deps)
                prefix = full((r.file, obj))
                if prefix is not None:
                    r.path = join_path(prefix, r.path)
                r.prefix_resolved = prefix is not None  # type: ignore[attr-defined]
            else:
                r.prefix_resolved = r.framework != "drf"  # type: ignore[attr-defined]  # on the app itself

    def _router_ref(self, rel: str, node: ast.AST, own) -> Optional[Tuple[str, str]]:
        """The (file, variable) of a router passed to include_router / register_blueprint."""
        if isinstance(node, ast.Name):
            if (rel, node.id) in own:
                return rel, node.id
            imp = self.imports.get(rel, {}).get(node.id)
            if imp and imp[1]:
                target = self._module_file(rel, imp[0], imp[2])
                if target and (target, imp[1]) in own:
                    return target, imp[1]
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):  # users.router
            imp = self.imports.get(rel, {}).get(node.value.id)
            if imp is None:
                return None
            module, name, level = imp
            target = self._module_file(rel, (module + "." + name if module else name) if name else module, level)
            if target and (target, node.attr) in own:
                return target, node.attr
        return None

    def _module_file(self, caller: str, module: str, level: int) -> Optional[str]:
        if level:
            base = caller.split("/")[:-1]
            base = base[:len(base) - (level - 1)] if level > 1 else base
            rel = "/".join(base + ([module.replace(".", "/")] if module else []))
            for cand in (rel + ".py", rel + "/__init__.py"):
                if cand in self.defs:
                    return cand
            return None
        cands = self.mod_candidates.get(module)
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0]
        c_parts = caller.split("/")[:-1]

        def _score(path: str) -> Tuple[int, int]:
            p_parts = path.split("/")[:-1]
            common = 0
            for a, b in zip(c_parts, p_parts, strict=False):
                if a != b:
                    break
                common += 1
            # Prefer full src/package-root match over shorter bare suffixes
            return (common, -len(p_parts))

        return max(cands, key=_score)

    def _resolve_export(self, target: Optional[str], name: str, seen: Set[Tuple[str, str]],
                        depth: int = 0) -> Optional[Tuple[str, ast.AST]]:
        if not target or depth > 4 or (target, name) in seen:
            return None
        seen.add((target, name))
        fn = self.defs.get(target, {}).get(name)
        if fn is not None:
            return target, fn
        re_imp = self.imports.get(target, {}).get(name)
        if re_imp is not None and re_imp[1] is not None:
            next_target = self._module_file(target, re_imp[0], re_imp[2])
            if (got := self._resolve_export(next_target, re_imp[1], seen, depth + 1)) is not None:
                return got
        for s_mod, s_level in self.star_imports.get(target, ()):
            next_target = self._module_file(target, s_mod, s_level)
            if (got := self._resolve_export(next_target, name, seen, depth + 1)) is not None:
                return got
        return None

    def _resolve_class(self, target: Optional[str], name: str, seen: Set[Tuple[str, str]],
                       depth: int = 0) -> Optional[Tuple[str, Dict[str, ast.AST]]]:
        if not target or depth > 4 or (target, name) in seen:
            return None
        seen.add((target, name))
        cm = self.class_methods.get(target, {}).get(name)
        if cm is not None:
            return target, cm
        re_imp = self.imports.get(target, {}).get(name)
        if re_imp is not None and re_imp[1] is not None:
            next_target = self._module_file(target, re_imp[0], re_imp[2])
            return self._resolve_class(next_target, re_imp[1], seen, depth + 1)
        return None

    def _callee(self, caller: str, spec: tuple) -> Optional[Tuple[str, ast.AST, bool]]:
        """(file, function, is a method) for a call recorded as ("name", f), ("self", m) or ("attr", base, f)."""
        if spec[0] == "self":
            fn = self.methods.get(caller, {}).get(spec[1])
            return (caller, fn, True) if fn is not None else None
        if spec[0] == "name":
            if spec[1] in self.defs.get(caller, {}):
                return caller, self.defs[caller][spec[1]], False
            imp = self.imports.get(caller, {}).get(spec[1])
            if imp is None:
                return None
            module, name, level = imp
            if name is None:
                return None
            target = self._module_file(caller, module, level)
            got = self._resolve_export(target, name, set())
            return (got[0], got[1], False) if got is not None else None
        # attr: either `module.function(...)` or `ClassName.method(...)`
        base, meth = spec[1], spec[2]
        if base in self.class_methods.get(caller, {}):
            fn = self.class_methods[caller][base].get(meth)
            if fn is not None:
                return (caller, fn, True)
        imp = self.imports.get(caller, {}).get(base)
        if imp is None:
            return None
        module, name, level = imp
        if name:
            mod_file = self._module_file(caller, module, level)
            cls_got = self._resolve_class(mod_file, name, set())
            if cls_got is not None:
                fn = cls_got[1].get(meth)
                if fn is not None:
                    return (cls_got[0], fn, True)
        target = self._module_file(caller, module + ("." + name if name else "") if module else (name or ""), level) \
            if name else self._module_file(caller, module, level)
        got = self._resolve_export(target, meth, set())
        if got is not None:
            return (got[0], got[1], False)
        if not name and module:
            # `import pkg; pkg.SubClass.method(...)` or `from pkg import sub` where sub is re-exported inside pkg/__init__.py
            mod_file = self._module_file(caller, module, level)
            re_imp = self.imports.get(mod_file or "", {}).get(meth)
            if re_imp is not None and re_imp[1] is not None and mod_file:
                next_target = self._module_file(mod_file, re_imp[0], re_imp[2])
                got2 = self._resolve_export(next_target, re_imp[1], set())
                if got2 is not None:
                    return (got2[0], got2[1], False)
        return None

    def _ensure_ir(self) -> Any:
        if self.py_ir is None:
            from .ir import build_py_ir

            self.py_ir = build_py_ir(self.p)
        return self.py_ir

    def _ir_callee_spec(self, call: ast.Call, ctx: Ctx) -> Optional[tuple]:
        f = call.func
        if isinstance(f, ast.Attribute) and not isinstance(f.value, (ast.Name, ast.Call)):
            ir = self._ensure_ir()
            got = ir.resolve_call(self.sf.rel, self.cur_fn, call)
            if got is not None:
                return ("ir", got[0], got[1], got[2])
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            if f.value.id not in ("self", "cls"):
                ir = self._ensure_ir()
                got = ir.resolve_call(self.sf.rel, self.cur_fn, call)
                if got is not None:
                    return ("ir", got[0], got[1], got[2])
        return None

    def _collect_kwarg_unpack(self, call: ast.Call, ctx: Ctx, args: Dict[object, Taint], san_args: Dict[object, Set[str]]) -> None:
        for k in call.keywords:
            if k.arg is None:
                t = self.taint(k.value, ctx)
                if t:
                    args["**kwargs"] = merge(args.get("**kwargs", {}), t)
                    sc = self._safe_contexts(k.value, t, ctx)
                    if sc:
                        san_args["**kwargs"] = san_args.get("**kwargs", set()) | sc

    def _resolve_spec_via_ir(self, caller: str, spec: tuple) -> Optional[Tuple[str, ast.AST, bool]]:
        if spec[0] == "ir":
            return (spec[1], spec[2], spec[3])
        return self._callee(caller, spec)

    def _map_call_args_to_env(self, fn: ast.AST, method: bool, args: Dict[object, Taint], san_args: Dict[object, Set[str]]) -> Tuple[List[str], Dict[str, Taint], Dict[str, Set[str]]]:
        params = [a.arg for a in fn.args.posonlyargs + fn.args.args]  # type: ignore[attr-defined]
        if method and params and params[0] in ("self", "cls"):
            params = params[1:]
        kwonly = [a.arg for a in fn.args.kwonlyargs]  # type: ignore[attr-defined]
        kwarg_node = getattr(fn.args, "kwarg", None)  # type: ignore[attr-defined]
        env: Dict[str, Taint] = {}
        san_env: Dict[str, Set[str]] = {}
        for key, t in args.items():
            if key == "**kwargs" and kwarg_node is not None:
                name = kwarg_node.arg
            elif isinstance(key, int) and key < len(params):
                name = params[key]
            elif isinstance(key, str) and (key in params or key in kwonly):
                name = key
            else:
                continue
            env[name] = merge(env.get(name, {}), t)
            if key in san_args:
                san_env[name] = san_env.get(name, set()) | san_args[key]
        return params, env, san_env

    def _is_external_spec(self, caller: str, spec: tuple) -> bool:
        if spec[0] == "ir":
            return False
        if spec[0] == "name":
            name = spec[1]
            if name in self.defs.get(caller, {}):
                return False
            imp = self.imports.get(caller, {}).get(name)
            return imp is None or self._module_file(caller, imp[0], imp[2]) is None
        if spec[0] == "attr":
            base, meth = spec[1], spec[2]
            local_cls = self.class_methods.get(caller, {}).get(base)
            if local_cls is not None:
                if meth in local_cls:
                    return False
                bases = self.class_bases.get(caller, {}).get(base, [])
                if bases and all(self._is_external_base(caller, b) for b in bases):
                    return True
                return False
            imp = self.imports.get(caller, {}).get(base)
            return imp is None or self._module_file(caller, imp[0], imp[2]) is None
        return False

    def _is_external_base(self, caller: str, name: str) -> bool:
        if name in self.class_methods.get(caller, {}):
            return False
        imp = self.imports.get(caller, {}).get(name)
        return imp is not None and self._module_file(caller, imp[0], imp[2]) is None

    def _resolve_call_spec(self, call: ast.Call, ctx: Ctx) -> Optional[tuple]:
        ir_spec = self._ir_callee_spec(call, ctx)
        if ir_spec is not None:
            return ir_spec
        f = call.func
        if isinstance(f, ast.Name):
            return ("name", f.id)
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            spec: tuple = ("self", f.attr) if f.value.id in ("self", "cls") else ("attr", f.value.id, f.attr)
            bound = ctx.assigned.get(f.value.id)  # `runner = Runner(...)` then `runner.run(x)`
            if spec[0] == "attr" and isinstance(bound, ast.Call) and isinstance(bound.func, ast.Name) and self._is_class(bound.func.id):
                spec = ("attr", bound.func.id, f.attr)
            return spec
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Call) and isinstance(f.value.func, ast.Name) and self._is_class(f.value.func.id):
            return ("attr", f.value.func.id, f.attr)  # `Runner(...).run(x)`
        return None

    def _note_call(self, call: ast.Call, ctx: Ctx) -> None:
        """Record a call that passes tainted values, to follow into the callee after every file is checked."""
        if ctx.depth >= CALL_DEPTH or ctx.kind == "module":
            return
        spec = self._resolve_call_spec(call, ctx)
        if spec is None:
            return
        args: Dict[object, Taint] = {}
        san_args: Dict[object, Set[str]] = {}
        positional: List[ast.expr] = []
        for a in call.args:
            if isinstance(a, ast.Starred):
                packed = self.resolve(a.value, ctx)  # `args = a, b; f(*args)`: a tuple built in this function
                if not isinstance(packed, (ast.Tuple, ast.List)) or any(isinstance(e, ast.Starred) for e in packed.elts):
                    break
                positional += packed.elts
            else:
                positional.append(a)
        for i, pa in enumerate(positional):
            t = self.taint(pa, ctx)
            if t:
                args[i] = t
                sc = self._safe_contexts(pa, t, ctx)
                if sc:
                    san_args[i] = sc
        for k in call.keywords:
            if k.arg:
                t = self.taint(k.value, ctx)
                if t:
                    args[k.arg] = t
                    sc = self._safe_contexts(k.value, t, ctx)
                    if sc:
                        san_args[k.arg] = sc
        self._collect_kwarg_unpack(call, ctx, args, san_args)
        if args:
            hop = f"{self.sf.rel}:{call.lineno}"
            via = self.via or hop
            hops = list(self.flow_hops) + [hop]
            steps = _join_steps(self.flow_steps, *(self._steps_of(a, ctx) for a in call.args),
                                *(self._steps_of(k.value, ctx) for k in call.keywords), ((self.sf.rel, call.lineno, "call"),))
            GUARD.publish("py calls", self.calls, (self.sf.rel, spec, args, ctx.depth + 1, via, san_args, hops, steps))

    def _is_class(self, name: str) -> bool:
        """`name` is a class defined in this file or imported by name from a project file."""
        caller = self.sf.rel
        if name in self.class_methods.get(caller, {}):
            return True
        imp = self.imports.get(caller, {}).get(name)
        if imp is None or imp[1] is None:
            return False
        target = self._module_file(caller, imp[0], imp[2])
        return bool(target) and imp[1] in self.class_methods.get(target or "", {})

    def follow_calls(self) -> None:
        seen: Set[tuple] = set()
        i = 0
        while i < len(self.calls):  # following a call can record further calls
            entry = self.calls[i]
            caller, spec, args, depth, via = entry[:5]
            san_args = entry[5] if len(entry) > 5 else {}
            hops = entry[6] if len(entry) > 6 else ([via] if via else [])
            steps = entry[7] if len(entry) > 7 else ()
            i += 1
            GUARD.tick()
            got = self._resolve_spec_via_ir(caller, spec)
            if got is None:
                if not self._is_external_spec(caller, spec):
                    self.calls_unresolved += 1
                continue
            self.calls_resolved += 1
            rel, fn, method = got
            params, env, san_env = self._map_call_args_to_env(fn, method, args, san_args)
            fn_line = getattr(fn, "lineno", 1)
            seen_key = (rel, fn_line, tuple(sorted((k, tuple(sorted(v))) for k, v in env.items())),
                        tuple(sorted((k, tuple(sorted(v))) for k, v in san_env.items())))
            if not env or seen_key in seen or self._is_source(fn):
                continue
            seen.add(seen_key)
            sf = self.p.get(rel)
            if sf is None:
                continue
            ctx = Ctx("plain", set(params))
            ctx.env.update(env)
            ctx.sanitized.update(san_env)
            ctx.depth = depth
            prev_via, prev_hops, prev_steps, prev_fn = self.via, self.flow_hops, self.flow_steps, self.cur_fn
            self.sf, self.via, self.flow_hops, self.flow_steps, self.cur_fn = sf, via, list(hops), steps, fn
            try:
                self.walk_block(fn.body, ctx)  # type: ignore[attr-defined]
            finally:
                self.via, self.flow_hops, self.flow_steps, self.cur_fn = prev_via, prev_hops, prev_steps, prev_fn

    def _is_source(self, fn: ast.AST) -> bool:
        """Routes and agent tools taint their own parameters already."""
        return self.route_info(fn) is not None or self.is_tool(fn)

    def check_comments(self, sf: SourceFile) -> None:
        from .jsscan import security_todo_match

        views = sf.cache.get("py_views") or py_views(sf.text or "")
        sf.cache["views"] = sf.cache["py_views"] = views
        for a, b in views.comments:
            text = (sf.text or "")[a:b]
            m = security_todo_match(text)
            if m:
                line = sf.line_at(a)
                self.emit(Finding("QA004", sf.rel, line, f"Comment: {text.strip()[:120]}", "", sf.line(line).strip()))

    def _index_class_owners(self, tree: ast.Module) -> None:
        for node in walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.method_owner[id(item)] = node.name

    def _is_sql_text_call(self, d: str) -> bool:
        if d in ("sqlalchemy.text", "sa.text"):
            return True
        if d != "text":
            return False
        if "text" in self.defs.get(self.sf.rel, {}):
            return False
        imp = self.imports.get(self.sf.rel, {}).get("text")
        if imp is not None:
            mod = (imp[0] or "").lower()
            return "sql" in mod or mod.startswith("sa")
        return True

    # ---------------------------------------------------------------- module
    def scan_module(self, tree: ast.Module) -> None:
        self._index_class_owners(tree)
        ctx = Ctx("module", set())
        for node in walk(tree):
            if isinstance(node, ast.ClassDef) and any("Tool" in dotted(b) for b in node.bases):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in ("_run", "_arun", "run", "execute", "__call__", "forward"):
                        self.tool_methods.add(id(item))
            if isinstance(node, ast.ClassDef) and any(dotted(b).split(".")[-1] in HTTP_HANDLER_BASES for b in node.bases):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("do_"):
                        self.http_methods.add(id(item))
            if isinstance(node, ast.ClassDef) and any(DJANGO_VIEW_BASE.search(dotted(b)) for b in node.bases):
                base_names = [dotted(b).split(".")[-1] for b in node.bases]
                plain_cbv = ("django" in (self.sf.text or "")) and bool(base_names) \
                    and any(bn in PLAIN_DJANGO_CBV for bn in base_names) \
                    and all(bn in PLAIN_DJANGO_CBV or bn in PLAIN_DJANGO_MIXINS for bn in base_names)
                cls_ctx = ""
                if plain_cbv:
                    cls_lines = (self.sf.text or "").split("\n")
                    cls_top = min([d.lineno for d in node.decorator_list] + [node.lineno])
                    extra_parts = ["\n".join(cls_lines[cls_top - 1:node.lineno])]
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "dispatch":
                            d_top = min([d.lineno for d in item.decorator_list] + [item.lineno])
                            extra_parts.append("\n".join(cls_lines[d_top - 1:item.end_lineno]))
                        elif isinstance(item, ast.Assign):
                            extra_parts.append(ast.unparse(item))
                    if node.name in self.url_admin_views:
                        extra_parts.append("@staff_member_required")
                    elif node.name in self.url_authed_views:
                        extra_parts.append("@login_required")
                    cls_ctx = "\n".join(extra_parts)
                kebab = "/" + re.sub(r"(?<!^)(?=[A-Z])", "-", node.name).lower()
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_"):
                        self.view_methods.add(id(item))
                        if plain_cbv and item.name in ("post", "put", "patch", "delete"):
                            self.cbv_routes[id(item)] = (kebab, [item.name.upper()], "django-cbv", cls_ctx)
        self.walk_block(tree.body, ctx)
        for node in walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.scan_function(node)
            elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
                for handler in node.handlers:  # type: ignore[attr-defined]
                    self.check_except(handler, node)
            elif isinstance(node, ast.While):
                self.check_loop(node)
        self.check_module_text(tree)

    def scan_function(self, fn: ast.AST) -> None:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        route = self.route_info(fn)
        tool = self.is_tool(fn)
        # Celery @shared_task / @app.task and Dramatiq @dramatiq.actor: a queue job is an entry point like a route.
        # A bare @task is left out (Prefect, Invoke and Fabric use the name for code run by the operator).
        decos = [d.func if isinstance(d, ast.Call) else d for d in getattr(fn, "decorator_list", [])]
        job = not route and not tool and any(
            last_name(t) == "shared_task" or (isinstance(t, ast.Attribute) and t.attr in ("task", "actor")) for t in decos)
        params =[a for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs]
        if fn.args.vararg:
            params.append(fn.args.vararg)
        if fn.args.kwarg:
            params.append(fn.args.kwarg)
        names = {a.arg for a in params}
        ctx = Ctx("route" if route else "tool" if tool else "plain", names)
        ctx.kwarg_name = _kwarg_name(fn)
        ctx.cli = not route and not tool and (
            any(
                (isinstance(t, ast.Attribute) and t.attr in ("command", "group", "argument", "option"))
                or last_name(t) in ("command", "group")
                for t in decos
            )
            or bool(re.search(r"\bargparse\.ArgumentParser\b|\bArgumentParser\s*\(|\btyper\.Typer\b", self.sf.text or ""))
        )
        defaults = dict(zip([a.arg for a in fn.args.args][::-1], fn.args.defaults[::-1], strict=False))
        defaults.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d is not None})
        for a in params:
            if a.arg in ("self", "cls"):
                continue
            ann = ast.unparse(a.annotation) if a.annotation is not None else ""
            dflt = defaults.get(a.arg)
            if dflt is not None and isinstance(dflt, ast.Call) and last_name(dflt.func) in ("Depends", "Security"):
                continue
            if re.search(r"\b(?:Request|WebSocket|Session|AsyncSession|BackgroundTasks|Response|HttpRequest)\b", ann):
                continue
            if route:
                ctx.env[a.arg] = {"user": fn.lineno}
            elif tool:
                ctx.env[a.arg] = {"tool": fn.lineno}
            elif job and a.arg not in ("bind",):
                ctx.env[a.arg] = {"user": fn.lineno}  # queue payloads are enqueued from request data
        # Django: a view's parameters after `request` are URL captures (`path('f/<name>/', views.download)`);
        # a function view is recognised by its first parameter, a class-based view by its base class
        names_list = [a.arg for a in params]
        django_view = not route and not tool and (id(fn) in self.view_methods or (
            names_list[:1] == ["request"] and re.search(r"(?:^|/)views?(?:/|\.py$)", self.sf.rel or "") is not None))
        if django_view:
            skip = 2 if names_list[:1] in (["self"], ["cls"]) else 1
            for a in params[skip:]:
                if a.arg not in ctx.env:
                    ctx.env[a.arg] = {"user": fn.lineno}
                    # a path segment the router captured cannot turn a redirect into another site
                    ctx.sanitized[a.arg] = {"redirect"}
            if id(fn) in self.view_methods:
                ctx.env["self.kwargs"] = {"user": fn.lineno}
        if id(fn) in self.http_methods:  # http.server: the request line, headers and body are the client's
            for attr in ("path", "headers", "rfile", "requestline"):
                ctx.env["self." + attr] = {"user": fn.lineno}
        prev_fn = self.cur_fn
        self.cur_fn = fn
        try:
            self.check_stub(fn)
            self.walk_block(fn.body, ctx)
        finally:
            self.cur_fn = prev_fn
        if route:
            self.add_route(fn, route)
        elif id(fn) in self.cbv_routes:
            cbv = self.cbv_routes[id(fn)]
            self.add_route(fn, cbv[:3], extra_body=cbv[3])

    # ------------------------------------------------------------- routes
    def route_info(self, fn: ast.AST) -> Optional[Tuple[str, List[str], str]]:
        for d in fn.decorator_list:  # type: ignore[attr-defined]
            if not isinstance(d, ast.Call):
                continue
            name = last_name(d.func)
            if name == "api_view":
                methods = [c.value for c in ast.walk(d) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                return ("/" + fn.name, [m.upper() for m in methods] or ["GET"], "drf")  # type: ignore[attr-defined]
            if name not in ROUTE_ATTRS or not isinstance(d.func, ast.Attribute):
                continue
            path = const_str(d.args[0]) if d.args else None
            kws = {k.arg: k.value for k in d.keywords if k.arg}
            path = path if path is not None else const_str(kws.get("path") or kws.get("rule"))
            if path is None:
                continue
            if name in ("route", "api_route"):
                mnode = kws.get("methods")
                methods = [c.value.upper() for c in ast.walk(mnode) if isinstance(c, ast.Constant) and isinstance(c.value, str)] if mnode else ["GET"]
            else:
                methods = [name.upper()]
            return (path, methods or ["GET"], "python")
        return None

    def _detect_body_params(self, fn: ast.AST, methods: List[str], path: str, body: str) -> Tuple[bool, List[str]]:
        reads_body = bool(re.search(r"\brequest\s*\.\s*(?:json|get_json|form|data|values|POST|body)\b", body))
        body_params: List[str] = []
        if not any(m in ("POST", "PUT", "PATCH") for m in methods):
            return reads_body, body_params
        path_vars = {a or b for a, b in re.findall(r"<(?:\w+:)?(\w+)>|\{(\w+)\}", path)}
        skip_names = {"self", "cls", "request", "req", "response", "res", "db", "session", "user", "current_user", "background_tasks"}
        skip_types = re.compile(r"\b(?:Request|WebSocket|Session|AsyncSession|BackgroundTasks|Response|HttpRequest|Header|Query|Path|Cookie)\b")
        body_types = re.compile(r"\b(?:BaseModel|Schema|TypedDict|Body|Form|File|UploadFile|dict|list|Dict|List|Mapping|Any)\b")
        fn_args = fn.args.args + fn.args.kwonlyargs  # type: ignore[attr-defined]
        defaults = dict(zip([a.arg for a in fn.args.args][::-1], fn.args.defaults[::-1], strict=False))  # type: ignore[attr-defined]
        defaults.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d is not None})  # type: ignore[attr-defined]
        ir = self._ensure_ir()
        for a in fn_args:
            if a.arg in skip_names or a.arg in path_vars:
                continue
            dflt = defaults.get(a.arg)
            if isinstance(dflt, ast.Call) and last_name(dflt.func) in ("Depends", "Security", "Header", "Query", "Path", "Cookie"):
                continue
            if isinstance(dflt, ast.Call) and last_name(dflt.func) in ("Body", "Form", "File"):
                body_params.append(a.arg)
                continue
            ann = ast.unparse(a.annotation) if a.annotation is not None else ""
            if ann and skip_types.search(ann):
                continue
            if ann and (body_types.search(ann) or ir.resolve_class_key(self.sf.rel, ann.split("[", 1)[0].split(".", 1)[-1]) is not None):
                body_params.append(a.arg)
        return (reads_body or bool(body_params)), body_params

    def _compute_route_writes_and_effects(self, fn: ast.AST, body: str) -> Tuple[bool, Dict[str, str]]:
        from .ir import compute_route_effects

        ir = self._ensure_ir()
        writes_data, effects = compute_route_effects(ir, self.sf.rel, fn)
        if not writes_data and H.MUTATION_EVIDENCE.search(body):
            writes_data = True
            effects["database_write"] = "yes"
        return writes_data, effects

    def add_route(self, fn: ast.AST, info: Tuple[str, List[str], str], extra_body: str = "") -> None:
        path, methods, framework = info
        first = min([d.lineno for d in fn.decorator_list] + [fn.lineno])  # type: ignore[attr-defined]
        lines = (self.sf.text or "").split("\n")[first - 1: fn.end_lineno]  # type: ignore[attr-defined]
        body = (extra_body + "\n" if extra_body else "") + "\n".join(lines)
        if self.global_roles:
            body += "\n# role checked by the global auth middleware"  # the route body carries its middleware's checks
        calls_llm = any(isinstance(n, ast.Call) and is_llm_call(n, self.llm_funcs) for n in walk_shallow(fn))
        auth = bool(H.AUTH_EVIDENCE.search(body) or H.NAMED_GUARD_DEP.search(body)) or self.global_auth \
            or self.sf.rel in self.file_auth or H.CUSTOM.is_auth(body)
        for a in fn.args.args + fn.args.kwonlyargs:  # type: ignore[attr-defined]
            ann = ast.unparse(a.annotation) if a.annotation is not None else ""
            if ann and (ann.split("[")[0].split(".")[-1] in self.auth_aliases or AUTH_ANNOTATION.search(ann)):
                auth = True
        if framework == "drf" and self.drf_default_auth and "AllowAny" not in body:
            auth = True
        params = [a or b for a, b in re.findall(r"<(?:\w+:)?(\w+)>|\{(\w+)\}", path)]
        if framework == "django-cbv" and not params:
            fn_params = [a.arg for a in fn.args.args]  # type: ignore[attr-defined]
            if len(fn_params) > 2:
                params = fn_params[2:]
        elif framework == "python":
            fn_args = fn.args.args + fn.args.kwonlyargs  # type: ignore[attr-defined]
            defaults = dict(zip([a.arg for a in fn.args.args][::-1], fn.args.defaults[::-1], strict=False))  # type: ignore[attr-defined]
            defaults.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d is not None})  # type: ignore[attr-defined]
            for a in fn_args:
                if a.arg in params or a.arg in ("self", "cls", "request", "req", "response", "db", "session", "user", "current_user"):
                    continue
                dflt = defaults.get(a.arg)
                if dflt is not None and isinstance(dflt, ast.Call) and last_name(dflt.func) in ("Depends", "Security"):
                    continue
                if re.search(r"(?i)(?:^|_)id$|^pk$", a.arg):
                    params.append(a.arg)
        reads_body, body_params = self._detect_body_params(fn, methods, path, body)
        writes_data, effects = self._compute_route_writes_and_effects(fn, body)
        GUARD.publish("py routes", self.routes, Route(
            file=self.sf.rel, line=fn.lineno, path=path, methods=methods, body=body,  # type: ignore[attr-defined]
            framework=framework, lang="py", has_auth=auth, calls_llm=calls_llm,
            reads_body=reads_body,
            params=params,
            effects=effects,
            body_params=body_params,
            writes_data=writes_data,
        ))

    def is_tool(self, fn: ast.AST) -> bool:
        if id(fn) in self.tool_methods:
            return True
        for d in fn.decorator_list:  # type: ignore[attr-defined]
            target = d.func if isinstance(d, ast.Call) else d
            if last_name(target) in ("tool", "function_tool", "kernel_function", "ai_function", "register_tool", "call_tool") or (
                    isinstance(target, ast.Attribute) and target.attr == "tool"):
                return True
        return False

    # -------------------------------------------------------------- taint
    def _checked_ident(self, node: ast.AST) -> bool:
        """self.X, or a local name, checked against a strict identifier pattern in this file."""
        rel = self.sf.rel
        if rel not in self._idents:
            tree = next((t for f, t in self.trees if f.rel == rel), None)
            self._idents[rel] = validated_idents(tree) if tree is not None else (set(), [])
        attrs, local = self._idents[rel]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
            return node.attr in attrs
        if isinstance(node, ast.Name):
            return any(a <= node.lineno <= b and n == node.id for a, b, n in local)
        return False

    def _call_spec(self, call: ast.Call) -> Optional[tuple]:
        if isinstance(call.func, ast.Name):
            return ("name", call.func.id)
        if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            return ("self", call.func.attr) if call.func.value.id in ("self", "cls") else ("attr", call.func.value.id, call.func.attr)
        return None

    def _call_sanitizer_contexts(self, call: ast.Call) -> Tuple[Set[str], Optional[Tuple[str, ast.AST, bool]]]:
        imports = self.imports.get(self.sf.rel, {}) if self.sf else {}
        ctxs = _sanitizer_contexts(call, imports)
        name = last_name(call.func)
        got: Optional[Tuple[str, ast.AST, bool]] = None
        if self.sf:
            spec = self._call_spec(call)
            if spec is not None:
                got = self._callee(self.sf.rel, spec)
                if got is not None and (got[0], getattr(got[1], "name", "")) in self.noop_sanitizers:
                    return set(), got
        if name == "str" and call.args and isinstance(call.args[0], ast.Call):
            inner_ctxs = _sanitizer_contexts(call.args[0], imports)
            if self.sf and (ispec := self._call_spec(call.args[0])) is not None:
                igot = self._callee(self.sf.rel, ispec)
                if igot is not None and (igot[0], getattr(igot[1], "name", "")) in self.noop_sanitizers:
                    inner_ctxs = set()
            ctxs = ctxs | inner_ctxs
        return ctxs, got

    def taint(self, node: Optional[ast.AST], ctx: Ctx, sink: str = "") -> Taint:
        if node is None or isinstance(node, ast.Constant):
            return {}
        if isinstance(node, ast.Name):
            san = ctx.sanitized.get(node.id, ())
            if sink and (sink in san or (sink == "path_rw" and "path" in san)):
                return {}
            return dict(ctx.env.get(node.id, {}))
        if isinstance(node, ast.Attribute):
            if sink == "path" and node.attr == "suffix":
                return {}
            if isinstance(node.value, ast.Name) and node.value.id in ("request", "req") and node.attr in USER_ATTRS:
                return {"user": node.lineno}
            if node.attr in USER_ATTRS and isinstance(node.value, ast.Attribute) and node.value.attr == "request" \
                    and isinstance(node.value.value, ast.Name) and node.value.value.id == "self" and "self.kwargs" in ctx.env:
                return {"user": node.lineno}  # self.request.GET in a class-based view
            if isinstance(node.value, ast.Name) and node.value.id == "self" and "self." + node.attr in ctx.env:
                return dict(ctx.env["self." + node.attr])
            return self.taint(node.value, ctx, sink=sink)
        if isinstance(node, ast.Subscript):
            key = _subscript_key(node)
            if key is not None and key in ctx.env:
                san = ctx.sanitized.get(key, ())
                if sink and (sink in san or (sink == "path_rw" and "path" in san)):
                    return {}
                return dict(ctx.env[key])
            return self.taint(node.value, ctx, sink=sink)
        if isinstance(node, ast.Call):
            if is_llm_call(node, self.llm_funcs):
                return {"llm": node.lineno}
            name = last_name(node.func)
            if name in DB_READS and isinstance(node.func, ast.Attribute):
                return {}
            ctxs, got = self._call_sanitizer_contexts(node)
            if got is not None:
                got_key = (got[0], getattr(got[1], "name", ""))
                # safe_path(p, root) confines p under root; a root chosen by the caller confines nothing
                if got_key in self.path_sanitizers:
                    roots = [*node.args[1:], *[k.value for k in node.keywords]]
                    root_t = merge(*(self.taint(x, ctx) for x in roots))
                    if not root_t:
                        ctxs = ctxs | {"path", "path_rw"}
                    elif node.args and self.taint(node.args[0], ctx):
                        self._unconfined_root(node, roots, root_t, ctx)
                if got_key in self.slug_sanitizers:
                    ctxs = ctxs | {"path_rw"}
            if "*" in ctxs or (sink and (sink in ctxs or (sink == "path_rw" and "path" in ctxs))):
                return {}
            if name == "get" and isinstance(node.func, ast.Attribute) and node.args:
                # mapping.get(key[, default]): the key only selects a value; the result comes from the
                # mapping or the default, so a user-chosen key into a server-side dict is not tainted
                return merge(self.taint(node.func.value, ctx, sink=sink), *[self.taint(a, ctx, sink=sink) for a in node.args[1:]],
                             *[self.taint(k.value, ctx, sink=sink) for k in node.keywords])
            parts = [self.taint(a, ctx, sink=sink) for a in node.args] + [self.taint(k.value, ctx, sink=sink) for k in node.keywords]
            if isinstance(node.func, ast.Attribute):
                parts.append(self.taint(node.func, ctx, sink=sink))
            return merge(*parts)
        if isinstance(node, ast.JoinedStr):
            return merge(*[self.taint(v, ctx, sink=sink) for v in node.values])
        if isinstance(node, ast.FormattedValue):
            return self.taint(node.value, ctx, sink=sink)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Div) and sink == "path_rw" and (
                    const_str(node.right) is not None or self._literal_loop_name(node.right, node)):
                # `run_dir / "metrics.json"`: server-chosen constant filename under a joined directory
                return {k: v for k, v in self.taint(node.left, ctx, sink=sink).items() if k == "tool"}
            return merge(self.taint(node.left, ctx, sink=sink), self.taint(node.right, ctx, sink=sink))
        if isinstance(node, ast.BoolOp):
            return merge(*[self.taint(v, ctx, sink=sink) for v in node.values])
        if isinstance(node, ast.IfExp):
            return merge(self.taint(node.body, ctx, sink=sink), self.taint(node.orelse, ctx, sink=sink))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return merge(*[self.taint(e, ctx, sink=sink) for e in node.elts])
        if isinstance(node, ast.Dict):
            return merge(*[self.taint(v, ctx, sink=sink) for v in node.values])
        if isinstance(node, (ast.Await, ast.Starred, ast.NamedExpr)):
            return self.taint(node.value, ctx, sink=sink)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return merge(self.taint(node.elt, ctx, sink=sink), *[self.taint(g.iter, ctx, sink=sink) for g in node.generators])
        if isinstance(node, ast.DictComp):
            return merge(self.taint(node.value, ctx, sink=sink), *[self.taint(g.iter, ctx, sink=sink) for g in node.generators])
        return {}

    def _safe_contexts(self, value: Optional[ast.AST], raw_taint: Taint, ctx: Ctx) -> Set[str]:
        if not raw_taint or value is None:
            return set()
        return {c for c in _SINK_CONTEXTS if not self.taint(value, ctx, sink=c)}

    def assign(self, target: ast.AST, t: Taint, ctx: Ctx, value: Optional[ast.AST] = None,
               safe_ctxs: Optional[Set[str]] = None) -> None:
        if isinstance(target, ast.Name):
            ctx.env[target.id] = t
            if safe_ctxs:
                ctx.sanitized[target.id] = set(safe_ctxs)
            else:
                ctx.sanitized.pop(target.id, None)
            if value is not None:
                ctx.assigned[target.id] = value
                if t:
                    ctx.origin[target.id] = value.lineno  # type: ignore[attr-defined]
                    ctx.steps[target.id] = _join_steps(self._steps_of(value, ctx),
                                                       ((self.sf.rel, value.lineno, f"assigned to {target.id}"),))  # type: ignore[attr-defined]
                else:
                    ctx.steps.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) \
                    and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts)):
                # `sql, args["r"] = sql + " WHERE r = :r", risk`: each target gets its own element's taint
                taints = [self.taint(v, ctx) for v in value.elts]  # the right side is evaluated before any binding
                safes = [self._safe_contexts(v, et, ctx) for v, et in zip(value.elts, taints, strict=True)]
                for e, v, et, sc in zip(target.elts, value.elts, taints, safes, strict=True):
                    self.assign(e, et, ctx, v, sc)
                return
            for e in target.elts:
                self.assign(e, t, ctx, None, safe_ctxs)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, t, ctx, value, safe_ctxs)
        elif isinstance(target, ast.Subscript) and _subscript_key(target) is not None:
            k = _subscript_key(target)
            ctx.env[k] = t  # type: ignore[index]  # d["k"] = constant: that key is clean
            if safe_ctxs:
                ctx.sanitized[k] = set(safe_ctxs)  # type: ignore[index]
            else:
                ctx.sanitized.pop(k, None)  # type: ignore[arg-type]
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and t:
            if isinstance(target, ast.Subscript) and _subscript_key(target) is not None:
                ctx.env[_subscript_key(target)] = t  # type: ignore[index]
            base = root_name(target)
            if base:
                ctx.env[base] = merge(ctx.env.get(base, {}), t)
                if value is not None:
                    ctx.steps[base] = _join_steps(ctx.steps.get(base, ()), self._steps_of(value, ctx),
                                                  ((self.sf.rel, value.lineno, f"stored in {base}"),))  # type: ignore[attr-defined]

    def walk_block(self, stmts: List[ast.stmt], ctx: Ctx) -> None:
        prev_ctx, self.cur_ctx = self.cur_ctx, ctx
        try:
            self._walk_block(stmts, ctx)
        finally:
            self.cur_ctx = prev_ctx

    def _walk_block(self, stmts: List[ast.stmt], ctx: Ctx) -> None:
        for st in stmts:
            GUARD.tick()
            for expr in header_exprs(st):
                for n in walk_shallow(expr):
                    if id(n) in self.tool_lambda_nodes:
                        continue  # already analysed as an agent tool, with model-controlled parameters
                    if isinstance(n, ast.Call):
                        self.check_call(n, ctx)
                    elif isinstance(n, ast.Dict):
                        self.check_system_dict(n, ctx)
                    elif isinstance(n, ast.Compare):
                        self.check_compare(n)
            if isinstance(st, ast.Assign):
                t = self.taint(st.value, ctx)
                sc = self._safe_contexts(st.value, t, ctx)
                for tg in st.targets:
                    self.assign(tg, t, ctx, st.value, sc)
                    if isinstance(tg, ast.Name) and isinstance(st.value, ast.Call) and dotted(st.value.func) in HTTP_CLIENT_CTORS:
                        ctx.http_clients.add(tg.id)
                self._check_mongo_json_loads(st, t, ctx)
                self.check_assign_random(st)
            elif isinstance(st, ast.AnnAssign) and st.value is not None:
                t = self.taint(st.value, ctx)
                self.assign(st.target, t, ctx, st.value, self._safe_contexts(st.value, t, ctx))
                if isinstance(st.target, ast.Name) and isinstance(st.value, ast.Call) and dotted(st.value.func) in HTTP_CLIENT_CTORS:
                    ctx.http_clients.add(st.target.id)
            elif isinstance(st, ast.AugAssign):
                base = root_name(st.target)
                if base:
                    if base in ctx.assigned:
                        base_expr = ctx.assigned[base]
                        if isinstance(base_expr, ast.expr):
                            ctx.assigned[base] = ast.BinOp(left=base_expr, op=st.op, right=st.value)
                    rhs_t = self.taint(st.value, ctx)
                    if rhs_t:
                        rhs_sc = self._safe_contexts(st.value, rhs_t, ctx)
                        prev_t = ctx.env.get(base, {})
                        combined_sc = (ctx.sanitized.get(base, set()) & rhs_sc) if prev_t else rhs_sc
                        ctx.env[base] = merge(prev_t, rhs_t)
                        if combined_sc:
                            ctx.sanitized[base] = combined_sc
                        else:
                            ctx.sanitized.pop(base, None)
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                self._walk_loop(st, ctx)
            elif isinstance(st, ast.If):
                self._walk_if(st, ctx)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, self.taint(item.context_expr, ctx), ctx)
                        if isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call) \
                                and dotted(item.context_expr.func) in HTTP_CLIENT_CTORS:
                            ctx.http_clients.add(item.optional_vars.id)
                self.walk_block(st.body, ctx)
            elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
                ctx.try_depth += 1
                self.walk_block(st.body, ctx)  # type: ignore[attr-defined]
                ctx.try_depth -= 1
                guarded_try_paths: Set[str] = set()
                mod_a = self.mod_assigned.get(self.sf.rel, {}) if self.sf else {}
                for body_st in st.body:  # type: ignore[attr-defined]
                    if isinstance(body_st, ast.Expr) and isinstance(body_st.value, ast.Call):
                        fn = body_st.value.func
                        if isinstance(fn, ast.Attribute) and fn.attr == "relative_to" and len(body_st.value.args) == 1:
                            rv = fn.value
                            base_ok = _is_resolved_path(body_st.value.args[0], ctx.assigned, mod_a)
                            if base_ok and _is_resolved_path(rv, ctx.assigned, mod_a):
                                rname = root_name(rv)
                                if rname:
                                    guarded_try_paths.add(rname)
                value_error_exits = any(
                    (h.type is None or "ValueError" in ast.unparse(h.type))
                    and h.body and isinstance(h.body[-1], (ast.Raise, ast.Return))
                    for h in st.handlers  # type: ignore[attr-defined]
                )
                for h in st.handlers:  # type: ignore[attr-defined]
                    if h.name:
                        ctx.except_names.add(h.name)
                    self.walk_block(h.body, ctx)
                self.walk_block(st.orelse, ctx)  # type: ignore[attr-defined]
                self.walk_block(st.finalbody, ctx)  # type: ignore[attr-defined]
                if value_error_exits and guarded_try_paths:
                    for pname in guarded_try_paths:
                        ctx.sanitized.setdefault(pname, set()).add("path")
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) \
                    and st.value.func.attr in CONTAINER_ADDS and isinstance(st.value.func.value, ast.Name):
                # roots.append(tainted): the container now holds tainted data, so iterating it yields tainted items
                added = merge(*(self.taint(a, ctx) for a in st.value.args))
                if added:
                    name = st.value.func.value.id
                    ctx.env[name] = merge(ctx.env.get(name, {}), added)
                    ctx.origin[name] = st.lineno
                    ctx.steps[name] = _join_steps(ctx.steps.get(name, ()), *(self._steps_of(a, ctx) for a in st.value.args),
                                                  ((self.sf.rel, st.lineno, f"added to {name}"),))
                    ctx.sanitized.pop(name, None)
            elif type(st).__name__ == "Match":
                self._walk_match(st, ctx)
            elif isinstance(st, ast.Return) and ctx.kind == "route" and st.value is not None:
                self.check_error_leak(st, ctx)

    def _walk_loop(self, st: ast.AST, ctx: Ctx) -> None:
        if isinstance(st, (ast.For, ast.AsyncFor)):
            it_t = self.taint(st.iter, ctx)
            self.assign(st.target, it_t, ctx, safe_ctxs=self._safe_contexts(st.iter, it_t, ctx))
            if isinstance(st.target, ast.Name) and root_name(st.iter) in ctx.origin:
                ctx.origin[st.target.id] = ctx.origin[root_name(st.iter)]
                ctx.steps[st.target.id] = _join_steps(self._steps_of(st.iter, ctx),
                                                      ((self.sf.rel, st.lineno, f"iterated as {st.target.id}"),))
        pre_env = {k: dict(v) for k, v in ctx.env.items()}
        pre_san = {k: set(v) for k, v in ctx.sanitized.items()}
        body_ctx = ctx.clone()
        self.walk_block(st.body, body_ctx)  # type: ignore[attr-defined]
        merged_ctx = ctx.clone()
        _merge_branch_ctxs(merged_ctx, [(ctx.clone(), False), (body_ctx, _block_exits(st.body))])  # type: ignore[attr-defined]
        # Second pass when the loop body introduced taint or dropped a sanitizer (loop-carried taint).
        if merged_ctx.env != pre_env or merged_ctx.sanitized != pre_san:
            pass2_ctx = merged_ctx.clone()
            self.walk_block(st.body, pass2_ctx)  # type: ignore[attr-defined]
            _merge_branch_ctxs(merged_ctx, [(merged_ctx.clone(), False), (pass2_ctx, _block_exits(st.body))])  # type: ignore[attr-defined]
        ctx.copy_from(merged_ctx)
        self.walk_block(st.orelse, ctx)  # type: ignore[attr-defined]

    def _walk_if(self, st: ast.If, ctx: Ctx) -> None:
        checked = self._allowlisted(st.test)
        safe_pos, safe_neg = _redirect_guard(st.test)
        mod_a = self.mod_assigned.get(self.sf.rel, {}) if self.sf else {}
        true_exits = _block_stops_fallthrough(st.body)
        false_exits = _block_stops_fallthrough(st.orelse)
        true_ctx = ctx.clone()
        false_ctx = ctx.clone()
        for gname in safe_pos:
            true_ctx.sanitized.setdefault(gname, set()).add("redirect")
        if checked and not isinstance(st.test.ops[0], ast.NotIn):  # type: ignore[attr-defined]
            for cname in checked:
                true_ctx.env.pop(cname, None)
        self.walk_block(st.body, true_ctx)
        if checked and isinstance(st.test.ops[0], ast.NotIn) and true_exits:  # type: ignore[attr-defined]
            for cname in checked:
                false_ctx.env.pop(cname, None)
        for gname in safe_neg:
            if true_exits:
                false_ctx.sanitized.setdefault(gname, set()).add("redirect")
            elif _rebinds(st.body, gname):
                false_ctx.sanitized.setdefault(gname, set()).add("redirect")
                if gname in true_ctx.env and not _rebinds_from_request(st.body, gname):
                    true_ctx.sanitized.setdefault(gname, set()).add("redirect")
        if true_exits:
            for pname in _path_guarded(st.test, ctx.assigned, mod_a):
                false_ctx.sanitized.setdefault(pname, set()).add("path")
            for sname in _shell_guarded(st.test, ctx.assigned, mod_a):
                false_ctx.sanitized.setdefault(sname, set()).add("shell")
        self.walk_block(st.orelse, false_ctx)
        _merge_branch_ctxs(ctx, [(true_ctx, true_exits), (false_ctx, false_exits)])

    def _walk_match(self, st: ast.AST, ctx: Ctx) -> None:
        cases = getattr(st, "cases", ())
        branches: List[Tuple[Ctx, bool]] = []
        exhaustive = False
        for case in cases:
            if _is_wildcard_case(case):
                exhaustive = True
            case_ctx = ctx.clone()
            self.walk_block(case.body, case_ctx)
            branches.append((case_ctx, _block_stops_fallthrough(case.body)))
        if not exhaustive:
            branches.append((ctx.clone(), False))
        _merge_branch_ctxs(ctx, branches)

    # -------------------------------------------------------------- sinks
    def _emit_finding(self, rule: str, node: ast.AST, msg: str, sev: str = "",
                      reachable: str = "unknown", evidence: Optional[dict] = None) -> None:
        line = getattr(node, "lineno", 1)
        key = (self.sf.rel, line, rule) + (("via",) if self.via else ())
        if key in self.reported:
            return
        self.reported.add(key)
        self.emit(Finding(rule, self.sf.rel, line, msg, sev, self.sf.line(line).strip(),
                          reachable=reachable, evidence=evidence))

    def _evidence(self, kind: str, t: Taint, rule: str, node: ast.AST) -> dict:
        """The common evidence shape (model.make_evidence) for a taint of `kind` reaching `node`."""
        hops = list(self.flow_hops) if self.flow_hops else ([self.via] if self.via else [])
        flow = tuple((h.rsplit(":", 1)[0], int(h.rsplit(":", 1)[1]), "call") for h in hops if h.rsplit(":", 1)[-1].isdigit())
        src_file = flow[0][0] if flow else self.sf.rel
        src_sf = self.p.get(src_file)
        expr = src_sf.line(t[kind]).strip()[:120] if src_sf is not None and t[kind] else ""
        call = ast.unparse(node.func)[:80] if isinstance(node, ast.Call) else ""
        ctx = self.cur_ctx
        steps = _join_steps(self.flow_steps, self._steps_of(node, ctx) if ctx is not None else ())
        return make_evidence(kind, rule, self.sf.rel, getattr(node, "lineno", 1), call, source_file=src_file,
                             source_line=t[kind], source_expr=expr, flow=flow, steps=steps)

    @staticmethod
    def _steps_of(node: ast.AST, ctx: Ctx) -> Tuple[Step, ...]:
        """The propagation steps of the tainted names `node` reads, in the order they happened."""
        return _join_steps(*(ctx.steps[n.id] for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in ctx.steps))

    def sink(self, node: ast.AST, t: Taint, rule: str, what: str, user_sev: str, crit: bool) -> bool:
        via = f" (passed in through the call at {self.via})" if self.via else ""
        if "tool" in t:
            self._emit_finding("LLM005", node, f"An agent tool passes a model-chosen argument to {what}{via}.",
                               "critical" if crit else "high", reachable="model", evidence=self._evidence("tool", t, rule, node))
        elif "llm" in t:
            src = f"from the call on line {t['llm']}" if not via else "from a model call"
            self._emit_finding("LLM002", node, f"Model output ({src}) flows into {what}{via}.",
                               "critical" if crit else "high", reachable="model", evidence=self._evidence("llm", t, rule, node))
        elif "user" in t:
            self._emit_finding(rule, node, f"Request data flows into {what}{via}.",
                               user_sev, reachable="external", evidence=self._evidence("user", t, rule, node))
        else:
            return False
        return True

    @staticmethod
    def _is_path_expr(recv: ast.AST, resolved: ast.AST) -> bool:
        """True when `recv` / `resolved` is a pathlib.Path construction, Path / join, or path-named variable."""
        if isinstance(resolved, ast.Call) and last_name(resolved.func) in (
                "Path", "PurePath", "PurePosixPath", "PureWindowsPath", "joinpath", "resolve", "absolute", "expanduser"):
            return True
        if isinstance(resolved, ast.BinOp) and isinstance(resolved.op, ast.Div):
            left = resolved.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Div):
                left = left.left
            if isinstance(left, ast.Call) and last_name(left.func) in ("Path", "PurePath", "PurePosixPath", "PureWindowsPath"):
                return True
            if isinstance(left, ast.Attribute) and re.search(r"(?i)(?:root|dir|path|folder|base)$", left.attr):
                return True
            if isinstance(left, ast.Name) and (bool(PATH_VAR_NAME.match(left.id)) or re.search(r"(?i)(?:root|dir|path|folder|base)$", left.id)):
                return True
        return isinstance(recv, ast.Name) and bool(PATH_VAR_NAME.match(recv.id))

    def _unconfined_root(self, call: ast.Call, roots: List[ast.expr], t: Taint, ctx: Ctx) -> None:
        """safe_path(p, root) with a model-chosen root: reported where that root comes in, which is what to fix."""
        t = {k: v for k, v in t.items() if k in ("tool", "llm")}
        names = [r.id for r in roots if isinstance(r, ast.Name)]
        line = ctx.origin.get(names[0], call.lineno) if names else call.lineno
        anchor = ast.Pass(lineno=line, col_offset=0)
        self.sink(anchor, t, "BE006", f"the root of the confinement helper `{last_name(call.func)}` (line {call.lineno}), "
                  "so the path it confines can be anywhere", "high", False)

    def _check_mongo_json_loads(self, st: ast.Assign, t: Taint, ctx: Ctx) -> None:
        """Detect `query = json.loads(...)` in MongoDB code without `$`-operator stripping/type validation."""
        if not (isinstance(st.value, ast.Call) and dotted(st.value.func) == "json.loads" and st.value.args):
            return
        names = [tg.id for tg in st.targets if isinstance(tg, ast.Name)]
        if not any(MONGO_QUERY_NAME.match(n) for n in names):
            return
        file_txt = self.sf.text or ""
        if not ("mongodb" in self.sf.rel.lower() or any(m in file_txt for m in MONGO_MARKERS) or MONGO_OP_RE.search(file_txt)):
            return
        if re.search(r"""startswith\s*\(\s*['"]\$['"]\s*\)""", file_txt):
            return
        if t:
            self.sink(st, t, "BE010", "a MongoDB filter parsed with json.loads()", "high", False)
            return
        arg_txt = ast.unparse(st.value.args[0])
        if re.search(r"(?i)\b(?:params|args|query|query_params|request)\b", arg_txt):
            self.add("BE010", st, "Request/query parameter parsed with json.loads() directly into a MongoDB filter without rejecting `$` operators.", "medium")

    def _literal_loop_name(self, node: ast.AST, call: ast.AST) -> bool:
        """The name is the variable of a `for x in ['a', 'b']:` loop over string literals just above the call."""
        above = "\n".join(self.sf.lines[max(0, getattr(call, "lineno", 1) - 8):getattr(call, "lineno", 1)])
        above = re.split(r"(?m)^\s*(?:async\s+)?def\s", above)[-1]  # not a loop in the function before this one
        lit = r"['\"][\w.-]{1,60}['\"]\s*,?\s*"
        item = r"(?:%s|[\[(]\s*(?:%s){1,10}[\])]\s*,?\s*)" % (lit, lit)  # for tab, col in (("a", "b"), ("c", "d")):
        return isinstance(node, ast.Name) and bool(re.search(
            r"\bfor\s+(?:\w+\s*,\s*)*%s(?:\s*,\s*\w+)*\s+in\s+[\[(]\s*%s{1,60}[\])]\s*:" % (re.escape(node.id), item), above))

    def _literal_list_join(self, node: ast.AST, call: ast.AST) -> bool:
        """`", ".join(sets)` where every `sets.append(...)` in the function adds a string literal ("status = ?")."""
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
                and isinstance(node.func.value, ast.Constant) and len(node.args) == 1 and isinstance(node.args[0], ast.Name)):
            return False
        name = re.escape(node.args[0].id)
        above = "\n".join(self.sf.lines[max(0, getattr(call, "lineno", 1) - 40):getattr(call, "lineno", 1)])
        above = re.split(r"(?m)^\s*(?:async\s+)?def\s", above)[-1]
        adds = re.findall(r"\b%s\s*(?:\.\s*(?:append|extend|insert)\s*\(|\+=|\[)" % name, above)
        literal = re.findall(r"\b%s\s*\.\s*append\s*\(\s*(['\"])[^'\"\n{}%%]*\1\s*\)" % name, above)
        # updates.append(f"{key} = ${n}") where key passed `if key in allowed_fields` and n is a counter
        fstr = [m for m in re.finditer(r"\b%s\s*\.\s*append\s*\(\s*f(['\"])([^'\"\n]*)\1\s*\)" % name, above)
                if all(_allowlisted(v, above) or _int_counter(v, above) for v in re.findall(r"\{(\w+)\}", m.group(2)))]
        return bool(adds) and len(adds) == len(literal) + len(fstr)

    def _int_counter_node(self, node: ast.AST, call: ast.AST) -> bool:
        above = "\n".join(self.sf.lines[max(0, getattr(call, "lineno", 1) - 40):getattr(call, "lineno", 1)])
        return isinstance(node, ast.Name) and _int_counter(node.id, re.split(r"(?m)^\s*(?:async\s+)?def\s", above)[-1])

    def _fixed_host(self, target: ast.AST) -> bool:
        """The URL starts with a literal scheme and host, so request data only reaches its path or query string."""
        if isinstance(target, ast.JoinedStr):
            first = target.values[0] if target.values else None
        elif isinstance(target, ast.Call) and isinstance(target.func, ast.Attribute) and target.func.attr == "format":
            first = target.func.value
        elif isinstance(target, ast.BinOp) and isinstance(target.op, (ast.Add, ast.Mod)):
            first = target.left
            while isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
                first = first.left
        else:
            return False
        if isinstance(first, ast.FormattedValue) and isinstance(first.value, ast.Name):  # f"{API_BASE}{path}"
            prefix = self.consts.get(self.sf.rel, {}).get(first.value.id)
            if prefix is None:
                mod_node = self.mod_assigned.get(self.sf.rel, {}).get(first.value.id)
                if isinstance(mod_node, ast.Call) and dotted(mod_node.func) in ("os.getenv", "os.environ.get", "getenv"):
                    dflt = next((k.value for k in mod_node.keywords if k.arg == "default"), mod_node.args[1] if len(mod_node.args) > 1 else None)
                    prefix = const_str(dflt)
            return prefix is not None and bool(re.match(r"https?://[^/{%]+(?:/|$)", prefix))
        return isinstance(first, ast.Constant) and isinstance(first.value, str) and bool(FIXED_HOST.match(first.value))

    def _own_functions(self) -> Set[str]:
        """Names of functions defined in the current file, computed once per file."""
        names = self.sf.cache.get("own_functions")
        if names is None:
            names = self.sf.cache["own_functions"] = set(re.findall(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)", self.sf.text or ""))
        return names

    def resolve(self, node: ast.AST, ctx: Ctx) -> ast.AST:
        if isinstance(node, ast.Name) and node.id in ctx.assigned:
            return ctx.assigned[node.id]
        return node

    def _canonical(self, func: ast.AST, ctx: Ctx) -> str:
        """The dotted name a call really reaches: `sp.run` after `import subprocess as sp`, `system` after
        `from os import system`, `run` after `run = subprocess.run`."""
        if isinstance(func, ast.Name):
            bound = ctx.assigned.get(func.id) or self.mod_assigned.get(self.sf.rel, {}).get(func.id)
            if isinstance(bound, (ast.Name, ast.Attribute)):
                func = bound
        d = dotted(func)
        head, _, rest = d.partition(".")
        imp = self.imports.get(self.sf.rel, {}).get(head)
        if imp is None or imp[2]:
            return d
        full = f"{imp[0]}.{imp[1]}" if imp[1] else imp[0]
        return f"{full}.{rest}" if rest else full

    def _trusted_code(self, node: ast.AST, ctx: Ctx) -> bool:
        """Code the program supplies itself: a source file it opened (a config or startup file), or a module it
        built with the ast module and compiled (generated routing code)."""
        n = self.resolve(node, ctx)
        if isinstance(n, ast.Name):  # def runcode(self, code: CodeType): already compiled, the compile() site decides
            return bool(re.search(rf"\b{n.id}\s*:\s*(?:types\.)?CodeType\b", self.sf.text or ""))
        if not isinstance(n, ast.Call):
            return False
        fn = last_name(n.func)
        if fn == "compile" and n.args:
            return self._trusted_code(n.args[0], ctx)
        return fn in ("read", "read_text", "read_bytes", "fix_missing_locations") or dotted(n.func).startswith("ast.")

    def _own_store_read(self, node: ast.AST, ctx: Ctx) -> bool:
        """A value read back from the app's own Redis or cache, which only the app writes."""
        n = self.resolve(node, ctx)
        return isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)             and n.func.attr in ("get", "hget", "hgetall", "mget", "lindex", "lpop", "rpop", "lrange", "getdel")             and bool(re.search(r"(?i)redis|cache", dotted(n.func.value)))

    def _is_shell_safe_expr(self, node: ast.AST, ctx: Ctx) -> bool:
        """True when every variable in `node` was sanitized for `shell` or produced by a universal/shell sanitizer."""
        names = [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]
        if not names:
            return False
        for nm in names:
            if "shell" in ctx.sanitized.get(nm, ()):
                continue
            rhs = ctx.assigned.get(nm)
            if isinstance(rhs, ast.Call):
                ctxs, _ = self._call_sanitizer_contexts(rhs)
                if "*" in ctxs or "shell" in ctxs:
                    continue
            return False
        return True

    def _developer_command(self, ctx: Ctx, arg0: Optional[ast.AST] = None) -> bool:
        """Code the developer runs (a script, migration, management or CLI command) or settings-derived command:
        its own options and settings build the command, so a shell string without request data is not reported."""
        if self.sf.is_one_off or ctx.cli:
            return True
        if arg0 is not None:
            resolved = self.resolve(arg0, ctx)
            txt = ast.unparse(resolved)
            if re.search(r"\b(?:settings|config|current_app\.config)\s*(?:\.|\[)", txt) and not re.search(r"\brequest\b", txt):
                return True
        return False

    def _check_call_queries(self, call: ast.Call, ctx: Ctx, name: str, kws: Dict[str, ast.AST],
                            arg0: Optional[ast.AST], is_attr: bool) -> None:
        # Cypher / KQL queries (BE022)
        if is_attr and name in ("run", "execute_query", "query", "ro_query"):
            qnode = kws.get("query") or arg0
            if qnode is not None:
                qsrc = self.resolve(qnode, ctx)
                if is_formatted(qsrc) and CYPHER_KW.search(string_parts(qsrc)) \
                        and not all(fragment_safe(p, ctx.assigned) or self._checked_ident(p) for p in interpolated(qsrc)):
                    tc = self.taint(qnode, ctx, sink="sql")
                    if tc:
                        self.sink(call, tc, "BE022", "a Cypher query", "high", True)
                    elif not self.sf.is_one_off and not _cypher_structure_only(qsrc, call, qnode, ctx.assigned, self.sf.text or ""):
                        self.add("BE022", call, "Cypher query built with string formatting; use `$param` parameters.", "medium")
        if is_attr and name in ("execute", "execute_query", "execute_mgmt", "execute_streaming_query"):
            if "kusto" in (self.sf.text or "").lower():
                q_cands = [kws.get("query"), call.args[1] if len(call.args) > 1 else None, arg0]
                for qc in q_cands:
                    if qc is None:
                        continue
                    qsrc = self.resolve(qc, ctx)
                    tkq = self.taint(qc, ctx, sink="sql")
                    if is_formatted(qsrc) and KQL_KW.search(string_parts(qsrc)):
                        if tkq:
                            self.sink(call, tkq, "BE022", "a KQL query", "high", True)
                        elif not self.sf.is_one_off and not re.search(r"(?i)\bdeclare\s+query_parameters\b", string_parts(qsrc)):
                            self.add("BE022", call, "KQL query built with string formatting; use query parameters.", "medium")
                        break
                    if ctx.kind == "tool" and "tool" in tkq and const_str(qsrc) is None:
                        self.sink(call, tkq, "BE022", "a KQL query", "high", True)
                        break
        # MongoDB / NoSQL filters (BE010)
        if is_attr and name in MONGO_METHODS and arg0 is not None and any(m in (self.sf.text or "") for m in MONGO_MARKERS):
            msrc = self.resolve(arg0, ctx)
            where_hit = False
            if isinstance(msrc, ast.Dict):
                for k, v in zip(msrc.keys, msrc.values, strict=True):
                    if const_str(k) == "$where":
                        tv = self.taint(v, ctx, sink="")
                        if tv or is_formatted(self.resolve(v, ctx)):
                            t_hit = tv or {"user": call.lineno}
                            self.sink(call, {"user": t_hit.get("user", call.lineno)} if "user" in t_hit else t_hit,
                                      "BE010", "a MongoDB $where JavaScript expression", "high", True)
                            where_hit = True
                            break
                    elif k is not None:
                        tk = self.taint(k, ctx, sink="nosql")
                        if "user" in tk:
                            self.sink(call, {"user": tk["user"]}, "BE010", "a MongoDB query filter key from request data", "high", False)
                            where_hit = True
                            break
            if not where_hit:
                t_mongo = self.taint(arg0, ctx, sink="nosql")
                if "user" in t_mongo and not _safe_mongo_filter(msrc):
                    self.sink(call, {"user": t_mongo["user"]}, "BE010", "a MongoDB query filter without type checks", "high", False)
        # vector-store metadata filter chosen by the model
        if is_attr and name in VECTOR_METHODS:
            for vkw in call.keywords:
                if vkw.arg in VECTOR_FILTER_KWS:
                    t_vec = {key: v for key, v in self.taint(vkw.value, ctx).items() if key in ("tool", "llm")}
                    if t_vec and self.sink(call, t_vec, "LLM005", "a vector-store metadata filter", "high", False):
                        break

    def _check_call_sql(self, call: ast.Call, ctx: Ctx, d: str, name: str, kws: Dict[str, ast.AST],
                        arg0: Optional[ast.AST], is_attr: bool) -> None:
        recv = call.func.value if isinstance(call.func, ast.Attribute) else None
        db_call = recv is not None and (name in RAW_SQL_METHODS or (name in DB_ONLY_METHODS and bool(DB_RECEIVER.search(last_name(recv)))
                                                                    and not LLM_RECEIVER.search(dotted(recv))))
        if is_attr and name in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") or db_call \
                or self._is_sql_text_call(d):
            if arg0 is not None and not (is_attr and NON_DB_RECEIVER.search(dotted(call.func.value))):  # type: ignore[attr-defined]
                src = self.resolve(arg0, ctx)
                t_sql = self.taint(arg0, ctx, sink="sql")
                formatted = is_formatted(src) and re.search(r"(?i)\b(select|insert|update|delete|drop|create|alter|where)\b", string_parts(src))
                if formatted and all(fragment_safe(p, ctx.assigned) or self._checked_ident(p) for p in interpolated(src)):
                    pass
                elif db_call and isinstance(arg0, ast.Name) and _screened(next((t for f, t in self.trees if f.rel == self.sf.rel), None),
                                                                        call.lineno, arg0.id):
                    pass
                elif t_sql and (formatted or ctx.kind == "tool" or not isinstance(src, (ast.Constant, ast.JoinedStr, ast.BinOp))) \
                        and not (isinstance(src, ast.Call) and last_name(src.func) in ORM_BUILDERS):
                    self.sink(call, t_sql, "BE001", "a SQL query", "high", True)
                elif formatted and all(self._literal_loop_name(p, call) or self._literal_list_join(p, call)
                                       or fragment_safe(p, ctx.assigned) or self._int_counter_node(p, call)
                                       for p in interpolated(src)):
                    pass
                elif formatted and not self.sf.is_one_off and not db_call:
                    self.add("BE001", call, "SQL query built with string formatting; use parameters even for values you think are safe.", "medium")
        if (is_attr and name == "extra") or (name == "RawSQL" and arg0 is not None):
            q_nodes: List[Optional[ast.AST]] = [arg0] if name == "RawSQL" else [kws.get(k) for k in ("where", "select", "tables", "order_by")]
            for q_node in q_nodes:
                if q_node is None:
                    continue
                q_src = self.resolve(q_node, ctx)
                parts: List[Optional[ast.AST]] = list(q_src.elts if isinstance(q_src, (ast.List, ast.Tuple))
                                                      else q_src.values if isinstance(q_src, ast.Dict) else [q_src]  # type: ignore[list-item,unused-ignore]
                                                      )
                if any(is_formatted(self.resolve(x, ctx)) for x in parts if x is not None):
                    t_x = self.taint(q_node, ctx, sink="sql")
                    if t_x:
                        self.sink(call, t_x, "BE001", "SQL in a Django extra() / RawSQL() clause", "high", True)
                        break

    def _check_call_shell_and_code(self, call: ast.Call, ctx: Ctx, cd: str, name: str,
                                   kws: Dict[str, ast.AST], arg0: Optional[ast.AST]) -> bool:
        if cd in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput") or cd.endswith("create_subprocess_shell"):
            if arg0 is not None and const_str(arg0) is None:
                t_sh = self.taint(arg0, ctx, sink="shell")
                if not self.sink(call, t_sh, "BE002", "a shell command", "critical", True):
                    if not (self.taint(arg0, ctx, sink="") and not t_sh) and not self._is_shell_safe_expr(arg0, ctx) and not self._developer_command(ctx, arg0):
                        self.add("BE002", call, "Shell command built from a variable; if any part comes from users or a model this is command injection.", "medium")
        elif (cd.startswith("subprocess.") and cd.rsplit(".", 1)[-1] in ("run", "call", "check_call", "check_output", "Popen")) or cd.endswith("create_subprocess_exec"):
            shell = kws.get("shell")
            shell_on = isinstance(shell, ast.Constant) and shell.value is True
            argv = ast.List(elts=list(call.args), ctx=ast.Load()) if cd.endswith("create_subprocess_exec") else (self.resolve(arg0, ctx) if arg0 is not None else None)
            if arg0 is not None:
                t_sh = self.taint(arg0, ctx, sink="shell")
                if shell_on and const_str(arg0) is None:
                    if not self.sink(call, t_sh, "BE002", "a shell command", "critical", True):
                        if not (self.taint(arg0, ctx, sink="") and not t_sh) and not self._is_shell_safe_expr(arg0, ctx) and not self._developer_command(ctx, arg0):
                            self.add("BE002", call, "subprocess with shell=True and a dynamic command.", "medium")
                elif isinstance(argv, (ast.List, ast.Tuple)) and argv.elts:
                    script = _shell_c_script(argv.elts)
                    program = self.taint(argv.elts[0], ctx, sink="")
                    if script is not None:
                        self.sink(call, self.taint(script, ctx, sink="shell"), "BE002", "a shell command (sh -c)", "critical", True)
                    elif program:
                        self.sink(call, program, "BE002", "the program a subprocess runs", "high", True)
                    else:
                        self.check_model_argument(call, argv.elts, ctx)
                elif t_sh:
                    self.sink(call, t_sh, "BE002", "a subprocess command", "high", True)
        dispatch = self.resolve(call.func, ctx) if isinstance(call.func, ast.Name) else call.func
        if isinstance(dispatch, ast.Call) and isinstance(dispatch.func, ast.Name) and dispatch.func.id == "getattr" and len(dispatch.args) >= 2:
            if (t_disp := self.taint(dispatch.args[1], ctx, sink="code")):
                self.sink(call, t_disp, "BE003", "getattr() dynamic call dispatch", "critical", True)
        elif isinstance(dispatch, ast.Subscript) and isinstance(dispatch.value, ast.Call) \
                and isinstance(dispatch.value.func, ast.Name) and dispatch.value.func.id in ("globals", "locals", "vars"):
            if (t_disp := self.taint(dispatch.slice, ctx, sink="code")):
                self.sink(call, t_disp, "BE003", f"{dispatch.value.func.id}() dynamic call dispatch", "critical", True)
        code_fn = cd.removeprefix("builtins.")
        if code_fn in ("eval", "exec", "compile") and arg0 is not None and const_str(arg0) is None \
                and not (isinstance(call.func, ast.Name) and name in self._own_functions()):
            t_code = self.taint(arg0, ctx, sink="code")
            if not self.sink(call, t_code, "BE003", f"{code_fn}()", "critical", True) and not self._trusted_code(arg0, ctx):
                self.add("BE003", call, f"{code_fn}() on a dynamic string.", "medium")
            return True
        if name in ("sympify", "parse_expr") and arg0 is not None:
            if (t_code := self.taint(arg0, ctx, sink="code")):
                self.sink(call, t_code, "BE003", f"{name}() (it evaluates the string)", "critical", True)
            return True
        return False

    def _check_call_files_and_http(self, call: ast.Call, ctx: Ctx, d: str, cd: str, name: str,
                                   kws: Dict[str, ast.AST], arg0: Optional[ast.AST], is_attr: bool) -> bool:
        if (isinstance(call.func, ast.Name) and name == "open") or d in (
                "os.remove", "os.unlink", "shutil.rmtree", "os.rmdir", "os.makedirs", "os.mkdir",
                "io.open", "codecs.open", "aiofiles.open") or name in ("send_file", "FileResponse", "send_from_directory"):
            if arg0 is not None:
                self.sink(call, self.taint(arg0, ctx, sink="path"), "BE006", "a file system path", "high", False)
            return True
        if d in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace"):
            for pa in call.args[:2]:
                if self.sink(call, self.taint(pa, ctx, sink="path"), "BE006", "a file system path", "high", False):
                    break
            return True
        if is_attr and isinstance(call.func, ast.Attribute) and name in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "open", "rename"):
            recv = call.func.value
            path_sink = "path_rw" if name in ("read_text", "read_bytes", "write_text", "write_bytes", "open") else "path"
            t_recv = self.taint(recv, ctx, sink=path_sink)
            is_path_obj = self._is_path_expr(recv, self.resolve(recv, ctx))
            if t_recv and any(k in t_recv for k in ("tool", "user", "llm")):
                if is_path_obj or name in ("read_text", "read_bytes", "write_text", "write_bytes") or ("tool" in t_recv and name != "open"):
                    self.sink(call, t_recv, "BE006", "a file system path", "high", False)
            elif name == "rename" and is_path_obj and len(call.args) == 1:
                self.sink(call, self.taint(call.args[0], ctx, sink="path"), "BE006", "a file system path", "high", False)
            return True
        if (is_attr and name == "extractall" and "filter" not in kws) or cd == "shutil.unpack_archive":
            src_node = arg0 if cd == "shutil.unpack_archive" else call.func.value  # type: ignore[attr-defined]
            archive = self.resolve(src_node, ctx) if src_node is not None else None
            is_zip = isinstance(archive, ast.Call) and last_name(archive.func) == "ZipFile"
            if src_node is not None and not is_zip and "filter" not in kws:
                self.sink(call, {k: v for k, v in self.taint(src_node, ctx, sink="").items() if k in ("user", "tool")},
                          "BE006", "an archive extracted without a member filter (tar slip)", "high", False)
            return True
        if (root_name(call.func) in (("requests", "httpx", "urllib3", "aiohttp") + tuple(ctx.http_clients))
                and name in ("get", "post", "put", "patch", "delete", "head", "request", "urlopen", "stream")) or d.endswith("urlopen"):
            req_target: Optional[ast.AST] = call.args[1] if name == "request" and len(call.args) > 1 else arg0
            if req_target is None:
                req_target = kws.get("url")
            if req_target is not None:
                tt = self.taint(req_target, ctx, sink="url")
                if tt and not self._fixed_host(self.resolve(req_target, ctx)):
                    self.sink(call, tt, "BE005", "an outbound HTTP request URL", "high", False)
            if isinstance(kw_v := kws.get("verify"), ast.Constant) and kw_v.value is False:
                self.add("BE013", call, "TLS certificate verification disabled (verify=False).")
            self._check_forwarded_auth_headers(call, kws, ctx)
            return True
        return False

    def _check_forwarded_auth_headers(self, call: ast.Call, kws: Dict[str, ast.AST], ctx: Ctx) -> None:
        headers = kws.get("headers")
        if headers is None:
            return
        file_text = self.sf.text or ""
        if re.search(r"\bFastMCP\s*\(|\bmcp\.server\b|\bfrom[ \t]+fastmcp\b|\bimport[ \t]+fastmcp\b", file_text):
            return  # MCP servers are covered by MCP001
        resolved = self.resolve(headers, ctx)
        if not isinstance(resolved, ast.Dict):
            return
        auth_key_re = re.compile(r"(?i)^(?:authorization|proxy-authorization|x-upstream-authorization|x-api-key|api-key|x-auth-token)$")
        for k_node, v_node in zip(resolved.keys, resolved.values, strict=False):
            key_name = const_str(k_node)
            if not key_name or not auth_key_re.match(key_name.strip()):
                continue
            vt = self.taint(v_node, ctx)
            if "user" in vt:
                self._emit_finding(
                    "AUTH033",
                    call,
                    f"Caller-controlled input flows into outbound `{key_name}` header: an untrusted client can supply upstream credentials.",
                    "high",
                    reachable="external",
                    evidence=self._evidence("user", vt, "AUTH033", call),
                )
                return

    def _check_messages_role_taint(self, call: ast.Call, kws: Dict[str, ast.AST], ctx: Ctx) -> None:
        msgs = kws.get("messages")
        if msgs is None:
            return
        resolved = self.resolve(msgs, ctx)
        # Literal list of dicts constructed with server-fixed roles is already checked by check_system_dict
        if isinstance(resolved, ast.List) and all(isinstance(el, ast.Dict) for el in resolved.elts):
            return
        mt = self.taint(msgs, ctx)
        if "user" in mt:
            self._emit_finding(
                "LLM001",
                call,
                "Request-controlled `messages` array is passed to a model call: a client can supply privileged `system` or `developer` roles.",
                "high",
                reachable="external",
                evidence=self._evidence("user", mt, "LLM001", call),
            )

    def _is_safe_redirect_call(self, arg0: ast.AST, ctx: Ctx) -> bool:
        r_target = self.resolve(arg0, ctx)
        while isinstance(r_target, ast.BinOp) and isinstance(r_target.op, ast.Add) and _leading_query_or_fragment(r_target.right):
            r_target = r_target.left
        base = r_target
        has_query_or_safe_suffix = False
        while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Add):
            right_s = const_str(base.right)
            if _leading_query_or_fragment(base.right) or (right_s is not None and not right_s.startswith("//")):
                has_query_or_safe_suffix = True
            base = self.resolve(base.left, ctx)
        if has_query_or_safe_suffix and (
            (isinstance(base, ast.Call) and last_name(base.func) in ("url_for", "reverse", "reverse_lazy", "resolve_url", "url_path_for"))
            or bool(re.fullmatch(r"request\.(?:host_url|url_root)", ast.unparse(base)))
        ):
            r_target = base
        same_site = bool(re.fullmatch(r"request\.(?:url|base_url|url_root|host_url|full_path|path)(?:\.\w+\(.*\)|\[[^\]]*\])?",
                                      ast.unparse(r_target), re.S))
        same_site = same_site or (isinstance(r_target, ast.Call) and last_name(r_target.func) in (
            "url_for", "reverse", "reverse_lazy", "resolve_url", "url_path_for", "first", "get_object_or_404"))
        same_site = same_site or (
            isinstance(r_target, ast.Call) and last_name(r_target.func) == "urljoin" and len(r_target.args) >= 2
            and bool(re.fullmatch(r"request\.(?:host_url|url_root|base_url)", ast.unparse(r_target.args[0])))
            and (s_arg := const_str(r_target.args[1])) is not None
            and s_arg.startswith("/") and not s_arg.startswith("//")
        )
        same_site = same_site or (
            isinstance(r_target, ast.JoinedStr) and bool(r_target.values)
            and isinstance(r_target.values[0], ast.FormattedValue)
            and bool(re.fullmatch(r"request\.(?:host_url|url_root)", ast.unparse(r_target.values[0].value)))
            and (len(r_target.values) == 1 or (isinstance(r_target.values[1], ast.Constant)
                                              and isinstance(r_target.values[1].value, str)
                                              and not r_target.values[1].value.startswith("/")))
        )
        safe_fstring = (
            isinstance(arg0, ast.JoinedStr) and bool(arg0.values)
            and isinstance(arg0.values[0], ast.Constant)
            and isinstance(arg0.values[0].value, str)
            and arg0.values[0].value.startswith("/")
            and not arg0.values[0].value.startswith("//")
            and len(arg0.values[0].value) > 1
        )
        return same_site or safe_fstring

    def _check_call_templates_deser_and_web(self, call: ast.Call, ctx: Ctx, d: str, cd: str, name: str,
                                            kws: Dict[str, ast.AST], arg0: Optional[ast.AST],
                                            t0: Dict[str, int], is_attr: bool) -> None:
        if (name == "render_template_string" or (is_attr and name == "from_string")
                or cd in ("jinja2.Template", "mako.template.Template", "django.template.Template")) and arg0 is not None:
            t_html = self.taint(arg0, ctx, sink="html")
            if not self.sink(call, t_html, "BE007", f"{name}() (the string is compiled as a template)", "high", False) \
                    and name == "render_template_string" and is_formatted(arg0):
                self.add("BE007", call, "Template string built with formatting; user data in it becomes template code.", "medium")
        elif name in ("Markup", "mark_safe", "HTMLResponse") and (arg0 is not None or "content" in kws):
            value = arg0 if arg0 is not None else kws.get("content")
            tt = {} if self._rendered(value, ctx) else self.taint(value, ctx, sink="html")
            if not self.sink(call, tt, "FE001", f"{name}() (raw HTML)", "high", False) and arg0 is not None and is_formatted(arg0):
                self.add("FE001", call, f"{name}() marks a formatted string as safe HTML.", "medium")
        elif name in ("redirect", "RedirectResponse", "HttpResponseRedirect") and arg0 is not None:
            if not self._is_safe_redirect_call(arg0, ctx):
                self.sink(call, self.taint(arg0, ctx, sink="redirect"), "BE008", "a redirect target", "medium", False)
        elif cd in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads", "_pickle.load", "dill.loads", "dill.load",
                    "cloudpickle.loads", "cloudpickle.load", "marshal.loads", "marshal.load", "jsonpickle.decode", "shelve.open", "yaml.unsafe_load"):
            if not self.sink(call, t0, "BE004", cd + "()", "high", True) and cd != "shelve.open" \
                    and not self.sf.is_one_off and not (arg0 is not None and self._own_store_read(arg0, ctx)):
                self.add("BE004", call, f"{cd}() can execute code if the data is ever attacker-controlled.", "medium")
        elif (d in ("json.loads", "json.load") and arg0 is not None and "llm" in t0 and ctx.try_depth == 0
              and not H.JSON_MODE.search("\n".join(self.sf.lines[max(t0["llm"] - 1, 0):call.lineno]))):
            self.add("LLM011", call, f"Model output (line {t0['llm']}) is parsed with {d}() without handling invalid JSON.")
        elif cd == "yaml.load":
            loader = ast.unparse(kws["Loader"]) if "Loader" in kws else (ast.unparse(call.args[1]) if len(call.args) > 1 else "")
            if "Safe" not in loader and "BaseLoader" not in loader:
                self.add("BE004", call, "yaml.load without SafeLoader can construct arbitrary Python objects.", "high" if t0 else "medium")
        elif d.endswith("torch.load") or (d == "load" and root_name(call.func) == "torch"):
            wo = kws.get("weights_only")
            if not (isinstance(wo, ast.Constant) and wo.value is True):
                self.add("LLM008", call, "torch.load without weights_only=True unpickles arbitrary code.", "high" if t0 else "medium")
        elif name == "load_model" and isinstance(kw_sm := kws.get("safe_mode"), ast.Constant) and kw_sm.value is False:
            self.add("LLM008", call, "Keras load_model with safe_mode=False can run code from the model file.")
        elif d.endswith("jwt.decode") or (name == "decode" and root_name(call.func) == "jwt"):
            if _is_unverified_jwt_decode(call, kws, t0, self.sf.text or ""):
                self.add("BE016", call, "JWT decoded without verifying the signature.")
        elif d.startswith("hashlib.") and name in ("md5", "sha1", "sha256", "sha512", "sha224", "sha384", "new") and arg0 is not None:
            arg0_clean = ast.unparse(arg0).replace("surrogatepass", "")
            if re.search(r"(?i)(?:passw(?:ord|d)?|\bpwd\b|\bpass\b|_pass\b|pass_)", arg0_clean):
                self.add("BE014", call, f"Password hashed with {name}; use bcrypt/argon2.")
        elif name == "run" and is_attr and isinstance(kw_dbg := kws.get("debug"), ast.Constant) and kw_dbg.value is True and root_name(call.func) not in ("subprocess", "asyncio", "uvicorn"):
            self.add("BE011", call, "App started with debug=True.")
        elif name == "CORS":
            self.check_cors_flask(call, kws)
        elif name == "add_middleware" and call.args and last_name(call.args[0]) == "CORSMiddleware":
            origins = ast.unparse(kws.get("allow_origins", ast.Constant(""))) + ast.unparse(kws.get("allow_origin_regex", ast.Constant("")))
            creds = isinstance(kw_ac := kws.get("allow_credentials"), ast.Constant) and kw_ac.value is True
            if creds and re.search(r"['\"]\*['\"]|['\"]\.\*['\"]", origins):
                self.add("BE012", call, "CORS allows any origin together with credentials.", "high")

    def _check_call_mass_and_tools(self, call: ast.Call, ctx: Ctx, d: str, name: str,
                                    kws: Dict[str, ast.AST], arg0: Optional[ast.AST], is_attr: bool) -> None:
        if isinstance(kw_trc := kws.get("trust_remote_code"), ast.Constant) and kw_trc.value is True:
            self.add("LLM008", call, "trust_remote_code=True runs Python code from the model repository.")
        for kw in call.keywords:
            if not _skip_mass_kw_unpack(call, kw, ctx):
                tk = self.taint(kw.value, ctx)
                if ("user" in tk or "llm" in tk) and not is_llm_call(call, self.llm_funcs) and (
                        name[:1].isupper() or name in ("create", "update", "insert", "update_or_create", "get_or_create", "filter_by")):
                    self.add("BE009", call, "The whole request body is unpacked into a model write.")
        if name == "setattr" and len(call.args) >= 2 and "user" in self.taint(call.args[1], ctx):
            self.add("BE009", call, "setattr() with a request-controlled attribute name.")
        if name == "update" and is_attr and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Attribute) and call.func.value.attr == "__dict__" and arg0 is not None and self.taint(arg0, ctx):
            self.add("BE009", call, "Object __dict__ updated from request data.")
        if name in ("Tool", "StructuredTool", "DynamicTool", "FunctionTool", "from_function"):
            fn = kws.get("func") or kws.get("coroutine") or next((a for a in call.args if isinstance(a, ast.Lambda)), None)
            if isinstance(fn, ast.Lambda) and id(fn) not in self.tool_lambda_nodes:
                sub = Ctx("tool", {a.arg for a in fn.args.args})
                sub.env = dict(ctx.env)
                for a in fn.args.args:
                    sub.env[a.arg] = {"tool": fn.lineno}
                self.tool_lambda_nodes.update(id(n) for n in ast.walk(fn))
                for n in walk_shallow(fn.body):
                    if isinstance(n, ast.Call):
                        self.check_call(n, sub)
        self.check_llm_call(call, ctx, d, kws)
        self.check_log_secret(call, d)

    def check_call(self, call: ast.Call, ctx: Ctx) -> None:
        self._note_call(call, ctx)
        d = dotted(call.func)
        cd = self._canonical(call.func, ctx)
        name = last_name(call.func)
        kws: Dict[str, ast.AST] = {k.arg: k.value for k in call.keywords if k.arg}
        arg0 = call.args[0] if call.args else None
        t0 = self.taint(arg0, ctx) if arg0 is not None else {}
        is_attr = isinstance(call.func, ast.Attribute)

        self._check_call_queries(call, ctx, name, kws, arg0, is_attr)
        self._check_call_sql(call, ctx, d, name, kws, arg0, is_attr)
        if not self._check_call_shell_and_code(call, ctx, cd, name, kws, arg0):
            if not self._check_call_files_and_http(call, ctx, d, cd, name, kws, arg0, is_attr):
                self._check_call_templates_deser_and_web(call, ctx, d, cd, name, kws, arg0, t0, is_attr)
        self._check_call_mass_and_tools(call, ctx, d, name, kws, arg0, is_attr)

    @staticmethod
    def _allowlisted(test: ast.AST) -> List[str]:
        """Names checked against a fixed collection: `x in ALLOWED` or `x not in ALLOWED`."""
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)) \
                and not isinstance(test.comparators[0], ast.Constant):
            if isinstance(test.left, ast.Name):
                return [test.left.id]
            # `urlparse(url).hostname not in ALLOWED_HOSTS`: the URL's host is allow-listed, so the URL is too
            left = test.left
            if isinstance(left, ast.Attribute) and left.attr in ("hostname", "netloc", "host") and isinstance(left.value, ast.Call) \
                    and last_name(left.value.func) in ("urlparse", "urlsplit", "URL") and left.value.args \
                    and isinstance(left.value.args[0], ast.Name):
                return [left.value.args[0].id]
        return []

    def _rendered(self, node: Optional[ast.AST], ctx: Ctx) -> bool:
        """True when the value comes from a function call (a template render, an email builder) rather than
        straight from the request; such output is that function's responsibility to escape."""
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        if isinstance(node, ast.Name):
            node = ctx.assigned.get(node.id, node)
        return isinstance(node, ast.Call) and last_name(node.func) not in ("str", "format", "join", "get", "json", "get_json")

    def check_cors_flask(self, call: ast.Call, kws: Dict[str, ast.AST]) -> None:
        origins = kws.get("origins") or kws.get("resources")
        creds = isinstance(kw_sc := kws.get("supports_credentials"), ast.Constant) and kw_sc.value is True
        wildcard = origins is None or re.search(r"['\"]\*['\"]", ast.unparse(origins))
        if wildcard and creds:  # without credentials no cookies are sent
            self.add("BE012", call, "Flask-CORS allows any origin together with credentials.", "high")

    def check_llm_call(self, call: ast.Call, ctx: Ctx, d: str, kws: Dict[str, ast.AST]) -> None:
        name = last_name(call.func)
        has_star = any(k.arg is None for k in call.keywords)
        if d.endswith(TOKEN_LIMIT_CALLS) and not has_star and not (TOKEN_KW & set(kws)):
            self.add("LLM003", call, "Model call has no output token limit.")
        elif d.endswith(("generate_content", "generate_content_async", "generate_content_stream")) and not has_star:
            cfg = kws.get("config") or kws.get("generation_config")
            if cfg is None or (isinstance(cfg, (ast.Call, ast.Dict)) and "max_output_tokens" not in ast.unparse(cfg)):
                if not self._model_has_limit(call, ctx):
                    self.add("LLM003", call, "Gemini call has no max_output_tokens.")
        elif isinstance(call.func, ast.Name) and name in LC_CTORS and not has_star and not ({"max_tokens", "max_output_tokens", "max_completion_tokens"} & set(kws)):
            self.add("LLM003", call, f"{name}(...) has no max_tokens.")
        # system prompt built from user input
        for key in ("system", "instructions", "system_instruction", "system_prompt"):
            if key in kws and (is_llm_call(call, self.llm_funcs) or name in ("Agent", "GenerativeModel", "GenerateContentConfig", "create_react_agent", "Assistant")):
                self.check_system_value(kws[key], call, ctx)
        if name == "SystemMessage":
            v = call.args[0] if call.args else kws.get("content")
            if v is not None:
                self.check_system_value(v, call, ctx)
        if isinstance(call.func, ast.Attribute) and name == "from_messages" and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
            for el in call.args[0].elts:
                if isinstance(el, ast.Tuple) and len(el.elts) == 2 and const_str(el.elts[0]) == "system":
                    self.check_system_value(el.elts[1], el, ctx)
        self._check_messages_role_taint(call, kws, ctx)

    def _model_has_limit(self, call: ast.Call, ctx: Ctx) -> bool:
        src = self.sf.text or ""
        return "max_output_tokens" in src

    def check_system_dict(self, node: ast.Dict, ctx: Ctx) -> None:
        kv = {const_str(k): v for k, v in zip(node.keys, node.values, strict=True) if k is not None}
        if const_str(kv.get("role")) == "system" and "content" in kv:
            self.check_system_value(kv["content"], node, ctx)

    def check_system_value(self, value: ast.AST, node: ast.AST, ctx: Ctx) -> None:
        value = self.resolve(value, ctx)
        t = self.taint(value, ctx)
        if not is_formatted(value):
            if "user" in t and not isinstance(value, ast.Constant):
                self.add("LLM001", node, "Request data is used as the system prompt.", "high")
            return
        if "user" in t:
            self.add("LLM001", node, "Request data is interpolated into the system prompt.", "high")
            return
        names = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
        if any(n in ctx.params and H.USERISH_NAME.match(n) for n in names):
            self.add("LLM001", node, "A user-supplied parameter is interpolated into the system prompt.", "medium")

    def check_log_secret(self, call: ast.Call, d: str) -> None:
        if not (d == "print" or re.match(r"(?:logging|logger|log|_logger|LOGGER|self\.logger|app\.logger)\.(?:debug|info|warning|warn|error|exception|critical)$", d)):
            return
        if self.sf.is_one_off and d == "print":
            return  # a helper script that fetches a token prints it on purpose
        for arg in call.args:
            sliced = {id(n.value) for n in ast.walk(arg) if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice)}
            # a secret passed into a one-way function prints its output (a signature, a digest), not the secret
            one_way = {id(s) for n in ast.walk(arg) if isinstance(n, ast.Call)
                       and re.search(r"(?i)(?:^|_)(?:sign|hmac|hash|digest|sha\d|blake|fingerprint|redact|mask)", last_name(n.func) or "")
                       for a in (*n.args, *(k.value for k in n.keywords)) for s in ast.walk(a)}
            # passwd.pw_uid logs the uid, not the password entry
            attr_of = {id(n.value) for n in ast.walk(arg) if isinstance(n, ast.Attribute) and not SECRET_VAR.match(n.attr)}
            # a WebDAV lock token is a lock id ("Lock purged dangling: {token}")
            lock_msg = any(re.search(r"(?i)\blocks?\b", s.value) for s in ast.walk(arg) if isinstance(s, ast.Constant) and isinstance(s.value, str))
            for n in ast.walk(arg):
                if id(n) in one_way or id(n) in attr_of:
                    continue
                if isinstance(n, ast.Name) and SECRET_VAR.match(n.id) and id(n) not in sliced \
                        and not (lock_msg and n.id.lower() in ("token", "lock_token", "locktoken")):
                    self.add("SEC010", call, f"`{n.id}` is written to the logs.")
                    return
                if isinstance(n, ast.Call) and dotted(n.func) in ("os.getenv", "os.environ.get", "getenv") and n.args and re.search(r"KEY|SECRET|TOKEN|PASSWORD|PASS", const_str(n.args[0]) or ""):
                    self.add("SEC010", call, "An environment secret is written to the logs.")
                    return
                if isinstance(n, ast.Subscript) and dotted(n.value) == "os.environ" and re.search(r"KEY|SECRET|TOKEN|PASSWORD|PASS", const_str(n.slice) or ""):
                    self.add("SEC010", call, "An environment secret is written to the logs.")
                    return

    def check_compare(self, node: ast.Compare) -> None:
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return
        sides = [node.left, node.comparators[0]]

        def pw(n: ast.AST) -> bool:
            if isinstance(n, ast.Call):
                return False
            if isinstance(n, ast.Subscript):
                return bool(re.search(r"(?i)passw", const_str(n.slice) or ""))
            return bool(re.search(r"(?i)^(?:password|passwd|pwd)$|password$", last_name(n)))

        same_source = root_name(sides[0]) and root_name(sides[0]) == root_name(sides[1])
        if all(pw(s) for s in sides) and not same_source and not any(
                re.search(r"(?i)hash|digest|confirm|repeat|again|new_?pass|old_?pass", ast.unparse(s)) for s in sides):
            self.add("BE014", node, "Password compared in plaintext; passwords appear to be stored unhashed.")

    def check_assign_random(self, st: ast.Assign) -> None:
        names = " ".join(ast.unparse(t) for t in st.targets)
        if not SECRETISH.search(names):
            return
        for n in ast.walk(st.value):
            if isinstance(n, ast.Call) and dotted(n.func).startswith("random.") and "SystemRandom" not in ast.unparse(n.func) \
                    and last_name(n.func) in ("choice", "choices", "randint", "random", "randrange", "sample", "getrandbits"):
                self.add("BE015", st, "random module used to generate a secret value; use the secrets module.")
                return

    def check_error_leak(self, st: ast.Return, ctx: Ctx) -> None:
        for n in ast.walk(st.value):  # type: ignore[arg-type]
            if isinstance(n, ast.Call) and (dotted(n.func) in ("traceback.format_exc", "traceback.format_exception") or (
                    last_name(n.func) in ("str", "repr") and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in ctx.except_names)):
                self.add("BE017", st, "Exception details are returned to the client.")
                return

    # --------------------------------------------------------- structural
    _AUTH_STATUS_NAMES = frozenset({
        "is_authenticated", "is_anonymous", "is_active", "is_staff", "is_superuser", "require_authentication",
    })

    def check_stub(self, fn: ast.AST) -> None:
        name = getattr(fn, "name", "")
        if not STUB_NAME.match(name) or name.lower() in self._AUTH_STATUS_NAMES:
            return
        if _ALLOW_ALL_CLASS.match(self.method_owner.get(id(fn), "")):
            return
        for dec in getattr(fn, "decorator_list", ()):
            if last_name(dec.func if isinstance(dec, ast.Call) else dec) in ("property", "cached_property"):
                return
        args = getattr(fn, "args", None)
        if args is not None:
            non_self = [a for a in (*args.posonlyargs, *args.args, *args.kwonlyargs) if a.arg not in ("self", "cls")]
            if not non_self and args.vararg is None and args.kwarg is None:
                return
        body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) and not isinstance(s, ast.Pass)]  # type: ignore[attr-defined]
        if len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Constant) and body[0].value.value is True:
            self.add("AUTH008", fn, f"`{name}()` always returns True.")

    def check_except(self, h: ast.ExceptHandler, owner: Optional[ast.AST] = None) -> None:
        if not all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in h.body):
            return
        last = owner.body[-1] if owner is not None and owner.body else None  # type: ignore[attr-defined]
        if last is not None and (
                (isinstance(last, ast.Raise) and last.exc is not None and "AssertionError" in ast.unparse(last.exc))
                or (isinstance(last, ast.Assert) and isinstance(last.test, ast.Constant) and not last.test.value)
                or (isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and last_name(last.value.func) == "fail")):
            return  # "this must raise" check: the exception is the expected outcome, not a swallowed error
        typ = ast.unparse(h.type) if h.type is not None else ""
        # from the line after `except ...:` (a comment may sit above `pass`) to the end of the handler
        block = "\n".join(self.sf.lines[h.lineno:getattr(h, "end_lineno", h.lineno)])
        if "#" in block:
            return  # an explanatory comment means ignoring the error is deliberate
        if typ and not re.search(r"\b(?:Base)?Exception\b", typ):
            return  # naming a specific exception (KeyError, OSError) means this failure was expected
        self.add("QA003", h, f"`except {typ or ''}` silently ignores the error.".replace("except :", "except:"))

    def check_model_argument(self, call: ast.Call, argv: list, ctx) -> None:
        """LLM019: model output as an argument (not the program) of a subprocess run without a shell."""
        prog = const_str(argv[0]) or "the program"
        for e in argv[1:]:
            if isinstance(e, ast.Constant) and e.value == "--":
                return  # everything after `--` is an operand, never an option
            te = self.taint(e, ctx, sink="shell")
            if te and "llm" in te and "tool" not in te:
                self._emit_finding("LLM019", call, f"Model output (from the call on line {te['llm']}) is passed as an argument to "
                                   f"`{prog}`; a value such as `--upload-pack=...` becomes an option.", "high",
                                   reachable="model", evidence=self._evidence("llm", te, "LLM019", call))
                return

    @staticmethod
    def _is_interactive_loop(node: ast.While) -> bool:
        prompt_calls = {"input", "Prompt.ask", "click.prompt", "typer.prompt", "getpass.getpass", "stdin.readline"}
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                cal = dotted(n.func)
                if cal in prompt_calls or cal.endswith((".Prompt.ask", ".stdin.readline")):
                    return True
        return False

    @staticmethod
    def _env_guarded_assigns(tree: ast.Module) -> Set[int]:
        guarded: Set[int] = set()
        for node in walk(tree):
            if isinstance(node, ast.If):
                test_src = ast.unparse(node.test)
                if "os.environ" in test_src or "os.getenv" in test_src:
                    for sub in node.body:
                        for inner in ast.walk(sub):
                            if isinstance(inner, ast.Assign):
                                guarded.add(id(inner))
        return guarded

    def check_loop(self, node: ast.While) -> None:
        forever = isinstance(node.test, ast.Constant) and node.test.value is True
        if not forever and not AGENT_LOOP_TEST.search(ast.unparse(node.test)):
            return
        if forever and self._is_interactive_loop(node):
            return
        calls = any(isinstance(n, ast.Call) and is_llm_call(n, self.llm_funcs) for n in ast.walk(node))
        if not calls:
            return
        for n in ast.walk(node):
            if isinstance(n, ast.Compare):
                names = [x.id for x in ast.walk(n) if isinstance(x, ast.Name)] + [x.attr for x in ast.walk(n) if isinstance(x, ast.Attribute)]
                if any(BOUND_NAME.search(x) and not AGENT_LOOP_TEST.search(x) for x in names):
                    return
        if forever:
            self.add("LLM009", node, "while True loop calls a model with no step or budget limit.")
        else:
            self.add("LLM020", node, "Agent loop calls the model until it stops asking for tools, with no step limit.")

    @staticmethod
    def _is_debug_assign(node: ast.Assign, tgt: str, val: ast.AST, env_guarded: Set[int]) -> bool:
        return (
            id(node) not in env_guarded
            and bool(re.search(r"(?:^|\.)(?:debug|DEBUG)$|\[['\"]DEBUG['\"]\]", tgt))
            and isinstance(val, ast.Constant)
            and val.value is True
        )

    def check_module_text(self, tree: ast.Module) -> None:
        sf = self.sf
        env_guarded = self._env_guarded_assigns(tree)
        for node in walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for d in node.decorator_list:
                    if last_name(d.func if isinstance(d, ast.Call) else d) in ("csrf_exempt",) or dotted(d).endswith("csrf.exempt"):
                        seg = source_segment(sf.text or "", node) or ""
                        if "webhook" in getattr(node, "name", "").lower() and H.WEBHOOK_VERIFY.search(seg):
                            continue  # a webhook that verifies its sender's signature cannot carry a CSRF token
                        self.add("AUTH009", d, "CSRF protection disabled for this view.")
            if isinstance(node, ast.Assign):
                tgt = " ".join(ast.unparse(t) for t in node.targets)
                val = node.value
                if re.search(r"(?:^|\.|\[['\"])WTF_CSRF_ENABLED", tgt) and isinstance(val, ast.Constant) and val.value is False:
                    self.add("AUTH009", node, "Flask-WTF CSRF protection disabled.")
                if self._is_debug_assign(node, tgt, val, env_guarded):
                    if re.search(r"(?:^|/)settings(?:/(?!dev|local|test)[^/]*)?\.py$|(?:^|/)(?:app|main|config|wsgi|server)\.py$", sf.rel) \
                            and not production_overrides(self.p, sf.rel, "DEBUG"):
                        self.add("BE011", node, "DEBUG is hard-coded to True.")
                if tgt == "ALLOWED_HOSTS" and "'*'" in ast.unparse(val).replace('"', "'") and not production_overrides(self.p, sf.rel, tgt):
                    self.add("CFG006", node, "ALLOWED_HOSTS accepts any host.")
            elif isinstance(node, ast.Call):
                fn_d = dotted(node.func)
                if fn_d in ("re.compile", "re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer", "re.sub", "re.split") and node.args:
                    pat = const_str(node.args[0])
                    if pat and H.has_nested_quantifier(pat):
                        self.add("BE023", node, f"`{fn_d}()` compiles a regex with nested quantifiers (ReDoS risk).")
