"""`vibeaudit fix`: deterministic codemods for findings that have one obvious repair.

Every codemod works on one finding and returns text edits against the original file, so the edits of several
findings in one file never shift each other. A file's edits are kept only when the result still parses
(`ast.parse` for Python; for JavaScript and TypeScript a tree-sitter parse of the whole file when
`vibeaudit[parse]` is installed, balanced brackets otherwise, and every change says which check ran).
Nothing is written unless the caller asks for it (`Plan.apply`); the default output is a unified diff.

A written fix is then checked (`verify_plan`): the findings of the whole project before and after are matched, and
the files are rolled back when the finding is still there, another path to its sink is open, anything new appeared, or
`tsc --noEmit` or the project's tests fail. A finding that is merely gone is `pattern-removed-only`; only a check that
ran code makes it `validated`. `report()` writes the result as JSON (data/fix-report.schema.json).

A finding without a codemod, or whose code does not have the expected shape, is reported as skipped with the
reason. `patches()` can ask the optional LLM layer for a patch for those; it only ever writes a .patch file.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from .files import not_relative
from .lexer import js_views, match_close, py_views, split_args, stmt_end
from .model import SEVERITY_RANK, Finding
from .pyscan import LC_CTORS, TOKEN_LIMIT_CALLS, dotted, last_name
from .relscan import REQUESTS_CALL
from .store import read_bounded_bytes, read_confined_bytes, write_atomic_confined

Edit = Tuple[int, int, str]  # replace text[start:end] with the string
Result = Union[List[Edit], str]  # edits, or the reason no fix was made

TIMEOUT_SECONDS = 10
MAX_OUTPUT_TOKENS = 4096
MONEY_PRECISION = (12, 2)
JS_FIX_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
PY_CORS_ORIGINS = '[o for o in os.environ.get("CORS_ORIGINS", "").split(",") if o]'
JS_CORS_ORIGINS = '(process.env.CORS_ORIGINS || "").split(",").filter(Boolean)'
JWT_ALG = re.compile(r"^(?:HS|RS|ES|PS)(?:256|384|512)$|^EdDSA$")
MONEY = r"(?:price|amount|balance|cost|total|fee|fees|salary|subtotal|tax|discount|credit|credits|revenue|payout|refund|wage)\w*"
MIGRATION_PATH = re.compile(r"(?i)(?:^|/)(?:migrations?|migrate|db/migrate|alembic|versions)(?:/|$)")


# ---------------------------------------------------------------- file context
class FileCtx:
    """One file's text (LF line endings, no BOM) with lazily built views."""

    def __init__(self, rel: str, text: str, project=None, max_tokens: int = MAX_OUTPUT_TOKENS):
        self.rel = rel
        self.text = text
        self.project = project
        self.max_tokens = max_tokens
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        self.kind = {"py": "py", "sql": "sql", "prisma": "prisma"}.get(ext, "js" if rel.lower().endswith(JS_FIX_EXTS) else "")
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._tree: Optional[ast.AST] = None
        self._views = None
        self.used: set = set()  # calls already claimed by a finding

    @property
    def tree(self) -> ast.Module:
        if self._tree is None:
            self._tree = ast.parse(self.text)
        return self._tree  # type: ignore[return-value]

    @property
    def views(self):
        if self._views is None:
            self._views = py_views(self.text) if self.kind == "py" else js_views(self.text)
        return self._views

    def line_start(self, n: int) -> int:
        return self.starts[n - 1] if 1 <= n <= len(self.starts) else len(self.text)

    def line_end(self, n: int) -> int:
        e = self.text.find("\n", self.line_start(n))
        return len(self.text) if e < 0 else e

    def pos(self, lineno: int, col: int) -> int:
        """Offset of an ast position; ast columns count UTF-8 bytes."""
        a = self.line_start(lineno)
        line = self.text[a:self.line_end(lineno)]
        return a + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))

    def span(self, node: ast.AST) -> Tuple[int, int]:
        return (self.pos(node.lineno, node.col_offset),  # type: ignore[attr-defined]
                self.pos(node.end_lineno, node.end_col_offset))  # type: ignore[attr-defined]

    def seg(self, node: ast.AST) -> str:
        a, b = self.span(node)
        return self.text[a:b]

    def line_of(self, offset: int) -> int:
        import bisect

        return bisect.bisect_right(self.starts, offset)

    def indent_of(self, offset: int) -> str:
        a = self.text.rfind("\n", 0, offset) + 1
        return re.match(r"[ \t]*", self.text[a:]).group(0)  # type: ignore[union-attr]

    def unit(self) -> str:
        """The file's indentation step: a tab, two or four spaces."""
        code = self.views.bare  # strings and comments blanked, so a docstring's indent does not count
        tabs = len(re.findall(r"(?m)^\t+\S", code))
        spaces = [len(m.group(1)) for m in re.finditer(r"(?m)^( +)[^ \t*\n]", code)]
        if tabs > len(spaces):
            return "\t"
        if self.kind == "py":
            return "    " if not spaces or any(s % 4 == 0 for s in spaces) and not any(s % 4 == 2 for s in spaces) else "  "
        return "    " if spaces and not any(s % 4 == 2 for s in spaces) else "  "


def append_item(ctx: FileCtx, open_idx: int, close_idx: int, last_end: Optional[int], item: str) -> List[Edit]:
    """Edits that add `item` as the last argument / property / element between two brackets, following the
    existing layout (one item per line, trailing comma or not)."""
    text, bare = ctx.text, ctx.views.bare
    if last_end is None:
        return [(open_idx + 1, open_idx + 1, item)]
    tail = bare[last_end:close_idx]
    comma = tail.lstrip().startswith(",")
    close_line = text.rfind("\n", 0, close_idx) + 1
    if not text[close_line:close_idx].strip() and "\n" in text[last_end:close_idx]:
        indent = ctx.indent_of(last_end)
        nl = text.find("\n", last_end)
        if comma:
            return [(nl + 1, nl + 1, f"{indent}{item},\n")]
        return [(last_end, last_end, ","), (nl + 1, nl + 1, f"{indent}{item}\n")]
    if comma:
        c = last_end + tail.index(",") + 1
        return [(c, c, " " + item)]
    return [(last_end, last_end, ", " + item)]


def js_last_end(bare: str, open_idx: int, close_idx: int) -> Optional[int]:
    """End of the last item between two brackets in the bare view (a trailing comma is skipped)."""
    j = close_idx - 1
    while j > open_idx and bare[j].isspace():
        j -= 1
    if bare[j] == ",":
        j -= 1
        while j > open_idx and bare[j].isspace():
            j -= 1
    return None if j <= open_idx else j + 1


# ------------------------------------------------------------- python helpers
def py_calls_on_line(ctx: FileCtx, line: int, pred: Callable[[ast.Call, str], bool]) -> List[ast.Call]:
    """Matching calls that start on `line`, left to right, without those an earlier finding on the same line
    already took (several findings of one rule can share a line); the first one is taken."""
    calls = [n for n in ast.walk(ctx.tree) if isinstance(n, ast.Call) and n.lineno == line and id(n) not in ctx.used
             and pred(n, dotted(n.func))]
    calls.sort(key=lambda c: c.col_offset)
    if calls:
        ctx.used.add(id(calls[0]))
    return calls


def py_append_arg(ctx: FileCtx, call: ast.Call, item: str) -> List[Edit]:
    func_end = ctx.span(call.func)[1]
    close_idx = ctx.span(call)[1] - 1
    open_idx = ctx.views.bare.index("(", func_end)
    items = [ctx.span(a)[1] for a in list(call.args) + list(call.keywords)]
    return append_item(ctx, open_idx, close_idx, max(items) if items else None, item)


def py_append_dict(ctx: FileCtx, node: ast.Dict, item: str) -> List[Edit]:
    a, b = ctx.span(node)
    ends = [ctx.span(v)[1] for v in node.values]
    return append_item(ctx, a, b - 1, max(ends) if ends else None, item)


def py_ensure_import(ctx: FileCtx, need: str, modules: Sequence[str], sibling: str) -> Optional[List[Edit]]:
    """Add `need` to the top-level `from <module> import ... sibling ...` statement. None if there is none."""
    for node in ctx.tree.body:
        if isinstance(node, ast.ImportFrom) and node.module in modules and any(a.name == sibling for a in node.names):
            if any(a.name == need and a.asname is None for a in node.names):
                return []
            a, b = ctx.span(node)
            if ctx.text[b - 1] == ")":
                return append_item(ctx, ctx.text.index("(", a), b - 1, js_last_end(ctx.views.bare, ctx.text.index("(", a), b - 1), need)
            return [(b, b, ", " + need)]
    return None


def py_ensure_module(ctx: FileCtx, module: str) -> List[Edit]:
    body = ctx.tree.body
    if any(isinstance(n, ast.Import) and any(a.name == module and a.asname is None for a in n.names) for n in body):
        return []
    imports = [n for n in body if isinstance(n, (ast.Import, ast.ImportFrom))]
    future = [n for n in imports if isinstance(n, ast.ImportFrom) and n.module == "__future__"]
    plain = [n for n in imports if n not in future]
    if plain:
        at = ctx.line_start(plain[0].lineno)
    elif future:
        at = ctx.line_start(future[-1].end_lineno + 1)  # type: ignore[operator]
    elif body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        at = ctx.line_start(body[0].end_lineno + 1)  # type: ignore[operator]
    elif body:
        at = ctx.line_start(body[0].lineno)
    else:
        at = 0
    if at > len(ctx.text) or (at == len(ctx.text) and ctx.text and not ctx.text.endswith("\n")):
        return [(len(ctx.text), len(ctx.text), f"\nimport {module}\n")]
    return [(at, at, f"import {module}\n")]


def multiline_string(node: ast.AST) -> bool:
    return any(isinstance(n, (ast.Constant, ast.JoinedStr)) and n.lineno != n.end_lineno
               for n in ast.walk(node) if isinstance(n, (ast.Constant, ast.JoinedStr)))


# --------------------------------------------------------------------- REL001
def fix_timeout(ctx: FileCtx, f: Finding) -> Result:
    low = ctx.rel.lower()
    if low.endswith(".go"):
        return _go_timeout(ctx, f)
    if low.endswith((".java", ".kt")):
        return _java_timeout(ctx, f)
    if low.endswith(".rs"):
        return _rust_timeout(ctx, f)
    if ctx.kind != "py":
        return "only Python requests/urlopen, Go net/http, Java HttpClient and Rust reqwest calls are rewritten"
    calls = py_calls_on_line(ctx, f.line, lambda c, d: (REQUESTS_CALL.match(d) is not None or d.endswith("urlopen")) and not any(
        k.arg in (None, "timeout") for k in c.keywords))
    if not calls:
        return "no call without a timeout on this line"
    # the scanner merges identical findings on one line, so every such call on the line is fixed here
    edits: List[Edit] = []
    for call in calls:
        ctx.used.add(id(call))
        if not (dotted(call.func).endswith("urlopen") and len(call.args) >= 3):  # urlopen(url, data, timeout)
            edits += py_append_arg(ctx, call, f"timeout={TIMEOUT_SECONDS}")
    return edits or "the timeout is passed positionally"


def _line_text(ctx: FileCtx, n: int) -> Tuple[int, str]:
    a = ctx.line_start(n)
    return a, ctx.text[a:ctx.line_end(n)]


def _go_ensure_import(ctx: FileCtx, pkg: str) -> List[Edit]:
    """An edit adding `pkg` to the imports (none if it is already imported)."""
    if re.search(r'(?m)^\s*(?:import\s+)?(?:\w+\s+)?"%s"' % re.escape(pkg), ctx.text):
        return []
    block = re.search(r"(?m)^import\s*\(\n", ctx.text)
    if block:
        return [(block.end(), block.end(), f'\t"{pkg}"\n')]
    single = re.search(r'(?m)^import\s+(?:\w+\s+)?"[^"\n]+"[^\n]*\n', ctx.text)
    if single:
        return [(single.end(), single.end(), f'import "{pkg}"\n')]
    pkg_line = re.search(r"(?m)^package\s+\w+[^\n]*\n", ctx.text)
    return [(pkg_line.end(), pkg_line.end(), f'\nimport "{pkg}"\n')] if pkg_line else []


def _go_timeout(ctx: FileCtx, f: Finding) -> Result:
    """`http.Get(u)` -> `(&http.Client{Timeout: 10 * time.Second}).Get(u)`, importing "time"."""
    a, line = _line_text(ctx, f.line)
    calls = list(re.finditer(r"\bhttp\.(Get|Post|PostForm)\s*\(", line))
    if not calls:
        return "no http.Get/Post/PostForm call on this line"
    edits: List[Edit] = [(a + m.start(), a + m.end(), f"(&http.Client{{Timeout: {TIMEOUT_SECONDS} * time.Second}}).{m.group(1)}(")
                         for m in calls]
    return edits + _go_ensure_import(ctx, "time")


def _java_timeout(ctx: FileCtx, f: Finding) -> Result:
    """`HttpClient.newHttpClient()` -> a client built with a connect timeout. RestTemplate needs a request factory."""
    a, line = _line_text(ctx, f.line)
    calls = list(re.finditer(r"\bHttpClient\s*\.\s*newHttpClient\s*\(\s*\)", line))
    if not calls:
        return "only HttpClient.newHttpClient() is rewritten (RestTemplate needs a request factory with timeouts)"
    new = f"HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds({TIMEOUT_SECONDS})).build()"
    return [(a + m.start(), a + m.end(), new) for m in calls]


def _rust_timeout(ctx: FileCtx, f: Finding) -> Result:
    """`reqwest::Client::new()` -> `reqwest::Client::builder().timeout(...).build().expect(...)` (blocking too)."""
    if "reqwest" not in ctx.text:
        return "the file does not use reqwest"
    a, line = _line_text(ctx, f.line)
    calls = list(re.finditer(r"\bClient\s*::\s*new\s*\(\s*\)", line))
    if not calls:
        return "only Client::new() is rewritten (reqwest::get has no client to configure)"
    new = (f"Client::builder().timeout(std::time::Duration::from_secs({TIMEOUT_SECONDS}))"
           '.build().expect("HTTP client")')
    return [(a + m.start(), a + m.end(), new) for m in calls]


# ---------------------------------------------------------------------- GO002
def fix_go_body_close(ctx: FileCtx, f: Finding) -> Result:
    """`resp, err := http.Get(u)` + `if err != nil {...}` -> add `defer resp.Body.Close()` after the error check."""
    a, line = _line_text(ctx, f.line)
    m = re.match(r"\s*(\w+)\s*,\s*(\w+)\s*:?=", line)
    if not m:
        return "the response is not assigned as `resp, err :=` on this line"
    name, err = m.group(1), m.group(2)
    if re.search(r"\bdefer\s+%s\s*\.\s*Body\s*\.\s*Close\s*\(" % re.escape(name), ctx.text[a:]):
        return []
    after = ctx.line_end(f.line)
    nxt = re.compile(r"\n[ \t]*if\s+%s\s*!=\s*nil\s*\{" % re.escape(err)).match(ctx.text, after)
    if not nxt:
        return "no `if err != nil` check right after the call"
    depth, i = 0, nxt.end() - 1
    while i < len(ctx.text):
        depth += {"{": 1, "}": -1}.get(ctx.text[i], 0)
        if depth == 0:
            break
        i += 1
    else:
        return "the error check is not closed"
    end = ctx.text.find("\n", i)
    end = len(ctx.text) if end < 0 else end
    return [(end, end, f"\n{ctx.indent_of(a + len(line) - len(line.lstrip()))}defer {name}.Body.Close()")]


# ------------------------------------------------------------------ CSHARP003
def fix_dev_page(ctx: FileCtx, f: Finding) -> Result:
    """`app.UseDeveloperExceptionPage();` -> wrapped in an IsDevelopment() check."""
    a, line = _line_text(ctx, f.line)
    m = re.match(r"([ \t]*)(\w+)\s*\.\s*Use(?:DeveloperExceptionPage|DatabaseErrorPage|MigrationsEndPoint)\s*\([^;\n]*\)\s*;\s*$", line)
    if not m:
        return "the call is not a single statement on its own line"
    indent, recv = m.group(1), m.group(2)
    env = re.search(r"\b(?:IWebHostEnvironment|IHostingEnvironment|IHostEnvironment)\s+(\w+)", ctx.text)
    check = f"{env.group(1)}.IsDevelopment()" if env else f"{recv}.Environment.IsDevelopment()"
    # a top-level Program.cs has no indented line to learn from: C#'s four spaces
    unit = "\t" if "\t" in indent else (ctx.unit() if re.search(r"(?m)^[ \t]+\S", ctx.text) else "    ")
    body = line.strip()
    return [(a, a + len(line), f"{indent}if ({check})\n{indent}{{\n{indent}{unit}{body}\n{indent}}}")]


# --------------------------------------------------------------------- LLM003
def _ai_sdk_major(ctx: FileCtx) -> Optional[int]:
    pkg = ctx.project.nearest_package_json(ctx.rel) if ctx.project is not None else None
    for section in ("dependencies", "devDependencies"):
        spec = ((pkg or {}).get(section) or {}).get("ai")
        if isinstance(spec, str):
            m = re.search(r"\d+", spec)
            return int(m.group(0)) if m else None
    return None


def fix_token_limit(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind == "py":
        def wanted(c: ast.Call, d: str) -> bool:
            return (d.endswith(TOKEN_LIMIT_CALLS) or (isinstance(c.func, ast.Name) and c.func.id in LC_CTORS)
                    or d.endswith(("generate_content", "generate_content_async", "generate_content_stream")))

        calls = py_calls_on_line(ctx, f.line, lambda c, d: wanted(c, d) and not any(k.arg is None for k in c.keywords))
        if not calls:
            return "no model call on this line"
        call = calls[0]
        d = dotted(call.func)
        kws = {k.arg: k.value for k in call.keywords}
        if d.endswith(("generate_content", "generate_content_async", "generate_content_stream")):
            cfg = kws.get("config") or kws.get("generation_config")
            if isinstance(cfg, ast.Call):
                return py_append_arg(ctx, cfg, f"max_output_tokens={ctx.max_tokens}")
            if isinstance(cfg, ast.Dict):
                return py_append_dict(ctx, cfg, f'"max_output_tokens": {ctx.max_tokens}')
            return "the Gemini call has no inline config to add max_output_tokens to"
        if d.endswith(("responses.create", "responses.parse")):
            key = "max_output_tokens"
        elif d.endswith(("chat.completions.create", "chat.completions.parse")):
            key = "max_completion_tokens"
        elif isinstance(call.func, ast.Name) and call.func.id == "ChatGoogleGenerativeAI":
            key = "max_output_tokens"
        else:
            key = "max_tokens"
        return py_append_arg(ctx, call, f"{key}={ctx.max_tokens}")
    if ctx.kind != "js":
        return "unsupported file type"
    bare, a, b = ctx.views.bare, ctx.line_start(f.line), ctx.line_end(f.line)
    rx = re.compile(r"\.\s*(chat\s*\.\s*completions\s*\.\s*(?:create|parse)|completions\s*\.\s*create|responses\s*\.\s*create)\s*\(|"
                    r"\b(generateText|streamText|generateObject|streamObject)\s*\(")
    m = rx.search(bare, a, b)
    if not m:
        return "no model call that takes an options object on this line"
    open_paren = m.end() - 1
    close = match_close(bare, open_paren)
    args = split_args(bare, open_paren + 1, close) if close > 0 else []
    if not args or not bare[args[0][0]:args[0][1]].strip().startswith("{"):
        return "the options are not an object literal"
    o = bare.index("{", args[0][0])
    oc = match_close(bare, o)
    if oc < 0:
        return "unbalanced options object"
    method = re.sub(r"\s", "", m.group(1) or "")
    if m.group(2):
        major = _ai_sdk_major(ctx)
        if major is None:
            return "cannot tell the AI SDK version from package.json"
        key = "maxOutputTokens" if major >= 5 else "maxTokens"
    elif method.startswith("chat."):
        key = "max_completion_tokens"
    elif method.startswith("responses."):
        key = "max_output_tokens"
    else:
        key = "max_tokens"
    return append_item(ctx, o, oc, js_last_end(bare, o, oc), f"{key}: {ctx.max_tokens}")


# --------------------------------------------------------------------- LLM011
def _wrap_lines(ctx: FileCtx, first: int, last: int, before: str, after: str) -> Edit:
    """Replace lines first..last with `before`, the lines one step deeper, then `after` (both may use {i}
    for the original indentation and {u} for one indentation step)."""
    a, b = ctx.line_start(first), ctx.line_end(last)
    ind, u = ctx.indent_of(a), ctx.unit()
    body = "\n".join(u + ln if ln.strip() else ln for ln in ctx.text[a:b].split("\n"))
    return (a, b, before.format(i=ind, u=u) + body + after.format(i=ind, u=u))


def fix_json_parse(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind == "py":
        calls = py_calls_on_line(ctx, f.line, lambda c, d: d in ("json.loads", "json.load", "loads", "load"))
        if not calls:
            return "no json.loads() call on this line"
        cs, ce = ctx.span(calls[0])
        stmts = [n for n in ast.walk(ctx.tree) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.Return))
                 and ctx.span(n)[0] <= cs and ce <= ctx.span(n)[1]]
        if not stmts:
            return "the call is not part of an assignment or return statement"
        st = min(stmts, key=lambda n: ctx.span(n)[1] - ctx.span(n)[0])
        sa, se = ctx.span(st)
        if ctx.text[ctx.line_start(st.lineno):sa].strip() or ctx.views.bare[se:ctx.line_end(st.end_lineno)].strip():  # type: ignore[arg-type]
            return "the statement shares its line with other code"
        if multiline_string(st):
            return "the statement contains a multi-line string"
        if isinstance(st, ast.Return):
            fallback = "return None"
        else:
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            if any(isinstance(t, (ast.Tuple, ast.List, ast.Starred)) for t in targets):
                return "the result is unpacked"
            fallback = " = ".join(ctx.seg(t) for t in targets) + " = None"
        return [_wrap_lines(ctx, st.lineno, st.end_lineno, "{i}try:\n", "\n{i}except ValueError:\n{i}{u}" + fallback)]  # type: ignore[arg-type]
    if ctx.kind != "js":
        return "unsupported file type"
    bare, code = ctx.views.bare, ctx.views.code
    a = ctx.line_start(f.line)
    m = re.compile(r"([ \t]*)(?:(const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*([^=\n;]+?))?\s*=(?![=>])\s*|(return)\s+"
                   r"|([A-Za-z_$][\w$.]*)\s*=(?![=>])\s*)").match(bare, a)
    if not m:
        return "JSON.parse() is not the value of a declaration, assignment or return statement"
    # only at a statement boundary: after `x =>` or inside an expression a try block would not be valid
    prev = bare[:a].rstrip()[-1:]
    if not (prev in ("", ";", "{", "}") or (prev == ")" or re.search(r"\b(?:else|do)$", bare[:a].rstrip())) and not m.group(2)):
        return "the statement does not start at a statement boundary"
    expr = m.end()
    end = stmt_end(bare, expr)
    if not re.search(r"\bJSON\s*\.\s*parse\s*\(", bare[expr:end]):
        return "JSON.parse() is not the value of a declaration, assignment or return statement"
    rest_start = end + 1 if bare[end:end + 1] == ";" else end
    last = ctx.line_of(max(rest_start - 1, expr))
    if bare[rest_start:ctx.line_end(last)].strip() or "`" in code[expr:end] and ctx.line_of(end) != f.line:
        return "the statement shares its line with other code or spans a template literal"
    value = ctx.text[expr:end].rstrip()
    ind, u = m.group(1), ctx.unit()
    value = value.replace("\n", "\n" + u)
    if m.group(5):
        new = f"{ind}try {{\n{ind}{u}return {value};\n{ind}}} catch {{\n{ind}{u}return null;\n{ind}}}"
    else:
        name = m.group(3) or m.group(6)
        head = ""
        if m.group(2):
            ann = m.group(4)
            typ = "" if not ann else (f": {ann.strip()} | null" if re.fullmatch(r"[\w$.<>\[\], ]+", ann.strip()) else f": ({ann.strip()}) | null")
            head = f"{ind}{'var' if m.group(2) == 'var' else 'let'} {name}{typ};\n"
        new = f"{head}{ind}try {{\n{ind}{u}{name} = {value};\n{ind}}} catch {{\n{ind}{u}{name} = null;\n{ind}}}"
    return [(a, ctx.line_end(last), new)]


# ------------------------------------------------------------ BE016 / AUTH011
def _issued_algorithm(ctx: FileCtx) -> Optional[str]:
    """How the file issues tokens: the literal or the expression given to jwt.encode / jwt.sign."""
    if ctx.kind == "py":
        for n in ast.walk(ctx.tree):
            if isinstance(n, ast.Call) and dotted(n.func).endswith("jwt.encode"):
                for k in n.keywords:
                    if k.arg == "algorithm":
                        if isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
                            return repr(k.value.value) if JWT_ALG.match(k.value.value) else None
                        if isinstance(k.value, (ast.Name, ast.Attribute)):
                            return ctx.seg(k.value)
        for n in ctx.tree.body:
            if (isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                    and re.search(r"(?i)algorithm", n.targets[0].id) and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str) and JWT_ALG.match(n.value.value)):
                return n.targets[0].id
        return None
    m = re.search(r"""\bjwt\s*\.\s*sign\s*\([^;]{0,400}?\balgorithm\s*:\s*(['"])(\w+)\1""", ctx.views.code)
    return repr(m.group(2)) if m and JWT_ALG.match(m.group(2)) else None


def _list_after(ctx: FileCtx, a: int, b: int, key: str) -> Optional[Tuple[int, int]]:
    m = re.compile(key + r"""['"]?\s*[:=]\s*\[""").search(ctx.views.bare, a, b)
    if not m:
        return None
    close = match_close(ctx.views.bare, m.end() - 1)
    return (m.end() - 1, close) if close > 0 else None


def fix_jwt(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind not in ("py", "js"):
        return "unsupported file type"
    a, b = ctx.line_start(f.line), ctx.line_end(f.line)
    code, bare = ctx.views.code, ctx.views.bare
    if f.rule_id == "BE016" and "expiry" in f.message:
        m = re.search(r"\bignoreExpiration\s*:\s*(true)\b", code[a:b])
        return [(a + m.start(1), a + m.end(1), "false")] if m else "no ignoreExpiration on this line"
    calls = py_calls_on_line(ctx, f.line, lambda c, d: d.endswith("jwt.decode") or d == "decode") if ctx.kind == "py" else []
    algs = next((k.value for k in calls[0].keywords if k.arg == "algorithms"), None) if calls else None
    if isinstance(algs, (ast.List, ast.Tuple)):
        o, c = ctx.span(algs)
        span: Optional[Tuple[int, int]] = (o, c - 1)
    else:
        span = None if calls else _list_after(ctx, a, b, "algorithms")
    if span:
        o, c = span
        items = [ctx.text[s:e].strip() for s, e in split_args(bare, o + 1, c)]
        if f.rule_id == "BE016":
            keep = [t for t in items if not re.fullmatch(r"""(['"])none\1""", t, re.I)]
            if not keep or len(keep) == len(items):
                return "no algorithm other than 'none' is listed" if not keep else "no 'none' entry to remove"
            return [(o + 1, c, ", ".join(keep))]
        issued = _issued_algorithm(ctx)
        match = [t for t in items if issued and t.strip("'\"") == issued.strip("'\"")]
        if match:
            return [(o + 1, c, match[0])]
        return "the file does not show which algorithm the tokens are signed with"
    if f.rule_id == "BE016":
        return "the token is decoded without verification; the fix needs the verification key (try --llm)"
    if ctx.kind != "py":
        return "no algorithms list on this line"
    if not calls or any(k.arg in (None, "algorithms", "verify") for k in calls[0].keywords):
        return "no jwt.decode() call without algorithms on this line"
    call = calls[0]
    issued = _issued_algorithm(ctx)
    if issued is None:
        key = ctx.seg(call.args[1]) if len(call.args) > 1 else ""
        key = key or next((ctx.seg(k.value) for k in call.keywords if k.arg == "key"), "")
        if re.search(r"(?i)pub|pem|jwk|cert|rsa|ec_?key", key):
            return "the key looks like a public key and the file does not show the algorithm"
        issued = '"HS256"'
    if issued.startswith("'"):
        issued = '"' + issued[1:-1] + '"'
    return py_append_arg(ctx, call, f"algorithms=[{issued}]")


# --------------------------------------------------------------------- DATA004
def fix_money(ctx: FileCtx, f: Finding) -> Result:
    p, s = MONEY_PRECISION
    a, b = ctx.line_start(f.line), ctx.line_end(f.line)
    if ctx.kind == "prisma":
        m = re.compile(r"[ \t]*" + MONEY + r"[ \t]+(Float)\b", re.I).match(ctx.text, a, b)
        return [(m.start(1), m.end(1), "Decimal")] if m else "no Float money field on this line"
    if ctx.kind == "sql":
        if MIGRATION_PATH.search(ctx.rel):
            return "an applied migration must not be edited; add a new migration that alters the column"
        clean = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda x: re.sub(r"[^\n]", " ", x.group(0)), ctx.text)
        m = re.compile(r"(?i)\b" + MONEY + r"\b\s+(float4?|float8|real|double\s+precision|double)\b").search(clean, a)
        if not m or m.start() >= b:
            return "no floating-point money column on this line"
        new = f"numeric({p}, {s})" if m.group(1).islower() else f"NUMERIC({p}, {s})"
        return [(m.start(1), m.end(1), new)]
    if ctx.kind != "py":
        return "unsupported file type"
    stmt = next((n for n in ast.walk(ctx.tree) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno == f.line
                 and n.value is not None), None)
    if stmt is None:
        return "no assignment on this line"
    edits: List[Edit] = []
    for n in ast.walk(stmt.value):  # type: ignore[arg-type]
        if isinstance(n, ast.Call) and last_name(n.func) == "FloatField":
            fa, fb = ctx.span(n.func)
            edits.append((fb - len("FloatField"), fb, "DecimalField"))
            edits += py_append_arg(ctx, n, f"max_digits={p}, decimal_places={s}")
            if isinstance(n.func, ast.Name):
                imp = py_ensure_import(ctx, "DecimalField", ("django.db.models",), "FloatField")
                if imp is None:
                    return "cannot find the import of FloatField"
                edits += imp
    if not edits:
        float_nodes = [n for n in ast.walk(stmt.value) if last_name(n) == "Float" and isinstance(n, (ast.Name, ast.Attribute))]  # type: ignore[arg-type]
        calls = {id(c.func): c for c in ast.walk(stmt.value) if isinstance(c, ast.Call)}  # type: ignore[arg-type]
        for n in float_nodes:
            target = calls.get(id(n), n)
            ta, tb = ctx.span(target)
            prefix = ctx.seg(n.value) + "." if isinstance(n, ast.Attribute) else ""
            edits.append((ta, tb, f"{prefix}Numeric({p}, {s})"))
            if isinstance(n, ast.Name):
                imp = py_ensure_import(ctx, "Numeric", ("sqlalchemy", "sqlalchemy.types", "sqlalchemy.sql.sqltypes"), "Float")
                if imp is None:
                    return "cannot find the import of Float"
                edits += imp
    return edits or "no Float column or FloatField on this line"


# ---------------------------------------------------------------------- BE012
def fix_cors(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind == "py":
        calls = py_calls_on_line(ctx, f.line, lambda c, d: last_name(c.func) in ("CORS", "add_middleware"))
        if not calls:
            return "no CORS call on this line"
        call = calls[0]
        kws = {k.arg: k.value for k in call.keywords}
        key = "allow_origins" if last_name(call.func) == "add_middleware" else "origins"
        if "resources" in kws or "allow_origin_regex" in kws:
            return "origins are set per resource or by a regular expression"
        edits = py_ensure_module(ctx, "os")
        if key in kws:
            va, vb = ctx.span(kws[key])
            return edits + [(va, vb, PY_CORS_ORIGINS)]
        return edits + py_append_arg(ctx, call, f"{key}={PY_CORS_ORIGINS}")
    if ctx.kind != "js":
        return "unsupported file type"
    bare, code = ctx.views.bare, ctx.views.code
    m = re.compile(r"\bcors\s*\(").search(bare, ctx.line_start(f.line), ctx.line_end(f.line))
    if not m:
        return "the origin is set in a response header; it needs an allow-list check (try --llm)"
    close = match_close(bare, m.end() - 1)
    o = re.compile(r"\borigin\s*:\s*(['\"]\*['\"]|true\b)").search(code, m.end(), close if close > 0 else m.end())
    if not o or bare[o.start()] != "o":  # `origin:` inside a string is not the option
        return "the origin option is not a literal in this call"
    return [(o.start(1), o.end(1), JS_CORS_ORIGINS)]


# --------------------------------------------------------------------- DATA013
REDIS_TTL = 3600
# the receiver is the whole dotted path (`self.client.hset(...)`), so the statement check sees all of it
REDIS_WRITE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*?)\s*\.\s*(set|hset|hmset|lpush|rpush|sadd|zadd)\s*\(")
SIMPLE_KEY = re.compile(r"""[A-Za-z_$][\w$.]*|'[^'\\\n]*'|"[^"\\\n]*"|f'[^'\\()\n]*'|f"[^"\\()\n]*"|`[^`\\()\n]*`""")


def _redis_library(ctx: FileCtx) -> str:
    if ctx.kind == "py":
        return "redis-py"
    if re.search(r"""['"]ioredis['"]""", ctx.text):
        return "ioredis"
    if re.search(r"""['"]@upstash/redis['"]""", ctx.text):
        return "upstash"
    return "node-redis"


def fix_redis_ttl(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind not in ("py", "js"):
        return "unsupported file type"
    bare, text = ctx.views.bare, ctx.text
    a, b = ctx.line_start(f.line), ctx.line_end(f.line)
    m = next((m for m in REDIS_WRITE.finditer(bare, a, b) if m.start() not in ctx.used), None)
    if m is None:
        return "no Redis write on this line"
    ctx.used.add(m.start())
    client, method = m.group(1), m.group(2)
    open_idx = m.end() - 1
    close = match_close(bare, open_idx)
    if close < 0:
        return "the call does not close"
    args = split_args(bare, open_idx + 1, close)
    lib = _redis_library(ctx)
    if method == "set":
        if len(args) < 2 or "**" in bare[open_idx:close] or "..." in bare[open_idx:close]:
            return "the arguments are not a plain key and value"
        if len(args) == 2:
            item = {"redis-py": f"ex={REDIS_TTL}", "node-redis": f"{{ EX: {REDIS_TTL} }}",
                    "upstash": f"{{ ex: {REDIS_TTL} }}", "ioredis": f'"EX", {REDIS_TTL}'}[lib]
            return append_item(ctx, open_idx, close, args[-1][1], item)
        third = text[args[2][0]:args[2][1]].strip()
        if len(args) == 3 and lib in ("node-redis", "upstash") and third.startswith("{"):
            o = bare.index("{", args[2][0])
            oc = match_close(bare, o)
            if oc > 0:  # an options object without an expiry ({ NX: true }): add one to it
                return append_item(ctx, o, oc, js_last_end(bare, o, oc), f"{'EX' if lib == 'node-redis' else 'ex'}: {REDIS_TTL}")
        return "the call has more arguments than a key and a value"
    # hset, lpush, sadd ...: no expiry in the same call; expire the key on the next line
    if not args:
        return "the call has no key"
    key = text[args[0][0]:args[0][1]].strip()
    if not SIMPLE_KEY.fullmatch(key):
        return "the key is computed by a call; evaluating it twice could differ"
    head = text[a:m.start()]
    awaited = re.fullmatch(r"[ \t]*(await\s+)?", head)
    if awaited is None:
        return "the write is not a statement of its own"
    end = close + 1
    if ctx.kind == "js" and bare[end:end + 1] == ";":
        end += 1
    last = ctx.line_of(end)
    if bare[end:ctx.line_end(last)].strip():
        return "the statement shares its line with other code"
    indent = ctx.indent_of(a)
    semi = ";" if ctx.kind == "js" and text[end - 1:end] == ";" else ""
    at = ctx.line_end(last)
    return [(at, at, f"\n{indent}{awaited.group(1) or ''}{client}.expire({key}, {REDIS_TTL}){semi}")]


# ---------------------------------------------------------------------- BE013
JS_REJECT_UNAUTH = re.compile(r"\brejectUnauthorized\s*:\s*(false)\b")


def fix_tls_verify(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind == "py":
        for node in ast.walk(ctx.tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        if kw.lineno == f.line or node.lineno == f.line:
                            a, b = ctx.span(kw.value)
                            return [(a, b, "True")]
        return "no verify=False literal on this line"
    if ctx.kind == "js":
        a, b = ctx.line_start(f.line), ctx.line_end(f.line)
        m = JS_REJECT_UNAUTH.search(ctx.views.code, a, b)
        if m and ctx.views.bare[m.start():m.start() + 1] == "r":
            return [(m.start(1), m.end(1), "true")]
        return "no rejectUnauthorized: false literal on this line"
    return "unsupported file type"


# ---------------------------------------------------------------------- BE011
def fix_debug_mode(ctx: FileCtx, f: Finding) -> Result:
    if ctx.kind != "py":
        return "unsupported file type"
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    if kw.lineno == f.line or node.lineno == f.line:
                        a, b = ctx.span(kw.value)
                        return [(a, b, "False")]
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.lineno == f.line and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in targets) \
                    and isinstance(node.value, ast.Constant) and node.value.value is True:
                a, b = ctx.span(node.value)
                return py_ensure_module(ctx, "os") + [(a, b, 'os.environ.get("DEBUG", "").lower() == "true"')]
    return "no debug=True call or DEBUG = True setting on this line"


FIXERS: Dict[str, Callable[[FileCtx, Finding], Result]] = {
    "DATA013": fix_redis_ttl,
    "REL001": fix_timeout,
    "LLM003": fix_token_limit,
    "LLM011": fix_json_parse,
    "BE016": fix_jwt,
    "AUTH011": fix_jwt,
    "DATA004": fix_money,
    "BE012": fix_cors,
    "BE013": fix_tls_verify,
    "BE011": fix_debug_mode,
    "GO002": fix_go_body_close,
    "CSHARP003": fix_dev_page,
}


# ------------------------------------------------------------------ the plan
def parses(kind: str, text: str) -> bool:
    if kind == "py":
        try:
            ast.parse(text)
            return True
        except (SyntaxError, ValueError, RecursionError):
            return False
    if kind == "js":
        return balanced(js_views(text).bare)
    return True


def js_grammar(rel: str) -> str:
    low = rel.lower()
    return "tsx" if low.endswith(".tsx") else "ts" if low.endswith((".ts", ".mts", ".cts")) else "js"


def js_syntax_ok(rel: str, text: str) -> Optional[bool]:
    """Whether tree-sitter parses the whole file without an error node, or None when tree-sitter is unavailable."""
    from .parse import parser

    p = parser(js_grammar(rel))
    if p is None:
        return None
    try:
        return not p.parse(text.encode("utf-8", "surrogatepass")).root_node.has_error
    except Exception:  # binding or grammar failure: treat like a missing parser
        return None


def js_check(rel: str, before: str, after: str, edits: List[Edit]) -> Tuple[bool, str]:
    """(the fixed JS/TS file is syntactically sound, which check decided it)."""
    old = js_syntax_ok(rel, before)
    if old:
        return js_syntax_ok(rel, after) is True, f"tree-sitter parse of the whole file ({js_grammar(rel)})"
    why = "tree-sitter is not installed: pip install vibeaudit[parse]" if old is None else \
        "the original file already has tree-sitter parse errors"
    if parses("js", before):
        ok = parses("js", after)
    else:
        ok = all(balanced(js_views(s).bare) for _a, _b, s in edits) and all(balanced(js_views(before[a:b]).bare) for a, b, _s in edits)
    return ok, f"balanced brackets only ({why})"


TSC_DIAG = re.compile(r"^(.+?)\(\d+,\d+\): error (TS\d+): (.*)$")


def typecheck(root: Path, allow_exec: bool = True) -> Tuple[str, Optional[Dict[Tuple[str, str, str], int]]]:
    """Run `tsc --noEmit` for a project with a tsconfig.json. Returns (status, errors keyed by file, code and
    message without positions, since a fix moves lines), or (reason it did not run, None). A tsc in node_modules is code
    of the project, so without `allow_exec` only a tsc on PATH is run."""
    import shutil
    import subprocess
    from collections import Counter

    cfg = root / "tsconfig.json"
    if not cfg.is_file():
        return "skipped (no tsconfig.json at the project root)", None
    local = root / "node_modules" / ".bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
    tsc = str(local) if local.is_file() and allow_exec else shutil.which("tsc")
    if not tsc and local.is_file():
        return "skipped (tsc is in the project's node_modules, which is project code: pass --allow-exec to run it)", None
    if not tsc:
        return "skipped (tsc not found in node_modules/.bin or on PATH)", None
    try:
        run = subprocess.run([tsc, "--noEmit", "--pretty", "false", "-p", str(cfg)], cwd=root, capture_output=True,  # noqa: S603 - project's own tsc
                             text=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as e:
        return f"failed to run: {e}", None
    errs: Counter = Counter()
    for ln in (run.stdout + run.stderr).splitlines():
        m = TSC_DIAG.match(ln.strip())
        if m:
            errs[(os.path.normcase(os.path.normpath(m.group(1))), m.group(2), m.group(3))] += 1
    if run.returncode and not errs:
        return f"failed to run (exit {run.returncode})", None
    return ("passed" if not errs else f"{sum(errs.values())} errors"), dict(errs)


def balanced(bare: str) -> bool:
    stack: List[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    for ch in bare:
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


def apply_edits(text: str, edits: List[Edit]) -> str:
    ordered = sorted(edits, key=lambda e: (e[0], e[1]))
    prev_a, prev_b = -1, -1
    for a, b, _s in ordered:
        if a < 0 or b < a or b > len(text):
            raise ValueError(f"edit bounds out of range: {a}..{b}")
        if prev_b > a or (prev_a < a == b < prev_b):
            raise ValueError(f"overlapping edit spans: {prev_a}..{prev_b} and {a}..{b}")
        prev_a, prev_b = a, b
    seen_imports: Set[str] = {ln.strip() for ln in text[:4000].splitlines() if ln.strip().startswith(("import ", "from "))}
    out = text
    for a, b, s in reversed(ordered):
        if a == b and ("import " in s or "from " in s):
            kept = []
            for ln in s.splitlines(keepends=True):
                st = ln.strip()
                if st.startswith(("import ", "from ")) and st in seen_imports:
                    continue
                if st.startswith(("import ", "from ")):
                    seen_imports.add(st)
                kept.append(ln)
            s = "".join(kept)
        out = out[:a] + s + out[b:]
    return out


@dataclass
class Change:
    file: str
    path: Path
    original: bytes
    before: str
    after: str
    eol: str
    bom: bool
    fixed: List[Finding] = field(default_factory=list)
    check: str = ""  # the syntax check the fixed file passed
    root: Optional[Path] = None

    def diff(self) -> str:
        def split(text: str) -> List[str]:  # the file's own line endings, so `git apply` takes the patch
            return [ln + self.eol for ln in text.split("\n")[:-1]] + ([text.rsplit("\n", 1)[-1]] if not text.endswith("\n") else [])

        out = difflib.unified_diff(split(self.before), split(self.after), f"a/{self.file}", f"b/{self.file}")
        lines = []
        for ln in out:
            lines.append(ln if ln.endswith("\n") else ln + "\n\\ No newline at end of file\n")
        return "".join(lines)

    def encoded(self) -> bytes:
        text = self.after.replace("\n", "\r\n") if self.eol == "\r\n" else self.after
        return ("\ufeff" if self.bom else "").encode("utf-8") + text.encode("utf-8")


@dataclass
class Plan:
    root: Path
    changes: List[Change] = field(default_factory=list)
    skipped: List[Tuple[Finding, str]] = field(default_factory=list)
    written: List[Change] = field(default_factory=list)  # changes `apply()` actually wrote
    before: Optional[List[Finding]] = None  # the project's findings before the fix, for `verify_plan`
    scan_opts: Any = None  # the options `before` was scanned with, when not the caller's own
    project: Any = None
    max_tokens: int = MAX_OUTPUT_TOKENS
    tsc_before: Optional[Dict[Tuple[str, str, str], int]] = None  # type errors before the fix: only new ones fail it
    tests_before: Optional[bool] = None  # whether the --test command passed before the fix; None when it was not run

    def diff(self) -> str:
        return "".join(c.diff() for c in self.changes)

    @property
    def fixed(self) -> List[Finding]:
        return [f for c in self.changes for f in c.fixed]

    def apply(self) -> List[str]:
        """Write every change atomically via confined parent pinning; modified or swapped targets are left alone.
        Returns the files written."""
        self.written = []
        default_root = self.root.resolve()
        for c in self.changes:
            root_res = c.root.resolve() if c.root is not None else default_root
            ok, _reason = write_atomic_confined(root_res, Path(c.file), c.encoded(), expected_before=c.original)
            if ok:
                self.written.append(c)
        return [c.file for c in self.written]

    def hold(self, rules: AbstractSet[str], reason: str) -> None:
        """Take every fix of `rules` out of the plan, keeping the other fixes in the same files."""
        held = [f for f in self.fixed if f.rule_id in rules]
        if held:
            again = plan_findings(self.root, [f for f in self.fixed if f.rule_id not in rules], self.project,
                                  max_tokens=self.max_tokens)
            self.changes = again.changes
            self.skipped += again.skipped + [(f, reason) for f in held]


def _decode_editable_bytes(data: bytes) -> Union[Tuple[str, str, bool], str]:
    bom = data.startswith(b"\xef\xbb\xbf")
    try:
        text = data[3 if bom else 0:].decode("utf-8")
    except UnicodeDecodeError:
        return "the file is not UTF-8"
    crlf, lf = text.count("\r\n"), text.count("\n")
    if text.count("\r") != crlf or (crlf and crlf != lf):
        return "the file mixes line endings"
    return text.replace("\r\n", "\n"), ("\r\n" if crlf else "\n"), bom


def read_text(path: Path) -> Union[Tuple[str, str, bool], str]:
    """(text with LF endings, original line ending, had a BOM), or the reason the file cannot be edited safely."""
    try:
        data = read_bounded_bytes(path, 20 * 1024 * 1024)
    except ValueError:
        return "the file is too large"
    except OSError as e:
        return f"cannot read the file ({e.strerror})"
    return _decode_editable_bytes(data)


def plan_findings(root: Path, findings: Sequence[Finding], project=None, texts: Optional[Dict[str, str]] = None,
                  max_tokens: int = MAX_OUTPUT_TOKENS) -> Plan:
    """Plan fixes for `findings`. `texts` maps a file to the text to fix instead of its content on disk (an
    editor's unsaved buffer); such changes are for showing, not for `Plan.apply`."""
    plan = Plan(root)
    by_file: Dict[str, List[Finding]] = {}
    for f in findings:
        if f.rule_id not in FIXERS or f.source != "vibeaudit" or not f.line:
            plan.skipped.append((f, "no automatic fix for this rule"))
        else:
            by_file.setdefault(f.file, []).append(f)
    resolved_root = root.resolve()
    for rel in sorted(by_file):
        fs = sorted(by_file[rel], key=lambda f: f.line)
        path = root / rel
        original = b""
        try:
            if not_relative(rel) or os.path.isabs(rel) or (os.name == "nt" and ":" in rel):  # `:` also: NTFS streams
                raise OSError("not a relative path")  # absolute, drive, UNC or NUL: never resolve it
            inside = path.resolve().is_relative_to(resolved_root) if hasattr(Path, "is_relative_to") else \
                str(path.resolve()).startswith(str(resolved_root))
        except OSError:
            inside = False
        if not inside:
            got: Union[Tuple[str, str, bool], str] = "the file is outside the project"
        elif path.is_symlink():
            got = "the file is a symlink"
        elif texts is not None and rel in texts:
            buf = texts[rel]
            got = (buf.replace("\r\n", "\n"), "\r\n" if "\r\n" in buf else "\n", False)
        else:
            try:
                original = read_confined_bytes(resolved_root, Path(rel), 20 * 1024 * 1024)
            except PermissionError as e:
                got = "the file is outside the project" if str(e) == "outside_root" else "the file is a symlink"
            except ValueError:
                got = "the file is too large"
            except OSError as e:
                got = f"cannot read the file ({e.strerror})"
            else:
                got = _decode_editable_bytes(original)
        if isinstance(got, str):
            plan.skipped += [(f, got) for f in fs]
            continue
        text, eol, bom = got
        ctx = FileCtx(rel, text, project, max_tokens=max_tokens)
        if ctx.kind == "py" and not parses("py", text):
            plan.skipped += [(f, "the file does not parse") for f in fs]
            continue
        edits: List[Edit] = []
        fixed: List[Finding] = []
        for f in fs:
            try:
                res = FIXERS[f.rule_id](ctx, f)
            except (ValueError, IndexError, AttributeError, SyntaxError, RecursionError) as e:
                res = f"internal error in the codemod ({type(e).__name__})"
            if isinstance(res, str):
                plan.skipped.append((f, res))
                continue
            new = [e for e in res if e not in edits]
            if any(a < eb and ea < b for a, b, _s in new for ea, eb, _es in edits):
                plan.skipped.append((f, "overlaps another fix in this file"))
                continue
            if not new and not res:
                plan.skipped.append((f, "nothing to change"))
                continue
            edits += new
            fixed.append(f)
        if not fixed:
            continue
        after = apply_edits(text, edits)
        if ctx.kind == "js":
            ok, check = js_check(rel, text, after, edits)
        else:
            ok, check = parses(ctx.kind, after), {"py": "Python ast.parse of the whole file"}.get(ctx.kind, "no syntax check for this file type")
        if not ok or after == text:
            plan.skipped += [(f, f"the fixed file would not parse ({check})") for f in fixed]
            continue
        plan.changes.append(Change(rel, path, original, text, after, eol, bom, fixed, check, root=resolved_root))
    return plan


def plan(root: str, rules: Sequence[str] = (), opts=None, max_tokens: int = MAX_OUTPUT_TOKENS) -> Plan:
    """Scan `root` and plan a fix for every finding a codemod covers (only `rules` when given)."""
    from .config import project_options
    from .files import Project
    from .scanner import scan

    opts = opts or project_options(root, offline=True, external="none")
    res = scan(root, opts)
    wanted = {r.upper() for r in rules}
    findings = [f for f in res.findings if not wanted or f.rule_id in wanted]
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line))
    out_project = Project(Path(root), opts.excludes, opts.max_file_bytes)
    out = plan_findings(Path(root), findings, out_project, max_tokens=max_tokens)
    out.before, out.project, out.max_tokens = res.findings, out_project, max_tokens
    return out


# ------------------------------------------------------------------ after the fix
# a wrong edit here locks users out, opens the app or corrupts money: written only with --approve or a yes at the prompt
HIGH_IMPACT = {"AUTH011": "authentication", "BE016": "authentication", "BE012": "CORS policy",
               "BE013": "TLS verification", "DATA004": "money columns"}
STATUSES = ("validated", "pattern-removed-only", "failed")


def refused(proposed: Plan, approved: Sequence[str]) -> List[str]:
    """The high-impact rules in `proposed` that may not be written: not in `approved` (rule ids, or "all") and, at a
    terminal, not answered with yes."""
    import sys

    said = {r.strip().upper() for spec in approved for r in spec.split(",") if r.strip()}
    out = []
    for rule in sorted({f.rule_id for f in proposed.fixed} & set(HIGH_IMPACT)):
        if rule in said or "ALL" in said:
            continue
        if not (sys.stdin and sys.stdin.isatty()):
            out.append(rule)
            continue
        for c in proposed.changes:
            if any(f.rule_id == rule for f in c.fixed):
                sys.stderr.write(c.diff())
        places = ", ".join(f"{f.file}:{f.line}" for f in proposed.fixed if f.rule_id == rule)
        sys.stderr.write(f"{rule} changes {HIGH_IMPACT[rule]} at {places}. Write it? [y/N] ")
        sys.stderr.flush()
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            out.append(rule)
    return out


def snapshot(applied_plan: Plan, opts) -> None:
    """Scan once more before writing, with nothing hidden: a finding in the baseline, below --min-severity or marked a
    false positive must not look new after the fix rewrites its line, and a path still open must not stay hidden."""
    from dataclasses import replace

    from .scanner import scan

    applied_plan.scan_opts = replace(opts, baseline=None, feedback=False, min_severity="info", changes=None)
    applied_plan.before = scan(str(applied_plan.root), applied_plan.scan_opts).findings


def run_tests(root: Path, cmd: str) -> Tuple[bool, str]:
    """(the command exited 0, what happened). The user typed the command, so it needs no further consent."""
    import shlex
    import subprocess

    try:
        run = subprocess.run(cmd if os.name == "nt" else shlex.split(cmd), cwd=root, capture_output=True,  # noqa: S603 - the user passes --test
                             text=True, encoding="utf-8", errors="replace", timeout=1800)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        return False, f"failed to run: {e}"
    return run.returncode == 0, "passed" if run.returncode == 0 else f"failed (exit {run.returncode})"


def rollback_detailed(changes: Sequence[Change]) -> Tuple[List[str], List[Dict[str, str]]]:
    """Restore unmodified fixed files via confined writes and report detailed failure reasons."""
    done: List[str] = []
    failed: List[Dict[str, str]] = []
    for c in changes:
        try:
            rel = Path(c.file)
            if c.root is not None:
                c_root = c.root.resolve()
            elif rel.parts and len(c.path.parents) >= len(rel.parts):
                c_root = c.path.parents[len(rel.parts) - 1].resolve()
            else:
                failed.append({"file": c.file, "reason": "outside_root"})
                continue
        except OSError:
            failed.append({"file": c.file, "reason": "io_error"})
            continue
        ok, reason = write_atomic_confined(c_root, rel, c.original, expected_before=c.encoded())
        if ok:
            done.append(c.file)
        else:
            failed.append({"file": c.file, "reason": reason})
    return done, failed


def rollback(changes: Sequence[Change]) -> List[str]:
    """Restore every file that still holds exactly what the fix wrote; returns the files restored."""
    return rollback_detailed(changes)[0]


def _sink(f: Finding) -> Optional[Tuple[str, int]]:
    snk = (f.evidence or {}).get("sink")
    return (str(snk.get("file")), int(snk.get("line") or 0)) if isinstance(snk, dict) else None


def _unread(res) -> Dict[str, str]:
    """Files the rescan could not analyze: a finding missing from one of them says nothing."""
    cov = (getattr(res, "meta", None) or {}).get("coverage") or {}
    out = {u["file"]: u["reason"] for u in (cov.get("unknown_surface") or {}).get("files") or []}
    for info in (cov.get("scanners") or {}).values():
        out.update({rel: "its checks did not finish" for rel in (info.get("skipped_files") or []) + (info.get("errors") or [])})
    return out


def verify_plan(root: Path, applied_plan: Plan, opts, scan_fn=None, test_cmd: Optional[str] = None,
                proved: AbstractSet[Tuple[str, str]] = frozenset(), allow_exec: bool = True) -> dict:
    """Check the fixes `applied_plan.apply()` wrote and roll its files back when any check fails.

    Every fixed finding gets a status. `failed`: it is still reported, another path reaches the same sink, or the plan
    was rolled back. `pattern-removed-only`: the rescan is clean and nothing more is known. `validated`: the rescan is
    clean and code was run that shows it: the `--test` command failed before this one fix and passes after it, or the
    fix's own `--prove` test (`proved`: file and rule) failed before and passes after and the `--test` command passes."""
    try:
        return _verify(root, applied_plan, opts, scan_fn, test_cmd, proved, allow_exec)
    except BaseException:  # an interrupted or crashed check must not leave an unchecked fix behind
        rollback(applied_plan.written)
        raise


def _verify(root: Path, applied_plan: Plan, opts, scan_fn, test_cmd: Optional[str],
            proved: AbstractSet[Tuple[str, str]], allow_exec: bool) -> dict:
    from .compare import edited_places, match

    if scan_fn is None:
        from .scanner import scan as scan_fn

    after = scan_fn(str(root), applied_plan.scan_opts or opts)
    written = applied_plan.written  # skipped files were never changed, so they are neither checked nor restored
    fixed = [f for c in written for f in c.fixed]
    unread = _unread(after)
    where = edited_places({c.file: (c.before, c.after) for c in written})
    # the plan's own finding objects may come from another scan than `before`: find them there by fingerprint
    known = applied_plan.before
    twin = {f.fingerprint: f for f in known or [] if f.fingerprint}
    target = {id(f): twin.get(f.fingerprint, f) for f in fixed}
    pairs, _gone, new = match([*(known or []), *(t for t in target.values() if t.fingerprint not in twin)], after.findings, where)
    still = {id(a): b for a, b in pairs}
    if known is None:
        new = []

    def brief(f: Finding) -> dict:
        return {"rule_id": f.rule_id, "file": f.file, "line": f.line, "message": f.message}

    def open_paths(f: Finding) -> List[dict]:
        """Findings of the same rule or weakness whose recorded flow ends in the same sink."""
        sink = _sink(f)
        if sink is None:
            return []
        at = where(Finding("", sink[0], sink[1], ""), False)
        return [brief(g) for g in after.findings if g is not still.get(id(target[id(f)]))
                and (g.rule_id == f.rule_id or (f.cwe and g.cwe == f.cwe)) and (s := _sink(g)) is not None
                and s[0] == sink[0] and where(Finding("", s[0], s[1], ""), True) == at]

    problems: Dict[int, str] = {}
    paths: Dict[int, List[dict]] = {}
    for f in fixed:
        paths[id(f)] = open_paths(f)
        if id(target[id(f)]) in still:
            problems[id(f)] = "the finding is still reported after the fix"
        elif paths[id(f)]:
            problems[id(f)] = "another path to the same sink is still open"
        elif f.file in unread:
            problems[id(f)] = f"the rescan could not analyze the file ({unread[f.file]})"
    remaining = [brief(still[id(target[id(f)])]) for f in fixed if id(target[id(f)]) in still]
    introduced = [brief(f) for f in new]
    clean = not problems and not introduced
    checks = {"parse": "passed (" + "; ".join(f"{c.file}: {c.check}" for c in written) + ")",
              "rescan": "passed" if clean else "failed",
              "type check": "skipped (no JavaScript or TypeScript file was changed)",
              "tests": "skipped (pass --test CMD to run the project's tests)",
              "build, authorization behaviour": "not run by vibeaudit"}
    types_ok = True
    if any(c.file.lower().endswith(JS_FIX_EXTS) for c in written):
        status, errs = typecheck(root, allow_exec)
        if errs is None:
            checks["type check"] = f"tsc --noEmit {status}"
        else:
            before = applied_plan.tsc_before or {}
            added = sum(max(0, n - before.get(k, 0)) for k, n in errs.items())
            types_ok = not added
            checks["type check"] = "tsc --noEmit passed" + (f" (no new errors; {status} already there)" if errs else "") \
                if types_ok else f"tsc --noEmit failed ({added} new errors)"
    tests_ok: Optional[bool] = None
    if test_cmd and clean and types_ok:
        tests_ok, checks["tests"] = run_tests(root, test_cmd)
    ok = clean and types_ok and tests_ok is not False
    rolled_back, rollback_failed = ([], []) if ok else rollback_detailed(written)
    results = []
    for f in fixed:
        proof = (f.file, f.rule_id) in proved
        if not ok:
            status = "failed"
            reason = problems.get(id(f)) or "rolled back with the other fixes: " + (
                "the fix introduced new findings" if introduced else "another fix in this run failed" if problems else
                "the type check failed" if not types_ok else "the tests failed")
        elif tests_ok and applied_plan.tests_before is False and len(fixed) == 1:
            status, reason = "validated", "the test command failed before the fix and passes after it"
        elif tests_ok and proof:
            status, reason = "validated", "its regression test fails before the fix and passes after it, and the test command passes"
        else:
            status = "pattern-removed-only"
            reason = "the rescan no longer reports it and nothing new appeared; " + (
                "no test shows that the flaw is gone" if tests_ok else
                "its regression test only reads the code, and the project's tests were not run" if proof else
                "no code was run to check the behaviour")
        f.fix_validation = {"status": status, "reason": reason, "proved": proof, "tests": tests_ok}
        results.append({"finding": f, "status": status, "reason": reason, "open_paths": paths[id(f)]})
    found = {r["status"] for r in results}
    return {
        "ok": ok,
        "outcome": next((s for s in reversed(STATUSES) if s in found), "failed" if not ok else "pattern-removed-only"),
        "rolled_back": not ok,
        "rolled_back_files": rolled_back,
        "rollback_failed": rollback_failed,
        "results": results,
        "remaining": remaining,
        "introduced": introduced,
        "findings_before": None if known is None else len(known),
        "findings_after": len(after.findings),
        "checks": checks,
    }


def validate_in_worktree(root: Path, applied_plan: Plan, opts, scan_fn=None,
                         test_cmd: Optional[str] = None, allow_exec: bool = True) -> dict:
    """Apply and verify `applied_plan` inside an isolated temporary worktree copy without mutating `root`."""
    import shutil
    import tempfile

    ignore_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache"}

    def _ignore(_src: str, names: List[str]) -> Set[str]:
        return {n for n in names if n in ignore_dirs}

    with tempfile.TemporaryDirectory(prefix="vibeaudit-worktree-") as tmp:
        stage = Path(tmp) / "worktree"
        shutil.copytree(root, stage, symlinks=False, ignore=_ignore)
        stage_res = stage.resolve()
        staged_changes = [
            Change(c.file, stage_res / c.file, c.original, c.before, c.after, c.eol, c.bom, list(c.fixed), c.check, root=stage_res)
            for c in applied_plan.changes
        ]
        staged_plan = Plan(
            root=stage, changes=staged_changes, skipped=list(applied_plan.skipped),
            before=applied_plan.before, scan_opts=applied_plan.scan_opts, project=None,
            max_tokens=applied_plan.max_tokens, tsc_before=applied_plan.tsc_before,
            tests_before=applied_plan.tests_before,
        )
        staged_plan.apply()
        ver = verify_plan(stage, staged_plan, opts, scan_fn=scan_fn, test_cmd=test_cmd, allow_exec=allow_exec)
        ver["worktree_isolated"] = True
        ver["rollback_manifest"] = [
            {
                "file": c.file,
                "sha256_before": hashlib.sha256(c.original).hexdigest(),
                "sha256_after": hashlib.sha256(c.encoded()).hexdigest(),
                "diff": c.diff(),
            }
            for c in staged_changes
        ]
        return ver


def report(result: Plan, verified: Optional[dict] = None, applied: bool = False) -> Dict[str, Any]:
    """The machine-readable result of one `vibeaudit fix` run (data/fix-report.schema.json)."""
    from . import __version__

    def row(f: Finding, **more: Any) -> Dict[str, Any]:
        return {"rule_id": f.rule_id, "severity": f.severity, "file": f.file, "line": f.line, "message": f.message,
                "fingerprint": f.fingerprint, "high_impact": HIGH_IMPACT.get(f.rule_id), **more}

    checked = {id(r["finding"]): r for r in (verified or {}).get("results", [])}
    written: Set[str] = {c.file for c in result.written}
    fixes = []
    for c in result.changes:
        for f in c.fixed:
            r = checked.get(id(f))
            status = r["status"] if r else "proposed" if not applied else "unverified" if c.file in written else "not-written"
            reason = r["reason"] if r else {"proposed": "shown as a diff, not written", "unverified": "written without a check (--no-verify)",
                                            "not-written": "the file changed on disk after it was read"}[status]
            fixes.append(row(f, status=status, reason=reason, open_paths=r["open_paths"] if r else [], confidences=f.confidences))
    v = verified or {}
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    return {
        "tool": "vibeaudit", "version": __version__, "schema_version": 1, "root": str(result.root), "applied": applied,
        "outcome": v.get("outcome") or ("nothing-to-fix" if not fixes else "proposed" if not applied else "unverified"),
        "fixes": fixes,
        "not_fixed": [row(f, reason=r) for f, r in result.skipped if f.rule_id in FIXERS],
        "no_codemod": sum(f.rule_id not in FIXERS for f, _r in result.skipped),
        "files": [{"file": c.file, "written": c.file in written, "rolled_back": c.file in v.get("rolled_back_files", []),
                   "syntax_check": c.check, "sha256_before": sha(c.original), "sha256_after": sha(c.encoded()), "diff": c.diff()}
                  for c in result.changes],
        "comparison": {"findings_before": v["findings_before"], "findings_after": v["findings_after"],
                       "remaining": v["remaining"], "introduced": v["introduced"]} if v else None,
        "checks": v.get("checks", {}),
        "rolled_back": bool(v.get("rolled_back")),
    }


# ------------------------------------------------------------ LLM patches
AGENTIC_CATEGORIES = ("auth", "backend", "data", "llm", "reliability")
PATCH_RADIUS = 30


def patches(root: Path, skipped: Sequence[Tuple[Finding, str]], provider, max_requests: int,
            log: Callable[[str], None]) -> Tuple[str, int]:
    """Ask the model for a patch for each finding without a codemod (most severe first). Returns the combined
    unified diff and the number of findings it covers. Nothing is applied; every hunk is checked to keep the
    file parseable and never to contain redacted text."""
    from .llm import LLMError, parse_json, redact

    out, count = [], 0
    todo = [f for f, _r in skipped if f.category in AGENTIC_CATEGORIES and f.line and f.source == "vibeaudit"]
    todo.sort(key=lambda f: SEVERITY_RANK.get(f.severity, 9))
    for f in todo:
        if provider.requests >= max_requests:
            log(f"LLM patches stopped after {provider.requests} requests (limit {max_requests}).")
            break
        try:
            raw_bytes = read_confined_bytes(root.resolve(), Path(f.file), 20 * 1024 * 1024)
        except (OSError, PermissionError, ValueError):
            continue
        got = _decode_editable_bytes(raw_bytes)
        if isinstance(got, str):
            continue
        text = got[0]
        lines = text.split("\n")
        lo, hi = max(1, f.line - PATCH_RADIUS), min(len(lines), f.line + PATCH_RADIUS)
        numbered = "\n".join(f"{i:5d}| {lines[i - 1]}" for i in range(lo, hi + 1))
        prompt = (
            f"Fix this finding with the smallest correct change.\nRule {f.rule_id}: {f.title}\nWhy: {f.why}\nFix: {f.fix}\n"
            f"Finding at line {f.line}: {f.message}\n"
            f'Reply with JSON: {{"start_line": <int>, "end_line": <int>, "replacement": "<the new text of those lines>", '
            f'"explanation": "<one sentence>"}}. start_line and end_line must be between {lo} and {hi}; the replacement '
            f"replaces those whole lines and keeps their indentation. If you cannot fix it safely, reply "
            f'{{"start_line": 0}}.\n\n<code file="{f.file}">\n{redact(numbered)}\n</code>')
        try:
            data = parse_json(provider.complete(prompt))
            s, e, rep = int(data["start_line"]), int(data.get("end_line", 0)), data.get("replacement")
        except (LLMError, KeyError, TypeError, ValueError, AttributeError) as err:
            log(f"LLM patch for {f.rule_id} at {f.file}:{f.line}: {err}")
            continue
        if not (lo <= s <= e <= hi) or not isinstance(rep, str) or "REDACTED" in rep:
            continue
        new_lines = lines[:s - 1] + rep.rstrip("\n").split("\n") + lines[e:]
        after = "\n".join(new_lines)
        kind = FileCtx(f.file, text).kind
        if after == text or not parses(kind or "txt", after):
            log(f"LLM patch for {f.rule_id} at {f.file}:{f.line} rejected: it does not parse or changes nothing.")
            continue
        out.append(f"# {f.rule_id} {f.file}:{f.line} (model-generated, unverified): {str(data.get('explanation', ''))[:200]}\n")
        out.append(Change(f.file, root / f.file, b"", text, after, "\n", False).diff())
        count += 1
    return "".join(out), count
