"""Agent chain analysis: what each agent tool can do, what it trusts, and whether untrusted content can drive it.

The per-call rules (LLM005, LLM019, LLM028) look at one tool at a time. This module builds the whole tool inventory
of a project -- Python (LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, FastMCP) and JavaScript/TypeScript
(Vercel AI SDK, MCP servers, LangChain.js) -- and reports two chains with the steps that make them:

LLM029  a tool returns untrusted content to the model (a web page, an email, an issue, search results, retrieved or
        uploaded documents) and another tool passes a model-chosen argument to a shell, code, file-write, database,
        message or payment call with no approval step, allowlist, path confinement or sandbox.
LLM030  the exfiltration trifecta: untrusted content, a tool that reads private data, and a tool that sends data to a
        destination the model chooses.

`vibeaudit agents PATH` prints the inventory; the scan reports the chains.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple, cast

from .files import Project, SourceFile
from .guard import finditer
from .model import Finding

Emit = Callable[[Finding], None]

# ---------------------------------------------------------------- tool definitions
PY_TOOL_DECORATOR = re.compile(r"(?m)^[ \t]*@[\w.]*\b(?:tool|function_tool|tool_plain)\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*"
                               r"[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(")
JS_TOOL_CALL = re.compile(r"\btool\s*\(|\.\s*(?:tool|registerTool|addTool)\s*\(|\bnew\s+Dynamic(?:Structured)?Tool\s*\(")
PY_TOOL_CLASS = re.compile(r"(?m)^([ \t]*)class[ \t]+(\w+)[ \t]*\(([^()\n]*\b\w*Tool\b[^()\n]*)\)[ \t]*:")
PY_RUN_METHOD = re.compile(r"(?m)^[ \t]+(?:async[ \t]+)?def[ \t]+(_run|_arun|run|arun|execute|aexecute|__call__|invoke|forward)"
                           r"[ \t]*\(")
PY_DEF = re.compile(r"(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(")
JS_FUNC = re.compile(r"\bfunction\s+(\w+)\s*\(|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^()]*\)|\w+)\s*=>")

# ---------------------------------------------------------------- what a tool does
# (capability, pattern); the call's arguments decide whether the model controls it
ACTIONS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("shell", re.compile(r"\bsubprocess\s*\.\s*(?:run|call|Popen|check_output|check_call)\s*\(|\bos\s*\.\s*(?:system|popen)\s*\("
                         r"|\bcreate_subprocess_(?:shell|exec)\s*\(|(?<![\w.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("
                         r"|\bchild_process\s*\.\s*\w+\s*\(|\$\s*`")),
    ("code", re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\(")),
    ("file write", re.compile(r"\bopen\s*\([^()\n]*,\s*['\"][wax]b?\+?['\"]|\.\s*write_(?:text|bytes)\s*\(|\bos\s*\.\s*(?:remove|unlink|rmdir)\s*\("
                              r"|\bshutil\s*\.\s*(?:rmtree|move|copy\w*)\s*\(|\bfs(?:\s*\.\s*promises)?\s*\.\s*(?:writeFile|appendFile|unlink|rm|rename)"
                              r"(?:Sync)?\s*\(|\b(?:writeFile|appendFile|unlink|rm)\s*\(")),
    ("database", re.compile(r"\b(?:cursor|cur|conn\w*|db|database|session|client|engine|pool|knex|pg|sql|mysql|sqlite\w*|"
                            r"prisma|kusto\w*|\w+_db|\w+Db|\w+_client)\s*(?:\(\s*\))?\s*\.\s*(?:execute|executemany|executescript|"
                            r"query|raw|sql|\$executeRawUnsafe|\$queryRawUnsafe)\s*\("
                            r"|\b(?:db|database|session|cursor|conn\w*|collection|coll|table|tx|knex|supabase|objects|repo\w*|"
                            r"prisma\s*\.\s*\w+|\w+Model|\w+Repository)\s*\.\s*(?:delete\w*|update\w*|insert\w*|upsert|drop|destroy|"
                            r"remove|bulk_\w+)\s*\(|\.\s*(?:filter|from|where|table)\s*\([^()\n]*\)\s*\.\s*(?:delete|update|insert|upsert)\s*\(")),
    ("message", re.compile(r"\bsend_mail\s*\(|\bsendmail\s*\(|\.\s*send_message\s*\(|\.\s*sendMail\s*\(|\bemails\s*\.\s*send\s*\("
                           r"|\bchat_postMessage\s*\(|\bchat\s*\.\s*postMessage\s*\(|\bmessages\s*\.\s*create\s*\(|\.\s*send\s*\(\s*\{")),
    ("payment", re.compile(r"(?i)\bstripe\s*\.\s*(?:Refund|Charge|PaymentIntent|Transfer|Payout|refunds|charges|paymentIntents|"
                           r"transfers|payouts)\s*\.\s*(?:create|confirm)\s*\(|\b(?:paypal|braintree|adyen|square)\w*\s*\.\s*\w+\s*\.\s*"
                           r"(?:create|refund|capture)\w*\s*\(")),
]
NETWORK = re.compile(r"\brequests\s*\.\s*(?:get|post|put|patch|delete|request)\s*\(|\bhttpx\s*\.\s*(?:get|post|put|patch|request)\s*\("
                     r"|\b(?:client|session|http)\s*\.\s*(?:get|post|put|patch)\s*\(|\burlopen\s*\(|(?<![\w.])fetch\s*\("
                     r"|\baxios(?:\s*\.\s*(?:get|post|put|patch|request))?\s*\(|\bgot\s*(?:\.\s*\w+)?\s*\(")
# reading content the model should not trust, whoever wrote the tool
UNTRUSTED_SOURCE = re.compile(
    r"(?i)\bWebBaseLoader\b|\bAsyncHtmlLoader\b|\bpage\s*\.\s*goto\s*\(|\bBeautifulSoup\s*\(|\bimaplib\b|\bfetch_?mail|\binbox\b"
    r"|gmail|\bmessages\s*\(\s*\)\s*\.\s*list\b|\bget_issues?\b|\bget_comments\b|\bissues\s*\.\s*(?:get|list\w*)\b|\bget_pull\b"
    r"|\bconversations[._]history\b|\btavily\b|\bserpapi\b|\bduckduckgo\b|\bDDGS\b|\bexa\s*\.\s*search\b|\bbing\w*search\b"
    r"|\bgoogle\w*search\b|\bsimilarity_search\w*\s*\(|\bretriever\b|\bas_retriever\s*\(|\bquery_engine\b|\.\s*invoke\s*\(\s*query"
    r"|\bvector_?store\b|\.\s*query\s*\(\s*(?:query_texts|query_embeddings|vector|queryVector|topK|top_k)\b"
    r"|\.\s*search\s*\(\s*collection_name\b|\bUploadFile\b|\buploads?/|\brequest\s*\.\s*files\b|\bReadability\s*\(|\bfirecrawl\w*\s*\.|\bFirecrawl\w*\s*\(")
PRIVATE_READ = re.compile(
    r"(?i)\bselect\b[^\n]{0,80}\bfrom\s+\w*(?:user|customer|account|order|patient|employee|profile|invoice|payment|member)"
    r"|\b(?:users?|customers?|accounts?|orders?|patients?|employees?|profiles?|invoices?|payments?|members?)\s*\.\s*"
    r"(?:find\w*|filter|get|all|select|query|objects|fetch\w*|aggregate)\b|\bget_secret\w*\s*\(|\bsecrets?manager\b")
# a file or environment variable the model names: private when the path or key is model-chosen (checked against the
# call's arguments); the app reading its own configuration is not data the model can leak
FILE_READ = re.compile(r"\bopen\s*\(|\.\s*read_(?:text|bytes)\s*\(|\breadFile(?:Sync)?\s*\(|\bgetenv\s*\("
                       r"|\benviron\s*\.\s*get\s*\(|\benviron\s*\[|\bprocess\s*\.\s*env\s*\[")
# Guards. Each one protects only the actions it can actually protect (see _guards_for): an approval step before the
# action, a path check on the path the action writes, an allowlist check on the value the action uses, a sandbox around
# a shell or code call. Words in docstrings, comments and tool descriptions never count.
APPROVAL_FLAG = re.compile(r"(?i)\b(?:needs|requires?)_?approval\s*[=:]\s*(?!False\b|false\b|None\b|null\b|undefined\b|0\b)"
                           r"(?:True\b|true\b|lambda\b|async\b|\(|\w)")
APPROVAL_CALL = re.compile(r"(?i)\binterrupt\s*\(|(?<![\w.])input\s*\(|\bconfirm\w{0,20}\s*\(|\bask_?human\w{0,20}\s*\("
                           r"|\bawait_?approval\w{0,20}\s*\(|\brequest_?approval\w{0,20}\s*\(|\bhuman_in_the_loop\b")
CONFINE_PRIMITIVE = re.compile(r"\bis_relative_to\s*\(|\brelative_to\s*\(|\bcommonpath\s*\(|\.\s*startswith\s*\(|\.\s*startsWith\s*\("
                               r"|\bpath\s*\.\s*relative\s*\(")
# library helpers whose behaviour is known (a project helper is judged by its own body instead)
# re.sub(r"[^a-z0-9-]", "-", name): every character outside a set without / \\ or . is replaced
SAFE_CHARS = re.compile(r"""\b(?:re\s*\.\s*)?sub\s*\(\s*r?['"]\[\^[^\]/\\.]{1,40}\]""")
KNOWN_CONFINE = re.compile(r"\b(?:secure_filename|sanitize_filepath|sanitize_filename|safe_join)\s*\(")
ALLOWLISTED = re.compile(r"(?i)\bin\s+(?:\w{1,40}\.){0,3}\w{0,30}(?:allow|safe|permit|whitelist)"
                         r"|(?:allow|safe|permit|whitelist)\w{0,30}\s*\.\s*(?:includes|has|contains|__contains__)\s*\("
                         r"|\b(?:allowed|safe)_?\w{0,30}\s*\[")
SANDBOX = re.compile(r"(?i)\be2b\b|\bSandbox\s*\(|\bdocker\s*\.|\bfirejail\b|\bnsjail\b|\bpyodide\b|\bgvisor\b")

SEVERE = {"shell", "code", "payment"}
MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "go.mod", "Cargo.toml")
# a list of tools handed to one agent: Agent(tools=[a, b]), create_react_agent(llm, [a, b]), bind_tools([...]),
# ToolNode([...]), generateText({ tools: { a, b } })
REGISTRATION = re.compile(r"\btools\s*[=:]\s*[\[{]([^\]{}]{0,2000})[\]}]|\bcreate_\w{0,30}agent\s*\([^,()]{0,200},\s*\[([^\]]{0,2000})\]"
                          r"|\b(?:bind_tools|ToolNode|Toolkit|ToolRegistry)\s*\(\s*\[([^\]]{0,2000})\]")


@dataclass
class Tool:
    name: str
    file: str
    line: int
    params: List[str]
    body: str
    header: str = ""
    actions: Dict[str, str] = field(default_factory=dict)  # capability -> the call that does it (model-controlled)
    untrusted: str = ""  # what untrusted content the tool returns
    private: str = ""  # what private data it reads
    egress: str = ""  # the call that sends data to a model-chosen destination
    guards: Dict[str, List[str]] = field(default_factory=dict)  # capability -> the guards that protect it
    egress_guarded: bool = False
    ident: str = ""  # the name code uses to register the tool (function, class or variable name)
    bound: str = ""  # the agent or server object a decorator binds it to (`@agent.tool`, `server.tool(...)`)

    def unguarded(self) -> Dict[str, str]:
        return {c: call for c, call in self.actions.items() if not self.guards.get(c)}

    def to_dict(self) -> dict:
        return {"name": self.name, "file": self.file, "line": self.line, "params": self.params,
                "actions": self.actions, "reads_untrusted": self.untrusted, "reads_private": self.private,
                "sends_out": self.egress, "guards": sorted({g for gs in self.guards.values() for g in gs})}


def _close(text: str, i: int, py: bool = False) -> int:
    """Index of the bracket closing text[i], skipping quoted strings and comments; -1 if unclosed."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack: List[str] = []
    j, n = i, len(text)
    while j < n:
        c = text[j]
        if c in "'\"`":
            q = c
            j += 1
            while j < n and text[j] != q:
                j += 2 if text[j] == "\\" else 1
        elif (c == "/" and text[j + 1:j + 2] == "/") or (py and c == "#"):
            nl = text.find("\n", j)
            j = n if nl < 0 else nl
            continue
        elif c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return j
        j += 1
    return -1



def _py_body(text: str, start: int) -> str:
    """The def at `start` plus every following line indented deeper than it."""
    line_start = text.rfind("\n", 0, start) + 1
    indent = len(text[line_start:start]) - len(text[line_start:start].lstrip())
    end = text.find("\n", start)
    out_end = len(text) if end < 0 else end
    pos = out_end + 1
    while pos < len(text):
        nl = text.find("\n", pos)
        line = text[pos:len(text) if nl < 0 else nl]
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        out_end = len(text) if nl < 0 else nl
        if nl < 0:
            break
        pos = nl + 1
    return text[start:out_end]


def _py_params(sig: str) -> List[str]:
    inner = sig[sig.find("(") + 1:sig.find(")")] if "(" in sig else ""
    names = []
    for part in inner.split(","):
        name = part.split(":")[0].split("=")[0].strip().lstrip("*")
        if name and name not in ("self", "cls", "ctx", "context", "run_context", "wrapper") and \
                not re.search(r":\s*(?:RunContext|Context|ToolContext)\b", part):
            names.append(name)
    return names


def _js_params(seg: str) -> List[str]:
    """Parameter names of the tool's handler: destructured `({ a, b })` or a single `(args)`, plus `args.x` uses."""
    names: Set[str] = set()
    for m in re.finditer(r"(?:execute|func|handler|run)?\s*:?\s*(?:async\s*)?\(\s*\{([^{}]*)\}", seg):
        names.update(p.split(":")[0].split("=")[0].strip() for p in m.group(1).split(","))
    for m in re.finditer(r"(?:execute|func|handler)\s*:\s*(?:async\s*)?\(?\s*(\w+)\s*\)?\s*=>|async\s*\(\s*(\w+)\s*[,)]", seg):
        base = m.group(1) or m.group(2)
        names.add(base)
        names.update(re.findall(r"\b" + re.escape(base) + r"\s*\.\s*(\w+)", seg))
    return sorted(n for n in names if n and re.fullmatch(r"[A-Za-z_$][\w$]*", n))


FIXED_HOST = re.compile(r"""f?[`'"]https?://[\w.-]+""")
USER_CONTENT_PATH = re.compile(r"(?i)/(?:issues|comments|pulls|discussions|messages|posts|reviews|search|tweets|feed|rss|"
                               r"threads|tickets|mail|inbox|chat)\b")
COMMENT = re.compile(r"(?m)(?:^|[ \t;])(?:#|//)[^\n]*$")


DOCSTRING = re.compile(r'"""[\s\S]*?"""|' + r"'''[\s\S]*?'''|\bdescription\s*[:=]\s*(['\"`])(?:\\.|(?!\1)[^\\\n])*\1")


def _code_only(text: str) -> str:
    """Without docstrings, tool descriptions and comments: the words there describe, they do not do.
    Ordinary strings stay, since SQL text and URLs say what a call reads."""
    return COMMENT.sub("", DOCSTRING.sub('""', text))


STRING = re.compile(r"""(['"`])(?:\\.|(?!\1)[^\\\n])*\1""")


def _uses(call_args: str, params: List[str]) -> bool:
    # words inside a string literal are not the variable ("... WHERE name=?"), interpolations ({path}, ${q}) are
    code = STRING.sub(lambda m: " " + " ".join(re.findall(r"\{([^{}]*)\}", m.group(0))) + " ", call_args)
    return any(re.search(r"(?<![\w.])" + re.escape(p) + r"\b", code) for p in params)


def _call_args(body: str, m: "re.Match[str]") -> str:
    """The text of the call's argument list (or the rest of the line for a template literal)."""
    open_at = body.rfind("(", m.start(), m.end())
    if open_at < 0:
        nl = body.find("\n", m.end())
        return body[m.end():len(body) if nl < 0 else nl]
    close = _close(body, open_at)
    return body[open_at:close + 1 if close > 0 else min(len(body), open_at + 400)]


def _tainted_locals(body: str, params: List[str]) -> List[str]:
    """Names assigned from a parameter inside the body (`cmd = f"ls {path}"`, `const url = base + q`)."""
    out = list(params)
    for _ in range(2):
        for m in re.finditer(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]*)?=(?!=)([^\n]*)", body):
            if m.group(1) not in out and _uses(m.group(2), out):
                out.append(m.group(1))
    return out


def _blank(text: str) -> str:
    """Docstrings, tool descriptions and comments replaced by spaces, so positions still line up with the code."""
    def space(m: "re.Match[str]") -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    return COMMENT.sub(space, DOCSTRING.sub(space, text))


Def = Tuple[str, str, List[str]]  # file, body, params


class AgentMap:
    def __init__(self, project: Project):
        self.p = project
        self.tools: List[Tool] = []
        self.defs: Dict[str, List[Def]] = {}  # function or class name -> every definition in the project
        self.registrations: List[Tuple[str, Set[str]]] = []  # (file, names handed to one agent)

    # ------------------------------------------------------------ discovery
    def build(self) -> "AgentMap":
        files = [sf for sf in self.p.files if sf.text and not sf.is_test and sf.kind in ("py", "js")]
        if not any(re.search(r"tool|Tool", sf.text or "") for sf in files):
            return self
        for sf in files:
            text = sf.text or ""
            if sf.kind == "py":
                for m in PY_DEF.finditer(text):
                    body = _py_body(text, m.start(2) - len("def "))
                    self.defs.setdefault(m.group(2), []).append((sf.rel, body, _py_params(body[:body.find(":\n") + 1 or 200])))
            else:
                for m in JS_FUNC.finditer(text):
                    name = m.group(1) or m.group(2)
                    brace = text.find("{", m.end() - 1)
                    close = _close(text, brace) if 0 <= brace < m.end() + 200 else -1
                    if close > 0:
                        sig = text[m.start():brace]
                        self.defs.setdefault(name, []).append((sf.rel, text[m.start():close + 1], _js_params(sig + "{}")))
            for m in REGISTRATION.finditer(_blank(text)):
                listed = m.group(1) or m.group(2) or m.group(3) or ""
                names = set(re.findall(r"(?<![\w.'\"])([A-Za-z_$][\w$]*)\s*(?:\(\s*\))?\s*(?=,|$|\.)", listed.strip()))
                if names:
                    self.registrations.append((sf.rel, names))
        for sf in files:
            if sf.kind == "py":
                self._py_tools(sf)
                self._py_class_tools(sf)
            else:
                self._js_tools(sf)
        for t in self.tools:
            self._classify(t)
        return self

    def _py_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        for m in PY_TOOL_DECORATOR.finditer(text):
            def_at = text.rfind("def", m.start(), m.end())
            body = _py_body(text, def_at)
            sig_end = body.find(":\n")
            params = _py_params(body[:sig_end + 1 if sig_end > 0 else 300])
            header = text[m.start():def_at]
            obj = re.search(r"@(\w+)\s*\.\s*(?:tool|tool_plain)\b", header)
            self.tools.append(Tool(m.group(1), sf.rel, sf.line_at(def_at), params, body, header=header,
                                   ident=m.group(1), bound=f"{sf.rel}:{obj.group(1)}" if obj else ""))

    def _py_class_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        for m in PY_TOOL_CLASS.finditer(text):
            cls = _py_body(text, m.start(2) - len("class "))
            run = PY_RUN_METHOD.search(cls)
            if run is None:
                continue
            body = _py_body(cls, run.start(1) - len("def "))
            sig_end = body.find(":\n")
            params = _py_params(body[:sig_end + 1 if sig_end > 0 else 300])
            named = re.search(r"(?m)^[ \t]+name[ \t]*(?::[^=\n]*)?=[ \t]*['\"]([\w.-]+)", cls)
            self.tools.append(Tool(named.group(1) if named else m.group(2), sf.rel, sf.line_at(m.start(2)), params, body,
                                   header=cls[:400], ident=m.group(2)))
            self.defs.setdefault(m.group(2), []).append((sf.rel, body, params))  # `BashTool().execute(command=cmd)`

    def _js_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        for m in finditer(JS_TOOL_CALL, text):
            close = _close(text, m.end() - 1)
            if close < 0:
                continue
            seg = text[m.start():close + 1]
            if not re.search(r"\b(?:execute|func|handler)\s*:|=>|\bfunction\b", seg):
                continue
            before = text[max(0, m.start() - 80):m.start()]
            var = re.search(r"(\w+)\s*[:=]\s*(?:await\s*)?$", before)
            obj = re.search(r"(\w+)\s*$", before) if seg.startswith(".") else None
            name_m = (re.search(r"^\.\s*(?:tool|registerTool|addTool)\s*\(\s*['\"]([\w.-]+)", seg)
                      or re.search(r"\bname\s*:\s*['\"]([\w.-]+)", seg) or var)
            name = name_m.group(1) if name_m else f"tool@{sf.line_at(m.start())}"
            self.tools.append(Tool(name, sf.rel, sf.line_at(m.start()), _js_params(seg), seg,
                                   ident=var.group(1) if var else name, bound=f"{sf.rel}:{obj.group(1)}" if obj else ""))

    # ------------------------------------------------------------ resolution
    def _resolve(self, name: str, caller: str) -> Optional[Def]:
        """The definition a call in `caller` reaches: one in the same file, else the one its imports name (aliases
        included), else the only one in the project. Two candidates and no import to choose between them: unresolved."""
        cands = self.defs.get(name, [])
        sf = self.p.get(caller)
        text = (sf.text or "") if sf is not None else ""
        real, module = name, ""
        m = re.search(r"(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+[^\n]*?\b(\w+)[ \t]+as[ \t]+" + re.escape(name) + r"\b", text) \
            or re.search(r"\bimport\s*\{[^}]*?\b(\w+)\s+as\s+" + re.escape(name) + r"\b[^}]*\}\s*from\s*['\"]([^'\"]+)", text)
        if m:
            module, real = (m.group(1), m.group(2)) if m.re.pattern.startswith("(?m)") else (m.group(2), m.group(1))
            cands = self.defs.get(real, [])
        same = [d for d in cands if d[0] == caller]
        if same:
            return same[0]
        if not module:
            m2 = re.search(r"(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+[^\n]*\b" + re.escape(name) + r"\b", text) \
                or re.search(r"\bimport\s*\{[^}]*\b" + re.escape(name) + r"\b[^}]*\}\s*from\s*['\"]([^'\"]+)", text)
            module = m2.group(1) if m2 else ""
        if module:
            tail = module.lstrip("./").replace(".", "/") if not module.startswith(".") or "/" not in module \
                else module.lstrip("./")
            hit = [d for d in cands if re.search(r"(?:^|/)" + re.escape(tail) + r"(?:/__init__)?\.(?:py|[cm]?[jt]sx?)$", d[0])]
            if len(hit) == 1:
                return hit[0]
        return cands[0] if len(cands) == 1 else None

    def _expand(self, t: Tool, body: str, file: str, params: List[str], depth: int = 0) -> List[Tuple[str, str, List[str]]]:
        """The tool body plus project functions it calls with model-chosen arguments (two levels, resolved by import)."""
        out = [(body, file, params)]
        if depth >= 2:
            return out
        for m in re.finditer(r"(?<![\w.])(\w+)\s*\(", body):
            if m.group(1) == t.ident:
                continue
            target = self._resolve(m.group(1), file)
            if target is None or target[1] is body:
                continue
            args = _call_args(body, m)
            if m.group(1)[:1].isupper():  # `Tool().execute(x=param)`: the arguments go to the method, on the same line
                line_end = body.find("\n", m.end())
                args = body[m.start():len(body) if line_end < 0 else line_end]
            callee_params = target[2] if _uses(args, params) else []
            out += self._expand(t, target[1], target[0], callee_params, depth + 1)
        return out

    def _confines(self, helper: str, file: str) -> bool:
        """A project helper counts as path confinement only when its own code confines the path."""
        if KNOWN_CONFINE.match(helper + "("):
            return True
        d = self._resolve(helper, file)
        if d is None:
            return False
        body = _blank(d[1])
        rejects = bool(CONFINE_PRIMITIVE.search(body)) and bool(re.search(r"\b(?:raise|throw|return\s+None|abort)\b", body))
        strips = bool(SAFE_CHARS.search(d[1]) or re.search(r"\bbasename\s*\(|\.\s*name\b", body))
        return rejects or strips

    # ------------------------------------------------------------ classification
    def _guards_for(self, t: Tool, cap: str, code: str, file: str, pos: int, args: str, tainted: List[str]) -> List[str]:
        """The guards that protect this one action: nothing else in the tool counts."""
        found = []
        before = code[:pos]
        # approval: a flag on the tool, or an approval call that runs before this action (in a helper's body, any
        # approval in the tool itself runs before the helper is called)
        in_helper = code != _blank(t.body)
        if APPROVAL_FLAG.search(_blank(t.header)) or APPROVAL_CALL.search(before) or \
                (in_helper and APPROVAL_CALL.search(_blank(t.body))):
            found.append("approval")
        used = [v for v in tainted if _uses(args, [v])]
        # and the values those came from: `skill_dir = BASE / slug` after `slug = sanitize(name)` checks skill_dir too
        assigned = re.findall(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]*)?=(?!=)([^\n]*)", before)
        for _ in range(3):
            used += [w for name, rhs in assigned if name in used
                     for w in re.findall(r"[A-Za-z_]\w*", STRING.sub("", rhs)) if w in tainted and w not in used]
        for m in ALLOWLISTED.finditer(before):
            line = before[before.rfind("\n", 0, m.start()) + 1:m.end() + 80]
            if any(_uses(line, [v]) for v in used):
                found.append("allowlist")
                break
        if cap in ("shell", "code") and SANDBOX.search(code):
            found.append("sandbox")
        if cap == "file write":
            # a value the path came from was checked: x.resolve().is_relative_to(base), or x = safe_path(...)
            for m in CONFINE_PRIMITIVE.finditer(before):
                line = before[before.rfind("\n", 0, m.start()) + 1:m.end() + 120]
                if any(_uses(line, [v]) for v in used):
                    found.append("path confinement")
                    break
            else:
                for m in re.finditer(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*=[ \t]*(?:await[ \t]+)?(\w+)[ \t]*\(", before):
                    if m.group(1) in used and self._confines(m.group(2), file):
                        found.append("path confinement")
                        break
        return found

    def _classify(self, t: Tool) -> None:
        for body, file, params in self._expand(t, t.body, t.file, t.params):
            code = _blank(body)
            tainted = _tainted_locals(body, params)
            for cap, rx in ACTIONS:
                for m in rx.finditer(code):
                    args = _call_args(body, m)
                    if cap == "database" and re.search(r"execute|query|raw|sql|Unsafe", m.group(0)):
                        # a fixed statement with bound parameters (`execute("... WHERE id = ?", (name,))`) is safe; a
                        # statement the model writes (SQL, KQL, Cypher), in any argument, is the action
                        first = args[1:].split(",")[0].strip() if args.startswith("(") else args
                        if STRING.fullmatch(first) and not re.search(r"[{]", first):
                            continue
                    if not (tainted and _uses(args, tainted)):
                        continue
                    # the object written to counts too: `target.write_text(data)` writes where `target` points
                    recv = re.search(r"([\w.\[\]'\"]+)\s*$", code[code.rfind("\n", 0, m.start()) + 1:m.start()])
                    guards = self._guards_for(t, cap, code, file, m.start(), (recv.group(1) if recv else "") + args, tainted)
                    if cap not in t.actions or (t.guards.get(cap) and not guards):  # the weakest call decides
                        t.actions[cap] = m.group(0).strip(" (")
                        t.guards[cap] = guards
            for m in NETWORK.finditer(code):
                args = _call_args(body, m)
                first = args[1:].split(",")[0] if args.startswith("(") else args
                if not (tainted and _uses(first, tainted)):
                    continue
                fixed = bool(FIXED_HOST.match(first.strip()))
                if not fixed:  # a fixed host is not a destination the model chooses
                    guards = self._guards_for(t, "egress", code, file, m.start(), first, tainted)
                    if not t.egress or (t.egress_guarded and not guards):
                        t.egress, t.egress_guarded = m.group(0).strip(" ("), bool(guards)
                # an upload (POST/PUT) sends data out; only a read brings content back to the model, and from a fixed
                # host only when it serves what other people wrote (issues, comments, messages, posts, search results)
                sends = re.search(r"(?i)\b(?:post|put|patch)\b|method\s*:\s*['\"](?:POST|PUT|PATCH)", m.group(0) + args)
                if not sends and (not fixed or USER_CONTENT_PATH.search(first)):
                    t.untrusted = t.untrusted or f"the response of {m.group(0).strip(' (')} ({first.strip()[:60]})"
            for m in re.finditer(r"(?i)\b(?:to|recipients?|channel|to_emails?|phone)['\"]?\s*\]?\s*[:=]\s*\[?\s*(\w+)", code):
                if m.group(1) in tainted and ACTIONS[4][1].search(code) and not t.egress:
                    t.egress = "a message to a model-chosen recipient"
                    t.egress_guarded = bool(self._guards_for(t, "egress", code, file, m.start(), m.group(1), tainted))
            src = UNTRUSTED_SOURCE.search(code)
            if src and not t.untrusted:
                t.untrusted = src.group(0).strip(" (")
            priv = PRIVATE_READ.search(code)
            if priv and not t.private:
                t.private = priv.group(0).strip(" (")
            for m in FILE_READ.finditer(code):
                if not t.private and tainted and _uses(_call_args(code, m), tainted) and \
                        not re.search(r"['\"][wax]b?\+?['\"]", _call_args(code, m)):
                    t.private = f"a file or secret the model names ({m.group(0).strip(' ([')})"

    # ------------------------------------------------------------ agents
    def _package(self, rel: str) -> str:
        """The nearest directory with a manifest."""
        parts = rel.split("/")[:-1]
        for i in range(len(parts), 0, -1):
            d = "/".join(parts[:i])
            if any(self.p.get(f"{d}/{m}") is not None for m in MANIFESTS):
                return d
        return ""

    def agents(self) -> List[Tuple[List[Tool], bool]]:
        """Groups of tools one agent can call, and whether that was verified. Verified: tools listed together where an
        agent is built (`Agent(tools=[...])`, `generateText({ tools })`) or bound to one agent or server object
        (`@agent.tool`, `server.tool(...)`). Tools with no registration found are grouped by package, unverified."""
        groups: List[Tuple[List[Tool], bool]] = []
        placed: Set[int] = set()
        by_pkg: Dict[str, List[Tool]] = {}
        for t in self.tools:
            by_pkg.setdefault(self._package(t.file), []).append(t)
        for pkg, tools in by_pkg.items():
            reg = [(f, names) for f, names in self.registrations if self._package(f) == pkg]
            for _f, names in reg:
                members = [t for t in tools if t.ident in names or t.name in names]
                if members:
                    groups.append((members, True))
                    placed.update(id(t) for t in members)
            bound: Dict[str, List[Tool]] = {}
            for t in tools:
                if t.bound:
                    bound.setdefault(t.bound, []).append(t)
            for members in bound.values():
                groups.append((members, True))
                placed.update(id(t) for t in members)
            rest = [t for t in tools if id(t) not in placed]
            if len(rest) > 1 or (rest and not groups):
                groups.append((rest, False))
        return groups

    def chains(self) -> List[Finding]:
        out: List[Finding] = []
        seen: Set[Tuple[str, str, int]] = set()
        for tools, verified in self.agents():
            for f in self._chains(tools, verified):
                if (f.rule_id, f.file, f.line) not in seen:
                    seen.add((f.rule_id, f.file, f.line))
                    out.append(f)
        return out

    def _chains(self, tools: List[Tool], verified: bool) -> List[Finding]:
        out: List[Finding] = []
        sources = [t for t in tools if t.untrusted]
        if not sources:
            return out
        scope = "" if verified else (" These tools are in the same package; that one agent is given both could not "
                                     "be verified.")
        for t in tools:
            danger = t.unguarded()
            if not danger:
                continue
            src = next((s for s in sources if s is not t), sources[0])
            caps = ", ".join(f"{c} ({call})" for c, call in danger.items())
            sev = "critical" if SEVERE & set(danger) else "high"
            protected = {c: g for c, g in t.guards.items() if g}
            steps = [{"step": "untrusted content", "tool": src.name, "file": src.file, "line": src.line, "via": src.untrusted},
                     {"step": "model chooses the arguments", "tool": t.name, "file": t.file, "line": t.line},
                     {"step": "action", "capabilities": danger, "guards": "none"}]
            f = Finding("LLM029", t.file, t.line,
                        f"Untrusted content can drive tool `{t.name}`: `{src.name}` ({src.file}:{src.line}) returns "
                        f"{src.untrusted} to the model, and `{t.name}` passes a model-chosen argument to {caps} with no "
                        "approval step, allowlist, path check or sandbox on that call." + scope, sev)
            f.evidence = {"chain": steps, "same_agent": "verified" if verified else "unverified",
                          "guarded_elsewhere_in_tool": protected}
            if not verified:
                f.confidence = "medium"
            out.append(f)
        private = [t for t in tools if t.private]
        egress = [t for t in tools if t.egress and not t.egress_guarded]
        if private and egress:
            e, p = egress[0], private[0]
            src = next((s for s in sources if s is not e), sources[0])
            f = Finding("LLM030", e.file, e.line,
                        f"This agent has all three parts of a data-exfiltration path: `{src.name}` returns untrusted "
                        f"content ({src.untrusted}), `{p.name}` ({p.file}:{p.line}) reads private data ({p.private}), and "
                        f"`{e.name}` sends data to a destination the model chooses ({e.egress}). A prompt injection in "
                        "that content can ask the model to read the data and send it there; the model relays it, so "
                        "the flow is not visible in the code." + scope, "high")
            f.evidence = {"chain": [{"step": "untrusted content", "tool": src.name, "file": src.file, "line": src.line},
                                    {"step": "private data", "tool": p.name, "file": p.file, "line": p.line},
                                    {"step": "egress", "tool": e.name, "file": e.file, "line": e.line, "via": e.egress}],
                          "kind": "capability combination", "same_agent": "verified" if verified else "unverified"}
            f.confidence = "medium"
            out.append(f)
        return out


def run(project: Project, emit: Emit) -> None:
    amap = AgentMap(project).build()
    for f in amap.chains():
        sf = project.get(f.file)
        if sf is not None:
            f.snippet = sf.line(f.line).strip()[:200]
        emit(f)


def inventory(project: Project) -> Dict[str, object]:
    amap = AgentMap(project).build()
    return {"tools": [t.to_dict() for t in amap.tools], "chains": [
        {"rule_id": f.rule_id, "severity": f.severity, "file": f.file, "line": f.line, "message": f.message,
         "evidence": f.evidence} for f in amap.chains()]}


def render(inv: Dict[str, object]) -> str:
    tools = cast(List[dict], inv["tools"])
    if not tools:
        return "No agent tools found.\n"
    lines = [f"{len(tools)} agent tools"]
    for t in tools:
        what = ", ".join(f"{k} via {v}" for k, v in t["actions"].items()) or "no dangerous action"
        extra = [x for x in (f"reads untrusted: {t['reads_untrusted']}" if t["reads_untrusted"] else "",
                             f"reads private: {t['reads_private']}" if t["reads_private"] else "",
                             f"sends out: {t['sends_out']}" if t["sends_out"] else "") if x]
        guard = f" [guards: {', '.join(t['guards'])}]" if t["guards"] else ""
        lines.append(f"  {t['name']}  {t['file']}:{t['line']}  {what}{guard}")
        lines += [f"      {x}" for x in extra]
    chains = cast(List[dict], inv["chains"])
    lines.append(f"{len(chains)} chains" if chains else "No untrusted-content-to-action chain found.")
    lines += [f"  [{c['severity'].upper()}] {c['rule_id']} {c['file']}:{c['line']} {c['message']}" for c in chains]
    return "\n".join(lines) + "\n"
