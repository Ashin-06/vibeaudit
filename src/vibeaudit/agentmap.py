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
from typing import Callable, Dict, List, Set, Tuple, cast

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
    ("database", re.compile(r"\.\s*(?:execute|executemany|executescript|query|raw|sql|\$executeRawUnsafe|\$queryRawUnsafe)\s*\("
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
FILE_READ = re.compile(r"\bopen\s*\(|\.\s*read_(?:text|bytes)\s*\(|\breadFile(?:Sync)?\s*\(|\bPath\s*\(|\bgetenv\s*\("
                       r"|\benviron\s*\.\s*get\s*\(|\benviron\s*\[|\bprocess\s*\.\s*env\s*\[")
# guards that make a dangerous tool safe enough to stop reporting it
APPROVAL = re.compile(r"(?i)needs_?approval\s*[=:]\s*(?:True|true|lambda|async|\w)|require[sd]?_?approval|human_in_the_loop|"
                      r"\binterrupt\s*\(|(?<![\w.])input\s*\(|\bconfirm\s*\(|ask_?human|await_?approval|approve\w*\s*\(")
CONFINED = re.compile(r"\bis_relative_to\s*\(|\bcommonpath\s*\(|\.\s*startswith\s*\(\s*(?:str\s*\()?\s*\w*(?:base|root|dir|BASE|ROOT|DIR)"
                      r"|\.\s*startsWith\s*\(\s*\w*(?:base|root|dir|Base|Root|Dir|BASE|ROOT|DIR)|\bpath\s*\.\s*relative\s*\("
                      # the project's own confinement helper: safe_path(), _sanitize_name(), secure_filename(), ...
                      r"|\b_?(?:safe_?(?:join|path|resolve)|sanitize_?\w{0,30}|secure_filename|validate_?\w{0,20}path|"
                      r"ensure_?(?:inside|within)\w{0,20}|resolve_?(?:inside|within|safe)\w{0,20})\s*\(")
ALLOWLISTED = re.compile(r"(?i)\bin\s+(?:\w{1,40}\.){0,3}\w{0,30}(?:allow|safe|permit|whitelist)"
                         r"|(?:allow|safe|permit|whitelist)\w{0,30}\s*\.\s*(?:includes|has|contains|__contains__)\s*\("
                         r"|\b(?:allowed|safe)_?\w{0,30}\s*\[")
SANDBOX = re.compile(r"(?i)\be2b\b|\bSandbox\s*\(|\bdocker\b|\bfirejail\b|\bnsjail\b|\bpyodide\b|\bgvisor\b")

GUARD_NAMES = {"approval": APPROVAL, "path confinement": CONFINED, "allowlist": ALLOWLISTED, "sandbox": SANDBOX}
SEVERE = {"shell", "code", "payment"}
MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "go.mod", "Cargo.toml")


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
    guards: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "file": self.file, "line": self.line, "params": self.params,
                "actions": self.actions, "reads_untrusted": self.untrusted, "reads_private": self.private,
                "sends_out": self.egress, "guards": self.guards}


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


class AgentMap:
    def __init__(self, project: Project):
        self.p = project
        self.tools: List[Tool] = []
        self.py_defs: Dict[str, Tuple[str, List[str]]] = {}
        self.js_defs: Dict[str, Tuple[str, List[str]]] = {}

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
                    self.py_defs.setdefault(m.group(2), (body, _py_params(body[:body.find(":\n") + 1 or 200])))
            else:
                for m in JS_FUNC.finditer(text):
                    name = m.group(1) or m.group(2)
                    brace = text.find("{", m.end() - 1)
                    close = _close(text, brace) if 0 <= brace < m.end() + 200 else -1
                    if close > 0:
                        sig = text[m.start():brace]
                        self.js_defs.setdefault(name, (text[m.start():close + 1], _js_params(sig + "{}")))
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
            self.tools.append(Tool(m.group(1), sf.rel, sf.line_at(def_at), params, body, header=text[m.start():def_at]))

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
            tool = Tool(named.group(1) if named else m.group(2), sf.rel, sf.line_at(m.start(2)), params, body, header=cls[:400])
            self.tools.append(tool)
            self.py_defs.setdefault(m.group(2), (body, params))  # `BashTool().execute(command=cmd)` follows into it

    def _js_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        for m in finditer(JS_TOOL_CALL, text):
            close = _close(text, m.end() - 1)
            if close < 0:
                continue
            seg = text[m.start():close + 1]
            if not re.search(r"\b(?:execute|func|handler)\s*:|=>|\bfunction\b", seg):
                continue
            name_m = (re.search(r"^\.\s*(?:tool|registerTool|addTool)\s*\(\s*['\"]([\w.-]+)", seg)
                      or re.search(r"\bname\s*:\s*['\"]([\w.-]+)", seg)
                      or re.search(r"(\w+)\s*[:=]\s*(?:await\s*)?$", text[max(0, m.start() - 80):m.start()]))
            name = name_m.group(1) if name_m else f"tool@{sf.line_at(m.start())}"
            self.tools.append(Tool(name, sf.rel, sf.line_at(m.start()), _js_params(seg), seg))

    # ------------------------------------------------------------ classification
    def _expand(self, t: Tool, body: str, params: List[str], depth: int = 0) -> List[Tuple[str, List[str]]]:
        """The tool body plus project functions it calls with model-chosen arguments (two levels)."""
        out = [(body, params)]
        if depth >= 2:
            return out
        defs = self.py_defs if t.file.endswith(".py") else self.js_defs
        for m in re.finditer(r"(?<![\w.])(\w+)\s*\(", body):
            target = defs.get(m.group(1))
            if target is None or target[0] is body or m.group(1) == t.name:
                continue
            args = _call_args(body, m)
            if m.group(1)[:1].isupper():  # `Tool().execute(x=param)`: the arguments go to the method, on the same line
                line_end = body.find("\n", m.end())
                args = body[m.start():len(body) if line_end < 0 else line_end]
            callee_params = target[1] if _uses(args, params) else []
            out += self._expand(t, target[0], callee_params, depth + 1)
        return out

    def _classify(self, t: Tool) -> None:
        guards_text = t.header + t.body
        for body, params in self._expand(t, t.body, t.params):
            guards_text += body
            tainted = _tainted_locals(body, params)
            for cap, rx in ACTIONS:
                for m in rx.finditer(body):
                    args = _call_args(body, m)
                    if cap == "database" and re.search(r"execute|query|raw|sql|Unsafe", m.group(0)):
                        # a fixed statement with bound parameters (`execute("... WHERE id = ?", (name,))`) is safe; a
                        # statement the model writes (SQL, KQL, Cypher), in any argument, is the action
                        first = args[1:].split(",")[0].strip() if args.startswith("(") else args
                        if STRING.fullmatch(first) and not re.search(r"[{]", first):
                            continue
                    if tainted and _uses(args, tainted) and cap not in t.actions:
                        t.actions[cap] = m.group(0).strip(" (")
            for m in NETWORK.finditer(body):
                args = _call_args(body, m)
                first = args[1:].split(",")[0] if args.startswith("(") else args
                if not (tainted and _uses(first, tainted)):
                    continue
                fixed = bool(FIXED_HOST.match(first.strip()))
                if not fixed:  # a fixed host is not a destination the model chooses
                    t.egress = t.egress or m.group(0).strip(" (")
                # an upload (POST/PUT) sends data out; only a read brings content back to the model, and from a fixed
                # host only when it serves what other people wrote (issues, comments, messages, posts, search results)
                sends = re.search(r"(?i)\b(?:post|put|patch)\b|method\s*:\s*['\"](?:POST|PUT|PATCH)", m.group(0) + args)
                if not sends and (not fixed or USER_CONTENT_PATH.search(first)):
                    t.untrusted = t.untrusted or f"the response of {m.group(0).strip(' (')} ({first.strip()[:60]})"
            for m in re.finditer(r"(?i)\b(?:to|recipients?|channel|to_emails?|phone)['\"]?\s*\]?\s*[:=]\s*\[?\s*(\w+)", body):
                if m.group(1) in tainted and ACTIONS[4][1].search(body):
                    t.egress = t.egress or "a message to a model-chosen recipient"
            code = _code_only(body)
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
        t.guards = [name for name, rx in GUARD_NAMES.items() if rx.search(guards_text)]

    # ------------------------------------------------------------ chains
    def _package(self, rel: str) -> str:
        """The nearest directory with a manifest: tools of one app, not every app of a monorepo, form an agent."""
        parts = rel.split("/")[:-1]
        for i in range(len(parts), 0, -1):
            d = "/".join(parts[:i])
            if any(self.p.get(f"{d}/{m}") is not None for m in MANIFESTS):
                return d
        return ""

    def chains(self) -> List[Finding]:
        out: List[Finding] = []
        by_pkg: Dict[str, List[Tool]] = {}
        for t in self.tools:
            by_pkg.setdefault(self._package(t.file), []).append(t)
        for tools in by_pkg.values():
            out += self._chains(tools)
        return out

    def _chains(self, tools: List[Tool]) -> List[Finding]:
        out: List[Finding] = []
        sources = [t for t in tools if t.untrusted]
        if not sources:
            return out
        for t in tools:
            danger = {c: call for c, call in t.actions.items()}
            if not danger or t.guards:
                continue
            src = next((s for s in sources if s is not t), sources[0])
            caps = ", ".join(f"{c} ({call})" for c, call in danger.items())
            sev = "critical" if SEVERE & set(danger) else "high"
            steps = [{"step": "untrusted content", "tool": src.name, "file": src.file, "line": src.line, "via": src.untrusted},
                     {"step": "model chooses the arguments", "tool": t.name, "file": t.file, "line": t.line},
                     {"step": "action", "capabilities": danger, "guards": "none"}]
            f = Finding("LLM029", t.file, t.line,
                        f"Untrusted content can drive tool `{t.name}`: `{src.name}` ({src.file}:{src.line}) returns "
                        f"{src.untrusted} to the model, and `{t.name}` passes a model-chosen argument to {caps} with no "
                        "approval step, allowlist, path check or sandbox.", sev)
            f.evidence = {"chain": steps}
            out.append(f)
        private = [t for t in tools if t.private]
        egress = [t for t in tools if t.egress and "approval" not in t.guards and "allowlist" not in t.guards]
        if private and egress:
            e, p = egress[0], private[0]
            src = next((s for s in sources if s is not e), sources[0])
            f = Finding("LLM030", e.file, e.line,
                        f"Prompt injection can exfiltrate data: `{src.name}` returns untrusted content ({src.untrusted}), "
                        f"`{p.name}` ({p.file}:{p.line}) reads private data ({p.private}), and `{e.name}` sends data to a "
                        f"destination the model chooses ({e.egress}).", "high")
            f.evidence = {"chain": [{"step": "untrusted content", "tool": src.name, "file": src.file, "line": src.line},
                                    {"step": "private data", "tool": p.name, "file": p.file, "line": p.line},
                                    {"step": "egress", "tool": e.name, "file": e.file, "line": e.line, "via": e.egress}]}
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
