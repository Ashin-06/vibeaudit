"""Agent chain analysis: what each agent tool can do, what it trusts, and whether untrusted content can drive it.

The per-call rules (LLM005, LLM019, LLM028) look at one tool at a time. This module builds the whole tool inventory
of a project -- Python (LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, FastMCP) and JavaScript/TypeScript
(Vercel AI SDK, MCP servers, LangChain.js) -- and reports two chains with the steps that make them:

LLM029  a tool returns untrusted content to the model (a web page, an email, an issue, search results, retrieved or
        uploaded documents) and another tool passes a model-chosen argument to a shell, code, file-write, database,
        message or payment call with no approval step, allowlist, path confinement or sandbox.
LLM030  the exfiltration trifecta: untrusted content, a tool that reads private data, and a tool that sends data to a
        destination the model chooses. A capability warning: no data flow between the three is traced.

Agents are found by matching the calls that build them (heuristic discovery, `evidence.discovery`) and linked by edge
kind: can_invoke and delegates_to give an agent another agent's tools; returns_context_to and shares_memory_with only
carry context, so untrusted content travels along them without granting authority. Each tool has a qualified identity
(module, scope, name, line), and names in tool lists are resolved through the file's own definitions and imports;
what cannot be traced is recorded as unresolved, never matched by name elsewhere. `evidence.tier` says how strong a
chain is: capability_combination (the parts are present, LLM030 and unverified groups), plausible_path (one agent's
model can carry the content to the action), data_flow_evidence (the tool's own code passes what it read to the action).

JavaScript/TypeScript coverage is narrower than Python: tools are inventoried everywhere, and generateText/streamText/
generateObject/streamObject, `new ...Agent({ tools })` and LangChain.js createReactAgent/createAgent link tools to an
agent (object, array, variable and imported collections), but no handoff, delegation or agent-as-tool edges are built.

`vibeaudit agents PATH` prints the inventory (`--tree` as supervisor -> agents -> tools); the scan reports the chains.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple, TypeVar, cast

from .files import Project, SourceFile
from .guard import finditer
from .model import Finding

Emit = Callable[[Finding], None]
T = TypeVar("T")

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
                              r"(?:Sync)?\s*\(|\b(?:writeFile|appendFile|unlink|rm)(?:Sync)?\s*\(")),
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
    r"|\bconversations[._]history\b|\btavily\w*|\bserp(?:er|api)\w*|\bduckduckgo\b|\bDDGS\b|\bexa\s*\.\s*search\b|\bbing\w*search\b"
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
# Python calls that build an agent, a team of agents or a task (the registration graph, see AgentMap._graph):
# LangGraph (ToolNode, bind_tools, create_react_agent, create_supervisor, create_swarm), OpenAI Agents SDK and
# PydanticAI (Agent, handoffs=, toolsets=), CrewAI (Agent, Crew, Task), smolagents and AutoGen (*Agent)
AGENT_CALL = re.compile(r"\b(\w{0,40}Agent|AgentExecutor|ToolNode|bind_tools|create_\w{0,30}agent|create_supervisor|create_swarm"
                        r"|Crew|Task)\s*\(")
TEAM = ("create_supervisor", "create_swarm")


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
    scope: str = ""  # the def or class it is nested in (a tool factory's body), "" at module level
    env: List[str] = field(default_factory=list)  # environment keys (credentials) its code reads
    action_args: Dict[str, str] = field(default_factory=dict)  # capability -> the arguments of that call
    irreversible: Dict[str, str] = field(default_factory=dict)  # irreversible op category -> call
    irreversible_guarded: bool = False
    provenance_guarded: bool = False
    delegation_guarded: bool = False

    @property
    def module(self) -> str:
        return re.sub(r"(?:/__init__)?\.(?:py|[cm]?[jt]sx?)$", "", self.file).replace("/", ".")

    @property
    def qualname(self) -> str:
        """module:scope.name:line, unique per definition: two tools with one name in two modules never merge."""
        return f"{self.module}:{self.scope + '.' if self.scope else ''}{self.ident or self.name}:{self.line}"

    def unguarded(self) -> Dict[str, str]:
        return {c: call for c, call in self.actions.items() if not self.guards.get(c)}

    def to_dict(self) -> dict:
        return {"id": self.qualname, "name": self.name, "module": self.module, "file": self.file, "line": self.line,
                "params": self.params,
                "actions": self.actions, "reads_untrusted": self.untrusted, "reads_private": self.private,
                "sends_out": self.egress, "guards": sorted({g for gs in self.guards.values() for g in gs}),
                "credentials": self.env, "irreversible": self.irreversible,
                "irreversible_guarded": self.irreversible_guarded, "provenance_guarded": self.provenance_guarded}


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

# How two agents are connected. Only can_invoke and delegates_to give an agent another agent's tools (authority);
# every kind carries context, so untrusted content travels along all of them (context flow).
#   can_invoke          A calls B as a tool (`b.as_tool()`, a tool that runs `b.run(...)`): A writes B's input
#   delegates_to        A hands work to B (handoffs=, a supervisor and its members, CrewAI allow_delegation)
#   returns_context_to  A's output becomes B's context (an agent-as-tool result, a delegated result, task context)
#   shares_memory_with  A and B read and write the same memory (CrewAI memory=True, one store or checkpointer)
AUTHORITY = ("can_invoke", "delegates_to")
TIER_DATA_FLOW = "data_flow_evidence"
TIER_PLAUSIBLE = "plausible_path"
TIER_CAPABILITY = "capability_combination"
TIER_LABELS = {
    TIER_DATA_FLOW: "data-flow evidence (context/argument transfer traced)",
    TIER_PLAUSIBLE: "plausible path (shared agent or delegation link, no variable-level data flow traced)",
    TIER_CAPABILITY: "capability combination only (co-located capabilities, no data flow proved)",
}
JS_AGENT_CALL = re.compile(r"\b(generateText|streamText|generateObject|streamObject|createReactAgent|createAgent"
                           r"|createToolCallingAgent|createSupervisor)\s*\(|\bnew\s+(\w{0,40}Agent)\s*\(")
DELEGATION_GUARD = re.compile(
    r"(?i)\b(?:require_?perm\w*|check_?role|verify_?scope|check_?auth\w*|authori[sz]e\w*|allowed_?callers"
    r"|authori[sz]ed_?agents|human_?in_the_?loop|approval_?token)\s*(?:\(|[=:])"
)
CONFIRMATION_GUARD = re.compile(
    r"(?i)\b(?:confirmed?|approved?|dry_?run|require_?confirmation|ask_?confirmation|approval_?token|verify_?approval)\b"
)
PROVENANCE_GUARD = re.compile(
    r"(?i)\b(?:untrusted|treat_?as_?data|prompt_?guard|detect_?injection|strip_?instructions|sanitize_?untrusted)\b"
    r"|</?untrusted|</?data>"
)
IRREVERSIBLE_ACTIONS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("payment", re.compile(
        r"(?i)\bstripe\s*\.\s*(?:Refund|Charge|PaymentIntent|Transfer|Payout|refunds|charges|paymentIntents|"
        r"transfers|payouts)\s*\.\s*(?:create|confirm|capture)\s*\(|\b(?:paypal|braintree|adyen|square)\w*\s*\.\s*\w+\s*\.\s*"
        r"(?:create|refund|capture|transfer|disburse)\w*\s*\("
    )),
    ("destructive_delete", re.compile(
        r"(?i)\bshutil\s*\.\s*rmtree\s*\(|\bfs(?:\s*\.\s*promises)?\s*\.\s*(?:rm|rmdir|unlink)(?:Sync)?\s*\("
        r"|\b(?:DROP|TRUNCATE)\s+(?:TABLE|DATABASE|SCHEMA)\b"
        r"|\b(?:delete_?(?:user|account|organi[sz]ation|tenant|workspace|bucket|project)|terminate_?instances"
        r"|purge_?all|bulk_?delete|destroy_?all)\s*\("
    )),
    ("privilege_grant", re.compile(
        r"(?i)\b(?:grant_?role|set_?iam_?policy|attach_?role_?policy|add_?admin|elevate_?privileges|assign_?role)\s*\("
    )),
]
ENV_KEY = re.compile(r"""\benviron\s*(?:\[|\.\s*get\s*\()\s*['"](\w+)|\bgetenv\s*\(\s*['"](\w+)"""
                     r"""|\bprocess\s*\.\s*env\s*(?:\.\s*(\w+)|\[\s*['"](\w+))""")
PY_SCOPE = re.compile(r"(?m)^([ \t]*)(?:async[ \t]+)?(def|class)[ \t]+(\w+)")
PY_FROM = re.compile(r"(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]{0,2000}\)|[^\n]*)")
PY_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+(\w+)[ \t]*$")
JS_IMPORT = re.compile(r"\bimport[ \t]+(?:type[ \t]+)?([\w$*{][^;'\"]{0,400}?)[ \t\n]*from[ \t]*['\"]([^'\"\n]+)['\"]")
JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
KEYWORDS = {"True", "False", "None", "lambda", "for", "in", "if", "else", "and", "or", "not", "true", "false", "null",
            "undefined", "new", "await", "async", "function", "return"}


@dataclass
class Node:
    """An agent (or a team, crew or task) found where it is built, the tools it is given and its edges to other
    nodes by kind (see AUTHORITY). Found by matching constructor calls (heuristic discovery, not an import-checked
    call graph)."""
    name: str
    file: str
    line: int
    kind: str  # agent, team, crew, task
    args: Dict[str, str]  # keyword -> expression; positional arguments under "0", "1", ...
    pos: int = 0
    end: int = 0
    tools: List[Tool] = field(default_factory=list)
    edges: Dict[str, Set[str]] = field(default_factory=dict)  # kind -> node keys
    unresolved: List[str] = field(default_factory=list)  # names in its tool list nothing could be traced to

    def out(self, *kinds: str) -> Set[str]:
        return {k for kind in kinds for k in self.edges.get(kind, set())}


def _split_args(inner: str, js: bool = False) -> Dict[str, str]:
    """Top-level arguments of a call: keyword -> expression, positional ones keyed "0", "1", ... With js, the
    properties of an object literal (`{ model, tools: x, ...rest }`; a shorthand property maps to its own name)."""
    inner = STRING.sub('""', inner)
    parts, depth, start = [], 0, 0
    for i, c in enumerate(inner):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(inner[start:i])
            start = i + 1
    parts.append(inner[start:])
    out: Dict[str, str] = {}
    pos = 0
    for part in parts:
        m = re.match(r"\s*(\w+)\s*:(?!:)\s*" if js else r"\s*(\w+)\s*=(?!=)\s*", part)
        if m:
            out[m.group(1)] = part[m.end():].strip()
        elif js and re.fullmatch(r"\s*[\w$]+\s*", part):
            out[part.strip()] = part.strip()
        elif part.strip():
            out[str(pos)] = part.strip()
            pos += 1
    return out


def _uniq(tools: List[Tool]) -> List[Tool]:
    return list({id(t): t for t in tools}.values())


def _statement(text: str, start: int) -> str:
    """The expression from `start` to the end of its line, continued while brackets are open (50 lines at most)."""
    end = start
    for _ in range(50):
        nl = text.find("\n", end)
        end = len(text) if nl < 0 else nl
        seg = text[start:end]
        if nl < 0 or seg.count("(") + seg.count("[") + seg.count("{") <= seg.count(")") + seg.count("]") + seg.count("}"):
            break
        end += 1
    return text[start:end]


def _py_scopes(text: str) -> Dict[int, str]:
    """Position of each `def`/`class` keyword -> the name of the def or class it is nested in ("" at module level)."""
    out: Dict[int, str] = {}
    stack: List[Tuple[int, str]] = []
    for m in PY_SCOPE.finditer(text):
        indent = len(m.group(1).expandtabs(4))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        out[m.start(2)] = stack[-1][1] if stack else ""
        stack.append((indent, m.group(3)))
    return out


_READ_APPROVAL_ARG = re.compile(r"""(?i)\b(?:read|list|view|fetch|search|get|lookup|query)(?:_[a-z0-9_]+)?\b""")
_ACTION_CAP_WORDS: Dict[str, Tuple[str, ...]] = {
    "shell": ("shell", "cmd", "command", "exec", "run", "bash", "sh", "subprocess"),
    "code": ("code", "eval", "exec", "script", "python", "js"),
    "file write": ("write", "file", "path", "save", "edit", "delete", "rm", "unlink", "mkdir"),
    "database": ("sql", "db", "database", "query", "delete", "update", "insert", "drop", "table"),
    "payment": ("pay", "payment", "charge", "refund", "transfer", "payout", "stripe"),
    "message": ("mail", "email", "message", "send", "notify", "chat", "sms", "post"),
}


def _dominating_before(code: str, pos: int, is_py: bool) -> str:
    """Return statements/headers preceding `pos` on the control-flow path reaching `pos`, skipping closed sibling blocks."""
    prefix = code[:pos]
    if is_py:
        ln_start = prefix.rfind("\n") + 1
        cur_line = prefix[ln_start:]
        action_indent = len(cur_line.expandtabs(4)) - len(cur_line.lstrip(" \t").expandtabs(4))
        cur_indent = action_indent
        skip_if_chain = False
        kept: List[str] = []
        for raw_ln in reversed(prefix[:ln_start].splitlines()):
            stripped = raw_ln.lstrip(" \t")
            if not stripped:
                continue
            ind = len(raw_ln[:len(raw_ln) - len(stripped)].expandtabs(4))
            if ind > cur_indent:
                continue
            if ind == cur_indent:
                if re.match(r"^(?:elif\b|else\s*:|except\b|finally\s*:)", stripped):
                    skip_if_chain = True
                    continue
                if skip_if_chain and re.match(r"^(?:if\b|try\b)", stripped):
                    skip_if_chain = False
                    continue
            else:
                skip_if_chain = False
                cur_indent = ind
            kept.append(raw_ln)
        return ("\n".join(reversed(kept)) + ("\n" if kept else "") + cur_line)
    # JS/TS: exclude closed `{ ... }` sibling blocks before `pos`
    out_chars: List[str] = []
    depth = 0
    for ch in reversed(prefix):
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth > 0:
                depth -= 1
            else:
                out_chars.append(ch)
        elif depth == 0:
            out_chars.append(ch)
    return "".join(reversed(out_chars))


def _approval_call_guards(dom_before: str, cap: str, used: List[str]) -> bool:
    """True when a dominating approval primitive protects this mutating/dangerous action."""
    cap_words = _ACTION_CAP_WORDS.get(cap, (cap,))
    for m in APPROVAL_CALL.finditer(dom_before):
        call_txt = m.group(0).lower()
        if "interrupt" in call_txt or "human_in_the_loop" in call_txt:
            return True
        ln_start = dom_before.rfind("\n", 0, m.start()) + 1
        ln_end = dom_before.find("\n", m.end())
        stmt = dom_before[ln_start:len(dom_before) if ln_end < 0 else ln_end]
        tail = dom_before[ln_start:]
        arg_str = ""
        if "(" in stmt:
            arg_str = stmt[stmt.find("(") + 1:]
        mentions_cap = any(w in stmt.lower() for w in cap_words) or any(_uses(stmt, [v]) for v in used)
        # Skip an approval explicitly naming a read-only action when protecting a dangerous/mutating action.
        if arg_str and _READ_APPROVAL_ARG.search(arg_str) and not mentions_cap:
            continue
        if re.search(r"\b(?:if|not|assert|raise|return)\b", stmt) or "!=" in stmt or "==" in stmt:
            return True
        # Assigned result checked in a subsequent dominating guard: `ok = await request_approval(...)` + `if not ok:`
        assign_m = re.match(r"^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*=", stmt)
        if assign_m:
            var = assign_m.group(1)
            after_stmt = tail[len(stmt):]
            if re.search(r"\b(?:if|not|assert|raise|return)\b[^\n]*\b" + re.escape(var) + r"\b", after_stmt):
                return True
            continue
        # Bare blocking approval call (`await_approval(...)`, `require_approval(...)`, `confirm(...)`) not on read-only arg
        if mentions_cap or re.search(r"(?i)\b(?:await_?approval|require_?confirm\w*|require_?approval\w*)\b", call_txt):
            return True
        # Unchecked `request_approval("...")` / `confirm("...")` without target or control-flow check is insufficient
        if not arg_str.strip(") \t"):
            return True
    return False


def _sandbox_guards_action(code: str, pos: int, is_py: bool) -> bool:
    """True only when `pos` executes inside a sandbox API call or an enclosing sandbox block."""
    ln_start = code.rfind("\n", 0, pos) + 1
    ln_end = code.find("\n", pos)
    action_line = code[ln_start:len(code) if ln_end < 0 else ln_end]
    if SANDBOX.search(action_line) or re.search(
        r"(?i)\b(?:sandbox\w*|container\w*|microvm\w*)\s*\.\s*(?:run|exec|commands|eval|shell)\b", action_line
    ):
        return True
    if is_py:
        action_indent = len(code[ln_start:pos].expandtabs(4)) - len(code[ln_start:pos].lstrip(" \t").expandtabs(4))
        min_indent = action_indent
        for raw_ln in reversed(code[:ln_start].splitlines()):
            stripped = raw_ln.lstrip(" \t")
            if not stripped:
                continue
            ind = len(raw_ln[:len(raw_ln) - len(stripped)].expandtabs(4))
            if ind < min_indent:
                min_indent = ind
                if re.match(r"^(?:async[ \t]+)?with\b", stripped) and (
                    SANDBOX.search(stripped) or re.search(r"(?i)\bsandbox\b", stripped)
                ):
                    return True
        return False
    # JS/TS: check enclosing `{` headers strictly wrapping `pos`
    depth = 0
    prefix = code[:pos]
    for idx in range(len(prefix) - 1, -1, -1):
        ch = prefix[idx]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth > 0:
                depth -= 1
            else:
                hdr_start = max(0, idx - 120)
                hdr = prefix[hdr_start:idx]
                if SANDBOX.search(hdr) or re.search(r"(?i)\bsandbox\b", hdr):
                    return True
    return False


class AgentMap:
    def __init__(self, project: Project):
        self.p = project
        self.tools: List[Tool] = []
        self.defs: Dict[str, List[Def]] = {}  # function or class name -> every definition in the project
        self.scoped: Dict[Tuple[str, str, str], Def] = {}  # (file, enclosing def or class, name) -> definition
        self.registrations: List[Tuple[str, Set[str]]] = []  # (file, names handed to one agent)
        self.nodes: Dict[str, Node] = {}  # agent, team, crew or task -> what it holds and where its context flows
        self.unresolved: List[Dict[str, str]] = []  # registration references nothing could be traced to
        self._imp: Dict[str, Dict[str, Tuple[str, str]]] = {}

    # ------------------------------------------------------------ discovery
    def build(self) -> "AgentMap":
        files = [sf for sf in self.p.files if sf.text and not sf.is_test and sf.kind in ("py", "js")]
        if not any(re.search(r"tool|Tool", sf.text or "") for sf in files):
            return self
        for sf in files:
            text = sf.text or ""
            if sf.kind == "py":
                scopes = _py_scopes(text)
                for m in PY_DEF.finditer(text):
                    body = _py_body(text, m.start(2) - len("def "))
                    d = (sf.rel, body, _py_params(body[:body.find(":\n") + 1 or 200]))
                    self.defs.setdefault(m.group(2), []).append(d)
                    self.scoped.setdefault((sf.rel, scopes.get(text.rfind("def", 0, m.start(2)), ""), m.group(2)), d)
            else:
                for m in JS_FUNC.finditer(text):
                    name = m.group(1) or m.group(2)
                    brace = text.find("{", m.end() - 1)
                    close = _close(text, brace) if 0 <= brace < m.end() + 200 else -1
                    if close > 0:
                        sig = text[m.start():brace]
                        d = (sf.rel, text[m.start():close + 1], _js_params(sig + "{}"))
                        self.defs.setdefault(name, []).append(d)
                        self.scoped.setdefault((sf.rel, "", name), d)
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
        self._graph(files)
        for t in self.tools:
            self._classify(t)
        return self

    def _py_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        scopes = _py_scopes(text)
        for m in PY_TOOL_DECORATOR.finditer(text):
            def_at = text.rfind("def", m.start(), m.end())
            body = _py_body(text, def_at)
            sig_end = body.find(":\n")
            params = _py_params(body[:sig_end + 1 if sig_end > 0 else 300])
            header = text[m.start():def_at]
            obj = re.search(r"@(\w+)\s*\.\s*(?:tool|tool_plain)\b", header)
            self.tools.append(Tool(m.group(1), sf.rel, sf.line_at(def_at), params, body, header=header,
                                   ident=m.group(1), bound=f"{sf.rel}:{obj.group(1)}" if obj else "",
                                   scope=scopes.get(def_at, "")))

    def _py_class_tools(self, sf: SourceFile) -> None:
        text = sf.text or ""
        scopes = _py_scopes(text)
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
                                   header=cls[:400], ident=m.group(2),
                                   scope=scopes.get(text.rfind("class", 0, m.start(2)), "")))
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

    def _imports(self, file: str) -> Dict[str, Tuple[str, str]]:
        """Local name -> (module, imported name) for one file; the imported name is "" for a whole module
        (`import x.y as m`, `import * as m from './m'`) and "*" under the key "*N" for `from m import *`."""
        if file in self._imp:
            return self._imp[file]
        out: Dict[str, Tuple[str, str]] = {}
        sf = self.p.get(file)
        text = (sf.text or "") if sf is not None else ""
        if file.endswith(".py"):
            for m in PY_FROM.finditer(text):
                for part in m.group(2).strip("() \t").split(","):
                    bits = part.split("#")[0].split()
                    if bits == ["*"]:
                        out[f"*{len(out)}"] = (m.group(1), "*")
                    elif len(bits) == 3 and bits[1] == "as":
                        out[bits[2]] = (m.group(1), bits[0])
                    elif len(bits) == 1 and bits[0].isidentifier():
                        out[bits[0]] = (m.group(1), bits[0])
            for m in PY_IMPORT.finditer(text):
                out[m.group(2)] = (m.group(1), "")
        else:
            for m in JS_IMPORT.finditer(text):
                clause, mod = m.group(1), m.group(2)
                ns = re.search(r"\*\s*as\s+([\w$]+)", clause)
                if ns:
                    out[ns.group(1)] = (mod, "")
                braces = re.search(r"\{([^}]*)\}", clause)
                for part in (braces.group(1).split(",") if braces else []):
                    bits = part.split()
                    if bits and bits[0] == "type":
                        bits = bits[1:]
                    if len(bits) == 3 and bits[1] == "as":
                        out[bits[2]] = (mod, bits[0])
                    elif len(bits) == 1:
                        out[bits[0]] = (mod, bits[0])
                default = re.match(r"([\w$]+)\s*(?:,|$)", clause)
                if default:
                    out[default.group(1)] = (mod, "default")
        self._imp[file] = out
        return out

    def _module_file(self, module: str, file: str) -> Optional[str]:
        """The project file an import names: relative imports from the importing file's directory, absolute Python
        modules and `@/` aliases by path suffix (unique, or unresolved)."""
        here = file.split("/")[:-1]
        if file.endswith(".py"):
            dots = len(module) - len(module.lstrip("."))
            rest = module.lstrip(".").replace(".", "/")
            if dots:
                base = here[:len(here) - (dots - 1)] if dots - 1 <= len(here) else []
                stem = "/".join(base + ([rest] if rest else []))
                for c in (f"{stem}.py", f"{stem}/__init__.py"):
                    if self.p.get(c.lstrip("/")) is not None:
                        return c.lstrip("/")
                return None
            hits = [sf.rel for sf in self.p.files if sf.rel == f"{rest}.py" or sf.rel == f"{rest}/__init__.py"
                    or sf.rel.endswith((f"/{rest}.py", f"/{rest}/__init__.py"))]
            return hits[0] if len(hits) == 1 else None
        if module.startswith("."):
            parts = list(here)
            for seg in module.split("/"):
                if seg == "..":
                    parts = parts[:-1]
                elif seg not in (".", ""):
                    parts.append(seg)
            stem = "/".join(parts)
            for c in [stem] + [stem + e for e in JS_EXT] + [f"{stem}/index{e}" for e in JS_EXT]:
                if self.p.get(c) is not None:
                    return c
            return None
        if module.startswith(("@/", "~/")):
            rest = module[2:]
            hits = [sf.rel for sf in self.p.files if any(sf.rel.endswith(f"{rest}{e}") or sf.rel.endswith(f"{rest}/index{e}")
                                                        for e in JS_EXT)]
            return hits[0] if len(hits) == 1 else None
        return None

    def _find(self, name: str, file: str, here: Callable[[str, str], Optional[T]], depth: int = 0) -> Optional[T]:
        """What `name` means in `file`: `here(name, file)` for a definition in the file itself, else through its
        imports (aliases, `module.name`, star imports, re-exports; four hops at most). None when nothing is found:
        an unresolved reference, never a project-wide guess by name."""
        hit = here(name, file)
        if hit is not None or depth > 3:
            return hit
        imps = self._imports(file)
        if "." in name:  # `mod.name` where `mod` is an imported module
            head, _, attr = name.partition(".")
            imp = imps.get(head)
            target = self._module_file(imp[0], file) if imp is not None and not imp[1] else None
            return self._find(attr, target, here, depth + 1) if target is not None else None
        imp = imps.get(name)
        if imp is not None and imp[1] and imp[1] != "*":
            target = self._module_file(imp[0], file)
            if target is None:
                return None
            real = imp[1]
            if real == "default":
                sf = self.p.get(target)
                d = re.search(r"\bexport\s+default\s+([\w$]+)\s*;?\s*$", (sf.text or "") if sf is not None else "", re.M)
                real = d.group(1) if d else ""
            return self._find(real, target, here, depth + 1) if real else None
        if imp is None:
            for key, (mod, real) in imps.items():
                if key.startswith("*") and real == "*":
                    target = self._module_file(mod, file)
                    found = self._find(name, target, here, depth + 1) if target is not None else None
                    if found is not None:
                        return found
        return None

    def _tool_here(self, scope: str = "") -> Callable[[str, str], Optional[List[Tool]]]:
        """Tools named `name` defined in `file` in this scope (a factory's body) or at module level."""
        def here(name: str, file: str) -> Optional[List[Tool]]:
            for sc in dict.fromkeys((scope, "")):
                hit = [t for t in self.tools if t.file == file and t.ident == name and t.scope == sc]
                if hit:
                    return hit[:1]
            return None
        return here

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

    # ------------------------------------------------------------ registration graph
    def _link(self, a: str, kind: str, b: str) -> None:
        if a != b:
            self.nodes[a].edges.setdefault(kind, set()).add(b)

    def _graph(self, files: List[SourceFile]) -> None:
        """Agents, teams, crews and tasks, the tools each is given (literal lists and objects, list variables,
        toolsets, imported tool collections, factory functions that return a list, plain functions) and their edges.
        Python: LangGraph, OpenAI Agents SDK, PydanticAI, CrewAI, smolagents, AutoGen. JavaScript/TypeScript: Vercel
        AI SDK generateText/streamText/generateObject/streamObject and `new ...Agent({ tools })`, LangChain.js
        createReactAgent; tools only, no handoff or delegation edges."""
        for sf in files:
            code = _blank(sf.text or "")
            py = sf.kind == "py"
            for m in finditer(AGENT_CALL if py else JS_AGENT_CALL, code):
                close = _close(code, m.end() - 1, py=py)
                if close < 0:
                    continue
                line_start = code.rfind("\n", 0, m.start()) + 1
                var = re.match(r"[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]*)?=(?!=)[^\n]*$",
                               code[line_start:m.start()])
                if code[:line_start].rstrip().endswith(("(", ",", "[")):  # a keyword argument, not an assignment
                    var = None
                callee = m.group(1) or (m.group(2) if not py else "")
                line = sf.line_at(m.start())
                if py:
                    kind = "team" if callee in TEAM else "crew" if callee == "Crew" else "task" if callee == "Task" else "agent"
                    args = _split_args(code[m.end():close])
                else:
                    kind = "team" if callee == "createSupervisor" else "agent"
                    inner = code[m.end():close].strip()
                    args = _split_args(inner[1:inner.rfind("}")], js=True) if inner.startswith("{") else {}
                name = var.group(1) if var else callee if py else f"{callee}@{line}"
                node = Node(name, sf.rel, line, kind, args, pos=m.start(), end=close)
                if kind == "agent":
                    exprs = [args.get("tools", ""), args.get("toolsets", "")]
                    if callee in ("ToolNode", "bind_tools"):
                        exprs.append(args.get("0", ""))
                    elif py and callee.startswith("create_"):
                        exprs.append(args.get("1", ""))
                    node.args["_tools"] = " , ".join(e for e in exprs if e)
                # unnamed calls (inline tasks) can share a line
                self.nodes[f"{sf.rel}:{line}:{name}" + ("" if var else f"@{m.start()}")] = node
        for key, node in self.nodes.items():
            if node.kind == "agent":
                tools, refs = self._tool_list(node.args.get("_tools", ""), node.file, node=node)
                node.tools = tools + [t for t in self.tools if t.bound == f"{node.file}:{node.name}" and t not in tools]
                for r in refs:  # another agent given as a tool (`ops.as_tool()`): A invokes B, B's result comes back
                    self._link(key, "can_invoke", r)
                    self._link(r, "returns_context_to", key)
                for hkw in ("handoffs", "subAgents", "members"):
                    for r in self._agent_refs(node.args.get(hkw, ""), node.file):
                        self._link(key, "delegates_to", r)
            elif node.kind == "team":  # a supervisor or swarm hands work to its members and gets their results
                for m_key in self._agent_refs(node.args.get("0", "") or node.args.get("agents", "") or node.args.get("members", ""), node.file):
                    self._link(key, "delegates_to", m_key)
                    self._link(m_key, "returns_context_to", key)
            elif node.kind == "crew":
                self._crew(key, node)
            else:  # a task's output is the context of every task that lists it in context=[...]
                for x in self._agent_refs(node.args.get("agent", ""), node.file):
                    for ctx in self._refs(node.args.get("context", ""), node.file, "task"):
                        for y in self._agent_refs(self.nodes[ctx].args.get("agent", ""), node.file):
                            self._link(y, "returns_context_to", x)
        shared: Dict[Tuple[str, str], List[str]] = {}  # agents built with one memory, store or checkpointer object
        for key, node in self.nodes.items():
            for kw in ("memory", "store", "checkpointer"):
                expr = node.args.get(kw, "")
                if node.kind == "agent" and re.fullmatch(r"[A-Za-z_]\w*", expr) and expr not in KEYWORDS:
                    shared.setdefault((node.file, expr), []).append(key)
        for keys in shared.values():
            for a in keys:
                for b in keys:
                    self._link(a, "shares_memory_with", b)
        agent_names = {n.name for n in self.nodes.values() if n.kind == "agent"}
        for key, node in self.nodes.items():  # a tool or agent call that runs/delegates to another agent
            for t in node.tools:
                for other in re.findall(r"(?<![\w.])(\w+)\s*\.\s*(?:run|run_sync|arun|invoke|ainvoke|kickoff|handoff|delegateTo|transferTo)\s*\(", t.body):
                    if other in agent_names:
                        for r in self._agent_refs(other, t.file):
                            self._link(key, "can_invoke", r)
                            self._link(r, "returns_context_to", key)
                for other in re.findall(r"\b(?:delegateTo|handoff|transferTo)\s*\(\s*(\w+)", t.body):
                    if other in agent_names:
                        for r in self._agent_refs(other, t.file):
                            self._link(key, "delegates_to", r)

    def _crew(self, key: str, node: Node) -> None:
        """CrewAI: an agent with allow_delegation=True (every agent, in a hierarchical crew) delegates to the others
        and gets their results back; in a sequential crew each task's output is the context of the tasks after it
        (unless a task names its context); memory=True shares one memory between all the agents."""
        members = self._agent_refs(node.args.get("agents", ""), node.file)
        everyone = "hierarchical" in node.args.get("process", "")
        for a in members:
            if everyone or self.nodes[a].args.get("allow_delegation") == "True":
                for b in members:
                    self._link(a, "delegates_to", b)
                    self._link(b, "returns_context_to", a)
        if node.args.get("memory") == "True":
            for a in members:
                for b in members:
                    self._link(a, "shares_memory_with", b)
        if everyone:
            return
        listed = self._refs(node.args.get("tasks", ""), node.file, "task")
        inline = sorted((k for k, n in self.nodes.items() if n.kind == "task" and n.file == node.file
                         and node.pos < n.pos < node.end), key=lambda k: self.nodes[k].pos)
        tasks = inline or listed
        for i, later in enumerate(tasks):
            if self.nodes[later].args.get("context"):
                continue
            for y in self._agent_refs(self.nodes[later].args.get("agent", ""), node.file):
                for earlier in tasks[:i]:
                    for x in self._agent_refs(self.nodes[earlier].args.get("agent", ""), node.file):
                        self._link(x, "returns_context_to", y)

    def _refs(self, expr: str, file: str, kind: str) -> List[str]:
        """Nodes of this kind the names in `expr` refer to: built in the same file or imported from the module that
        builds them."""
        kinds = (kind, "team") if kind == "agent" else (kind,)

        def here(name: str, f: str) -> Optional[str]:
            return next((k for k, n in self.nodes.items() if n.name == name and n.kind in kinds and n.file == f), None)
        out = []
        for name in re.findall(r"(?<![\w.])([A-Za-z_]\w*)", STRING.sub("", expr)):
            k = self._find(name, file, here)
            if k is not None:
                out.append(k)
        return out

    def _agent_refs(self, expr: str, file: str) -> List[str]:
        return self._refs(expr, file, "agent")

    def _assigned(self, name: str, file: str) -> Optional[Tuple[str, str]]:
        """(file, expression) a variable is assigned, in this file or the module it is imported from."""
        def here(n: str, f: str) -> Optional[Tuple[str, str]]:
            sf = self.p.get(f)
            if sf is None or not sf.text or sf.kind not in ("py", "js"):
                return None
            code = _blank(sf.text)
            m = re.search(r"(?m)^[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?" + re.escape(n)
                          + r"[ \t]*(?::[^=\n]*)?=(?!=)[ \t]*", code)
            return (f, _statement(code, m.end())) if m else None
        return self._find(name, file, here)

    def _tool_list(self, expr: str, file: str, depth: int = 0, scope: str = "",
                   node: Optional[Node] = None) -> Tuple[List[Tool], List[str]]:
        """The tools an expression names, and the agents it names. Each name is resolved where it is used: a tool
        defined in that file (in the factory's own body first) or imported from another module (aliases, namespace
        imports of a whole tool collection), a list or object variable, a factory function (`get_tools()` -> its
        `return [...]`), or a plain function, which is itself a tool. A name nothing can be traced to is recorded as
        unresolved, not matched by name elsewhere in the project."""
        tools: List[Tool] = []
        refs: List[str] = []
        code = re.sub(r"\b\w+\s*[=:](?![=:])", " ", STRING.sub('""', expr))
        for m in re.finditer(r"(?<![\w.$])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)(\s*\()?", code):
            name, call = m.group(1), bool(m.group(2))
            if name in KEYWORDS:
                continue
            if "." in name:  # `mod.tool`, or an agent given as a tool (`ops.as_tool()`, `ops.as_tool`)
                head, _, attr = name.partition(".")
                if attr in ("as_tool", "asTool"):
                    refs += self._agent_refs(head, file)
                    continue
                hit = self._find(name, file, self._tool_here())
                if hit:
                    tools += hit
                elif head not in self._imports(file):
                    continue  # a method call on a local object
                elif node is not None:
                    self._unresolved(node, name)
                continue
            hit = self._find(name, file, self._tool_here(scope))
            if hit:
                tools += hit
                continue
            ns = self._imports(file).get(name)
            if ns is not None and not ns[1] and not call:  # `import * as webTools from './web'`: every tool in it
                target = self._module_file(ns[0], file)
                if target is not None:
                    tools += [t for t in self.tools if t.file == target and not t.scope]
                    continue
            agent = [] if call else self._agent_refs(name, file)
            if agent:
                refs += agent
                continue
            if depth >= 3:
                continue
            if not call:
                rhs = self._assigned(name, file)
                if rhs is not None:
                    more, r2 = self._tool_list(rhs[1], rhs[0], depth + 1, node=node)
                    tools += more
                    refs += r2
                    continue

            def def_here(n: str, f: str, sc: str = scope) -> Optional[Tuple[str, Def]]:
                d = self.scoped.get((f, sc, n)) or self.scoped.get((f, "", n))
                return (n, d) if d is not None else None
            found = self._find(name, file, def_here)
            if found is None:
                if node is not None and name[:1].islower() and not call:
                    self._unresolved(node, name)
                continue
            real, d = found
            if call:
                body = _blank(d[1])
                # the factory's own return, not one in a tool it defines: the least indented
                ret = min(re.finditer(r"(?m)^([ \t]+)return[ \t]+", body), key=lambda r: len(r.group(1)), default=None)
                if ret:
                    more, r2 = self._tool_list(_statement(body, ret.end()), d[0], depth + 1, scope=real, node=node)
                    tools += more
                    refs += r2
            elif re.match(r"(?:async[ \t]+)?def\b", d[1]):
                existing = [t for t in self.tools if t.file == d[0] and t.body is d[1]]
                if existing:
                    tools.append(existing[0])
                    continue
                sf = self.p.get(d[0])
                at = (sf.text or "").find(d[1]) if sf is not None else -1
                t = Tool(real, d[0], sf.line_at(at) if sf is not None and at >= 0 else 1, d[2], d[1], ident=real,
                         scope=scope if self.scoped.get((d[0], scope, real)) is d else "")
                self.tools.append(t)
                tools.append(t)
        return _uniq(tools), refs

    def _unresolved(self, node: Node, name: str) -> None:
        if name not in node.unresolved:
            node.unresolved.append(name)
            self.unresolved.append({"agent": node.name, "file": node.file, "line": str(node.line), "name": name})

    def _walk(self, key: str, kinds: Tuple[str, ...],
              incoming: Optional[Dict[str, List[Tuple[str, str]]]] = None) -> Dict[str, List[Tuple[str, str, str]]]:
        """Nodes reachable from `key` along these edge kinds, or, given `incoming`, the nodes whose context reaches
        `key` along any edge; each with its path as (from, kind, to) steps."""
        paths: Dict[str, List[Tuple[str, str, str]]] = {key: []}
        queue = [key]
        for k in queue:
            if incoming is not None:
                nxt = [(o, kind, k) for o, kind in incoming[k]]
            else:
                nxt = [(k, kind, o) for kind in kinds for o in sorted(self.nodes[k].edges.get(kind, ()))]
            for step in nxt:
                other = step[0] if incoming is not None else step[2]
                if other not in paths:
                    paths[other] = [step] + paths[k] if incoming is not None else paths[k] + [step]
                    queue.append(other)
        return paths

    def _path(self, steps: List[Tuple[str, str, str]]) -> List[str]:
        return [f"{self.nodes[a].name} {kind} {self.nodes[b].name}" for a, kind, b in steps]

    # ------------------------------------------------------------ classification
    def _guards_for(self, t: Tool, cap: str, code: str, file: str, pos: int, args: str, tainted: List[str]) -> List[str]:
        """The guards that dominate and protect this one action: sibling branches and unrelated calls do not count."""
        found = []
        is_py = file.endswith(".py")
        dom_before = _dominating_before(code, pos, is_py)
        used = [v for v in tainted if _uses(args, [v])]
        # and the values those came from: `skill_dir = BASE / slug` after `slug = sanitize(name)` checks skill_dir too
        assigned = re.findall(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]*)?=(?!=)([^\n]*)", dom_before)
        for _ in range(3):
            used += [w for name, rhs in assigned if name in used
                     for w in re.findall(r"[A-Za-z_]\w*", STRING.sub("", rhs)) if w in tainted and w not in used]
        in_helper = code != _blank(t.body)
        t_is_py = t.file.endswith(".py")
        t_dom = _dominating_before(_blank(t.body), len(t.body), t_is_py) if in_helper else ""
        if APPROVAL_FLAG.search(_blank(t.header)) or _approval_call_guards(dom_before, cap, used) or (
            in_helper and _approval_call_guards(t_dom, cap, used)
        ):
            found.append("approval")
        for m in ALLOWLISTED.finditer(dom_before):
            line = dom_before[dom_before.rfind("\n", 0, m.start()) + 1:m.end() + 80]
            if any(_uses(line, [v]) for v in used):
                found.append("allowlist")
                break
        if cap in ("shell", "code") and _sandbox_guards_action(code, pos, is_py):
            found.append("sandbox")
        if cap == "file write":
            # a value the path came from was checked: x.resolve().is_relative_to(base), or x = safe_path(...)
            for m in CONFINE_PRIMITIVE.finditer(dom_before):
                line = dom_before[dom_before.rfind("\n", 0, m.start()) + 1:m.end() + 120]
                if any(_uses(line, [v]) for v in used):
                    found.append("path confinement")
                    break
            else:
                for m in re.finditer(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*=[ \t]*(?:await[ \t]+)?(\w+)[ \t]*\(", dom_before):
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
                        t.action_args[cap] = args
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
            for m in ENV_KEY.finditer(code):
                key = next(g for g in m.groups() if g)
                if key not in t.env:
                    t.env.append(key)
            src = UNTRUSTED_SOURCE.search(code)
            if src and not t.untrusted:
                t.untrusted = src.group(0).strip(" (")
            priv = PRIVATE_READ.search(code)
            if priv and not t.private:
                t.private = priv.group(0).strip(" (")
            for m in FILE_READ.finditer(code):
                # `environ["KEY"]` names its key inside the brackets; the rest of the line is not its argument
                read = code[m.end():code.find("]", m.end())] if m.group(0).endswith("[") else _call_args(code, m)
                if not t.private and tainted and _uses(read, tainted) and not re.search(r"['\"][wax]b?\+?['\"]", read):
                    t.private = f"a file or secret the model names ({m.group(0).strip(' ([')})"
            if PROVENANCE_GUARD.search(body):
                t.provenance_guarded = True
            if DELEGATION_GUARD.search(code) or APPROVAL_FLAG.search(_blank(t.header)) or APPROVAL_CALL.search(code):
                t.delegation_guarded = True
            in_helper = code != _blank(t.body)
            body_blank = _blank(t.body)
            for ir_cat, ir_rx in IRREVERSIBLE_ACTIONS:
                for m in ir_rx.finditer(code):
                    call_txt = m.group(0)
                    args = _call_args(body, m) if "(" in call_txt else code[max(0, m.start() - 40):m.end() + 120]
                    if "fs" in call_txt.lower() and not re.search(r"(?i)\brecursive\s*:\s*true", args):
                        continue
                    if not (tainted and _uses(args, tainted)):
                        continue
                    before = code[:m.start()]
                    confirm_before = bool(CONFIRMATION_GUARD.search(before) and re.search(r"(?i)\b(?:if|not|require|assert|raise|unless)\b", before))
                    confirm_in_t = bool(in_helper and (APPROVAL_CALL.search(body_blank) or (CONFIRMATION_GUARD.search(body_blank) and re.search(r"(?i)\b(?:if|not|require|assert|raise|unless)\b", body_blank))))
                    has_confirm = bool(APPROVAL_FLAG.search(_blank(t.header)) or APPROVAL_CALL.search(before) or confirm_before or confirm_in_t)
                    if not has_confirm and ("rmtree" in call_txt.lower() or "fs" in call_txt.lower()):
                        fw_guards = self._guards_for(t, "file write", code, file, m.start(), args, tainted)
                        if "path confinement" in fw_guards or "allowlist" in fw_guards:
                            has_confirm = True
                    if ir_cat not in t.irreversible or (t.irreversible_guarded and not has_confirm):
                        t.irreversible[ir_cat] = call_txt.strip(" (")
                        if not t.irreversible_guarded and not t.irreversible:
                            t.irreversible_guarded = has_confirm
                        elif not has_confirm:
                            t.irreversible_guarded = False
                        elif len(t.irreversible) == 1:
                            t.irreversible_guarded = True

    # ------------------------------------------------------------ agents
    def _package(self, rel: str) -> str:
        """The nearest directory with a manifest."""
        parts = rel.split("/")[:-1]
        for i in range(len(parts), 0, -1):
            d = "/".join(parts[:i])
            if any(self.p.get(f"{d}/{m}") is not None for m in MANIFESTS):
                return d
        return ""

    def agents(self) -> List[Group]:
        """What each agent can make run and what reaches its context. Verified: an agent built with its tools plus
        the tools of every agent it can invoke or delegates to (authority); the untrusted content that reaches it is
        what its own tools return plus what flows in along any edge (a result returned to it, a delegator's context,
        shared memory). Tools listed together (`generateText({ tools })`) or bound to one agent or server object
        (`@agent.tool`, `server.tool(...)`) also form a verified group. Tools with no registration found are grouped
        by package, unverified."""
        groups: List[Group] = []
        placed: Set[int] = set()
        incoming: Dict[str, List[Tuple[str, str]]] = {k: [] for k in self.nodes}
        for a, n in self.nodes.items():
            for kind, targets in n.edges.items():
                for b in targets:
                    incoming[b].append((a, kind))
        for key, node in self.nodes.items():
            if node.kind not in ("agent", "team"):
                continue
            tools: List[Tool] = []
            via: Dict[int, List[str]] = {}
            for k, steps in self._walk(key, AUTHORITY).items():
                for t in self.nodes[k].tools:
                    if id(t) not in via:
                        via[id(t)] = self._path(steps)
                        tools.append(t)
            if not tools:
                continue
            ctx: Dict[int, List[str]] = {}
            entry: List[Tool] = []
            for k, steps in self._walk(key, (), incoming=incoming).items():
                for t in self.nodes[k].tools:
                    if t.untrusted and id(t) not in ctx:
                        ctx[id(t)] = self._path(steps)
                        entry.append(t)
            groups.append(Group(tools, True, entry, node.tools, key, via, ctx))
            placed.update(id(t) for t in tools)
        by_pkg: Dict[str, List[Tool]] = {}
        for t in self.tools:
            by_pkg.setdefault(self._package(t.file), []).append(t)
        for pkg, tools in by_pkg.items():
            found = any(id(t) in placed for t in tools)
            for f, names in self.registrations:
                if self._package(f) != pkg:
                    continue
                members = _uniq([t for n in sorted(names) for t in self._find(n, f, self._tool_here()) or []])
                if members:
                    groups.append(Group(members, True, members, members))
                    placed.update(id(t) for t in members)
                    found = True
            bound: Dict[str, List[Tool]] = {}
            for t in tools:
                if t.bound:
                    bound.setdefault(t.bound, []).append(t)
            for members in bound.values():
                groups.append(Group(members, True, members, members))
                placed.update(id(t) for t in members)
                found = True
            rest = [t for t in tools if id(t) not in placed]
            if len(rest) > 1 or (rest and not found):
                groups.append(Group(rest, False, rest, rest))
        return groups

    def chains(self) -> List[Finding]:
        out: List[Finding] = []
        seen: Set[Tuple[str, str, int]] = set()
        for g in self.agents():
            for f in self._chains(g):
                if (f.rule_id, f.file, f.line) not in seen:
                    seen.add((f.rule_id, f.file, f.line))
                    out.append(f)
        # LLM037: Cross-agent privilege escalation without authorization boundary
        for _a_key, a_node in sorted(self.nodes.items()):
            if a_node.kind not in ("agent", "team"):
                continue
            src_priv = _privileges(a_node.tools)
            src_untrusted = any(t.untrusted for t in a_node.tools)
            sf = self.p.get(a_node.file)
            ctx_win = (sf.text or "")[max(0, a_node.pos - 250):a_node.end + 80] if sf and sf.text else ""
            if DELEGATION_GUARD.search(ctx_win) or APPROVAL_FLAG.search(ctx_win) or APPROVAL_CALL.search(ctx_win):
                continue
            for kind in AUTHORITY:
                for b_key in sorted(a_node.edges.get(kind, ())):
                    b_node = self.nodes.get(b_key)
                    if not b_node or b_node.kind != "agent":
                        continue
                    dst_priv = _privileges(b_node.tools)
                    if not _lower(src_priv, dst_priv):
                        continue
                    gained = sorted(set(dst_priv) - set(src_priv))
                    gained_caps = [c for c in gained if not c.startswith("credential ")]
                    high_impact = {"shell", "code", "payment", "file write", "database"} & set(gained_caps)
                    unguarded_dst = [t for t in b_node.tools if (t.unguarded() or (t.irreversible and not t.irreversible_guarded)) and not t.delegation_guarded]
                    if not high_impact or not unguarded_dst:
                        continue
                    fkey = ("LLM037", a_node.file, a_node.line)
                    if fkey in seen:
                        continue
                    seen.add(fkey)
                    sev = "critical" if (src_untrusted and bool(SEVERE & high_impact)) else "high"
                    f = Finding(
                        "LLM037", a_node.file, a_node.line,
                        f"Agent `{a_node.name}` ({kind} -> `{b_node.name}` at {b_node.file}:{b_node.line}) gains "
                        f"higher privileges ({', '.join(gained)}) with no cross-agent authorization or approval boundary.",
                        sev,
                    )
                    f.evidence = {
                        "from_agent": a_node.name, "to_agent": b_node.name, "edge": kind,
                        "gained_privileges": gained, "untrusted_exposure": src_untrusted,
                        "handoff": True, "missing_controls": ["cross_agent_authorization"],
                        "tier": TIER_PLAUSIBLE, "discovery": "heuristic",
                    }
                    out.append(f)
        # LLM038: Irreversible actions without human approval or confirmation gate
        for t in self.tools:
            if not t.irreversible or t.irreversible_guarded:
                continue
            fkey = ("LLM038", t.file, t.line)
            if fkey in seen:
                continue
            seen.add(fkey)
            ops = ", ".join(f"{c} ({call})" for c, call in t.irreversible.items())
            f = Finding(
                "LLM038", t.file, t.line,
                f"Tool `{t.name}` performs irreversible action ({ops}) from model-controlled input with no "
                "approval flag or confirmation gate.",
                "high",
            )
            f.evidence = {
                "tool": t.name, "irreversible_actions": dict(t.irreversible),
                "missing_controls": ["user_approval", "confirmation_gate"],
                "tier": TIER_DATA_FLOW if t.params else TIER_CAPABILITY, "discovery": "heuristic",
            }
            out.append(f)
        return out

    def _chains(self, g: Group) -> List[Finding]:
        """Chains in one agent's reach. Untrusted content must reach the agent's context: its own tools, or a result,
        delegation or shared memory that flows into it. An agent that hands off to a reader never sees what the
        reader read; a tool of another agent counts only when this agent can invoke or delegate to that agent."""
        out: List[Finding] = []
        sources = [t for t in g.entry if t.untrusted]
        if not sources:
            return out
        scope = "" if g.verified else (" These tools are in the same package; that one agent is given both could not "
                                       "be verified.")
        name = self.nodes[g.agent].name if g.agent else ""
        own = {id(t) for t in g.own}
        for t in g.tools:
            danger = t.unguarded()
            if not danger:
                continue
            src = next((s for s in sources if s is not t), sources[0])
            caps = ", ".join(f"{c} ({call})" for c, call in danger.items())
            sev = "critical" if SEVERE & set(danger) else "high"
            protected = {c: g2 for c, g2 in t.guards.items() if g2}
            source_step: Dict[str, object] = {"step": "untrusted content", "tool": src.name, "file": src.file,
                                              "line": src.line, "via": src.untrusted}
            extra = ""
            if g.agent and id(src) not in own:
                source_step["context_flow"] = g.ctx.get(id(src), [])
                extra += (f" `{src.name}` is not this agent's tool: its output reaches agent `{name}` through "
                          f"{'; '.join(g.ctx.get(id(src), []))} (context flow).")
            if g.agent and id(t) not in own:
                extra += (f" `{t.name}` belongs to another agent that `{name}` can invoke or delegates to "
                          f"({'; '.join(g.via.get(id(t), []))}).")
            steps = [source_step, {"step": "model chooses the arguments", "tool": t.name, "file": t.file, "line": t.line},
                     {"step": "action", "capabilities": danger, "guards": "none"}]
            f = Finding("LLM029", t.file, t.line,
                        f"Untrusted content can drive tool `{t.name}`: `{src.name}` ({src.file}:{src.line}) returns "
                        f"{src.untrusted} to the model, and `{t.name}` passes a model-chosen argument to {caps} with no "
                        "approval step, allowlist, path check or sandbox on that call." + scope + extra, sev)
            tier = (TIER_CAPABILITY if not g.verified else
                    TIER_DATA_FLOW if src is t and _reads_into(t, danger) else TIER_PLAUSIBLE)
            f.evidence = {"chain": steps, "same_agent": "verified" if g.verified else "unverified",
                          "handoff": bool(g.agent) and (id(t) not in own or id(src) not in own),
                          "guarded_elsewhere_in_tool": protected,
                          "tier": tier, "discovery": "heuristic"}
            if g.agent:
                f.evidence["agent"] = name
                f.evidence["authority_path"] = g.via.get(id(t), [])
            if not g.verified:
                f.confidence = "medium"
            out.append(f)
        private = [t for t in g.tools if t.private]
        egress = [t for t in g.tools if t.egress and not t.egress_guarded]
        if private and egress:
            e, p = egress[0], private[0]
            src = next((s for s in sources if s is not e), sources[0])
            f = Finding("LLM030", e.file, e.line,
                        f"Capability warning: this agent holds all three parts of a data-exfiltration path: `{src.name}` "
                        f"returns untrusted content ({src.untrusted}), `{p.name}` ({p.file}:{p.line}) reads private data "
                        f"({p.private}), and `{e.name}` sends data to a destination the model chooses ({e.egress}). No "
                        "data flow between them is traced in the code: a prompt injection in that content can ask the "
                        "model to read the data and send it there, and the model relays it." + scope, "high")
            f.evidence = {"chain": [{"step": "untrusted content", "tool": src.name, "file": src.file, "line": src.line},
                                    {"step": "private data", "tool": p.name, "file": p.file, "line": p.line},
                                    {"step": "egress", "tool": e.name, "file": e.file, "line": e.line, "via": e.egress}],
                          "kind": "capability combination", "tier": TIER_CAPABILITY, "discovery": "heuristic",
                          "same_agent": "verified" if g.verified else "unverified"}
            if g.agent:
                f.evidence["agent"] = name
            f.confidence = "medium"
            out.append(f)
        return out


@dataclass
class Group:
    """What one agent can make run (tools, with the authority path to each tool of another agent in `via`) and the
    tools whose output reaches its context (entry, with the context-flow path in `ctx`)."""
    tools: List[Tool]
    verified: bool
    entry: List[Tool]
    own: List[Tool]
    agent: str = ""
    via: Dict[int, List[str]] = field(default_factory=dict)
    ctx: Dict[int, List[str]] = field(default_factory=dict)


def _reads_into(t: Tool, caps: Dict[str, str]) -> bool:
    """The tool's own code assigns what it read from an untrusted source and passes it to the action."""
    code = _blank(t.body)
    read = [m.group(1) for m in re.finditer(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*=(?!=)([^\n]*)", code)
            if UNTRUSTED_SOURCE.search(m.group(2)) or NETWORK.search(m.group(2))]
    if not read:
        return False
    tainted = _tainted_locals(code, read)
    return any(_uses(t.action_args.get(c, ""), tainted) for c in caps)


def _privileges(tools: List[Tool]) -> List[str]:
    out: Set[str] = set()
    for t in tools:
        out.update(t.actions)
        out.update(["private data"] if t.private else [])
        out.update(["egress"] if t.egress else [])
        out.update(f"credential {k}" for k in t.env)
    return sorted(out)


def _lower(a: List[str], b: List[str]) -> bool:
    """Agent a holds less than agent b: its capabilities are a strict subset of b's, or the same with a strict
    subset of b's credentials (credentials for different services alone do not rank two agents)."""
    caps_a = {x for x in a if not x.startswith("credential ")}
    caps_b = {x for x in b if not x.startswith("credential ")}
    return caps_a < caps_b or (caps_a == caps_b and set(a) < set(b))


def run(project: Project, emit: Emit) -> None:
    amap = AgentMap(project).build()
    for f in amap.chains():
        sf = project.get(f.file)
        if sf is not None:
            f.snippet = sf.line(f.line).strip()[:200]
        emit(f)


def inventory(project: Project) -> Dict[str, object]:
    """Tools (each with a qualified id), agents with their edges by kind, credentials, privileges and privilege
    escalations through handoffs, the chains, and the registration references that could not be resolved."""
    amap = AgentMap(project).build()
    agents = []
    for key, n in amap.nodes.items():
        if n.kind not in ("agent", "team") or not (n.tools or n.edges):
            continue
        priv = _privileges(n.tools)
        escalations = []
        for kind in ("delegates_to", "can_invoke", "returns_context_to", "shares_memory_with"):
            for b in sorted(n.edges.get(kind, ())):
                other = amap.nodes[b]
                theirs = _privileges(other.tools)
                if other.kind == "agent" and n.kind == "agent" and _lower(priv, theirs):
                    escalations.append({"to": other.name, "to_id": b, "edge": kind,
                                        "gains": sorted(set(theirs) - set(priv))})
        agents.append({"id": key, "name": n.name, "file": n.file, "line": n.line, "kind": n.kind,
                       "discovery": "heuristic", "tools": [t.name for t in n.tools], "tool_ids": [t.qualname for t in n.tools],
                       "handoffs": [amap.nodes[k].name for k in sorted(n.out(*AUTHORITY))],
                       "edges": [{"kind": kind, "to": amap.nodes[b].name, "id": b}
                                 for kind in sorted(n.edges) for b in sorted(n.edges[kind])],
                       "credentials": sorted({k for t in n.tools for k in t.env}), "privileges": priv,
                       "escalations": escalations, "unresolved": n.unresolved})
    return {"tools": [t.to_dict() for t in amap.tools], "agents": agents, "chains": [
        {"rule_id": f.rule_id, "severity": f.severity, "file": f.file, "line": f.line, "message": f.message,
         "evidence": f.evidence} for f in amap.chains()], "unresolved": amap.unresolved}


def _what(t: dict) -> str:
    what = ", ".join(f"{k} via {v}" for k, v in t["actions"].items()) or "no dangerous action"
    return what + (f" [guards: {', '.join(t['guards'])}]" if t["guards"] else "")


def render(inv: Dict[str, object]) -> str:
    tools = cast(List[dict], inv["tools"])
    if not tools:
        return "No agent tools found.\n"
    lines = [f"{len(tools)} agent tools"]
    for t in tools:
        extra = [x for x in (f"reads untrusted: {t['reads_untrusted']}" if t["reads_untrusted"] else "",
                             f"reads private: {t['reads_private']}" if t["reads_private"] else "",
                             f"sends out: {t['sends_out']}" if t["sends_out"] else "") if x]
        lines.append(f"  {t['name']}  {t['file']}:{t['line']}  {_what(t)}")
        lines += [f"      {x}" for x in extra]
    for a in cast(List[dict], inv.get("agents", [])):
        to = f" -> {', '.join(a['handoffs'])}" if a["handoffs"] else ""
        lines.append(f"  agent {a['name']}  {a['file']}:{a['line']}  tools: {', '.join(a['tools']) or 'none'}{to}")
    chains = cast(List[dict], inv["chains"])
    lines.append(f"{len(chains)} chains" if chains else "No untrusted-content-to-action chain found.")
    lines += [f"  [{c['severity'].upper()}] {c['rule_id']} {c['file']}:{c['line']} {c['message']}" for c in chains]
    return "\n".join(lines) + "\n"


def render_tree(inv: Dict[str, object]) -> str:
    """Supervisor -> agents -> tools, with each agent's credentials and sensitive resources, then the risks."""
    agents = {a["id"]: a for a in cast(List[dict], inv["agents"])}
    if not agents:
        return render(inv)
    tools = {t["id"]: t for t in cast(List[dict], inv["tools"])}
    child = {e["id"] for a in agents.values() for e in a["edges"] if e["kind"] in AUTHORITY}
    lines = ["Agent graph (agents found by matching constructor calls: heuristic discovery)"]
    seen: Set[str] = set()

    def show(key: str, depth: int, via: str) -> None:
        a, pad = agents[key], "  " * depth
        lines.append(f"{pad}{via}{a['kind']} {a['name']}  {a['file']}:{a['line']}" + ("  (shown above)" if key in seen else ""))
        if key in seen:
            return
        seen.add(key)
        for tid in a["tool_ids"]:
            t = tools[tid]
            lines.append(f"{pad}    tool {t['name']}  {t['file']}:{t['line']}  {_what(t)}")
            lines.extend(f"{pad}      {label}: {t[k]}" for k, label in (("reads_untrusted", "reads untrusted"),
                      ("reads_private", "reads private"), ("sends_out", "sends out")) if t[k])
        if a["credentials"]:
            lines.append(f"{pad}    credentials: {', '.join(a['credentials'])}")
        for e in a["edges"]:
            if e["kind"] in AUTHORITY and e["id"] in agents:
                show(e["id"], depth + 1, f"{e['kind']} -> ")
            elif e["kind"] not in AUTHORITY:
                lines.append(f"{pad}    {e['kind']} -> {e['to']}")
    for key in agents:
        if key not in child:
            show(key, 0, "")
    for key in agents:  # cycles with no root
        if key not in seen:
            show(key, 0, "")
    chains = cast(List[dict], inv["chains"])
    escalations = [(a["name"], e) for a in agents.values() for e in a["escalations"]]
    lines.append("Risks" if chains or escalations else "No risks found.")
    lines += [f"  [{c['severity'].upper()}] {c['rule_id']} {c['file']}:{c['line']} ({c['evidence'].get('tier', '')}) "
              f"{c['message']}" for c in chains]
    lines += [f"  privilege escalation: {name} -> {e['to']} ({e['edge']}) gains {', '.join(e['gains'])}"
              for name, e in escalations]
    unresolved = cast(List[dict], inv.get("unresolved", []))
    if unresolved:
        lines.append("Unresolved tool references (not found in the project; not counted)")
        lines += [f"  {u['file']}:{u['line']} agent {u['agent']}: {u['name']}" for u in unresolved]
    return "\n".join(lines) + "\n"
