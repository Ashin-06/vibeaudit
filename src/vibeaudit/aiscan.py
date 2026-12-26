"""More AI checks: vector search without a tenant filter, retired model ids, and agents that combine untrusted
input with dangerous tools (the "lethal trifecta")."""
from __future__ import annotations

import datetime as dt
import re
from typing import Callable, List, Optional, Tuple

from .files import Project, SourceFile
from .guard import GUARD, finditer
from .model import Finding, Route

Emit = Callable[[Finding], None]

VECTOR_QUERY = re.compile(
    # LangChain in Python and JavaScript (similarity_search / similaritySearch, as_retriever / asRetriever)
    r"\.\s*similarity_?search(?:_?with_?score|_?by_?vector)?\s*\(|\.\s*as_?retriever\s*\(|\.\s*max_?marginal_?relevance_?search\s*\("
    r"|\bcollection\s*\.\s*query\s*\(|\bindex\s*\.\s*query\s*\(|\.\s*search\s*\(\s*collection_name\b"
    r"|\.\s*rpc\s*\(\s*['\"]match_\w*['\"]|\bORDER\s+BY\s+\w*embedding\w*\s*(?:<->|<=>|<#>)"
    # LlamaIndex engines, Qdrant query_points, Weaviate near_text / withNearText, pgvector's SQLAlchemy comparators
    r"|\.\s*as_(?:query|chat)_engine\s*\(|\.\s*query_points\s*\(|\.\s*near_(?:text|vector)\s*\(|\.\s*withNear(?:Text|Vector)\s*\("
    r"|\.\s*(?:cosine|l2)_distance\s*\(", re.I)
TENANT_FILTER = re.compile(r"(?i)\bfilters?\b|metadata_?filter|\bwhere\b|\bnamespace\b|query_filter|user_?id|tenant|org_?id|owner|account_?id")  # search_kwargs alone is not a filter
SERVICE_ROLE = re.compile(r"(?i)service_?role|supabaseAdmin|admin_?client")
# a signed-in route that takes a file upload and writes it to a vector store (LLM031)
UPLOAD = re.compile(r"request\.files\b|\bUploadFile\b|\breq\.files?\b|\.formData\s*\(|\bFileStorage\b|\bupload\.(?:single|array)\s*\(")
INGEST = re.compile(r"\.\s*(?:a?add_documents|add_texts|from_documents|from_texts|addDocuments|fromDocuments|fromTexts|insert_nodes)\s*\("
                    r"|\b(?:collection|index|vector_?store|vectorStore|qdrant|pinecone|chroma)\w*\s*\.\s*(?:upsert|add|insert)\s*\(")
OWNER_META = re.compile(r"(?i)user_?id|tenant|org_?id|owner|account_?id|namespace|\buser\s*\.\s*(?:id|_id|sub)\b|\bsub\b")
# LLM033: the owner or tenant key in a retrieval filter, and where its value comes from
OWNER_KEY = re.compile(r"(?i)\b(?:user_?id|tenant(?:_?id)?|org_?id|organization_?id|owner(?:_?id)?|account_?id|namespace)\b")
# the signed-in user: an identity the server resolved (session, verified token, auth dependency), not a value the client sent
SESSION_USER = re.compile(
    r"(?i)\bcurrent_?user\b|\b(?:request|req|g|ctx|context|locals|event\s*\.\s*locals)\s*\.\s*(?:user|auth|identity|state\s*\.\s*user)\b"
    r"|\bsession\s*(?:\[|\.\s*(?:user|get)\b)|\bgetServerSession\b|\bauth\s*\(\s*\)|\bget_jwt_identity\s*\("
    r"|\b(?:user|principal|claims|token|identity|viewer|me)\s*(?:\.\s*|\[\s*['\"])(?:id|_id|sub|uid|user_?id|tenant_?id|org_?id"
    r"|organization_?id|account_?id)\b|\bauth\s*\.\s*(?:uid|user_?id|org_?id)\b")
REQUEST_INPUT = re.compile(r"\brequest\s*\.\s*(?:json|args|form|values|data|query_params|path_params|GET|POST|get_json|headers)\b"
                           r"|\breq\s*\.\s*(?:body|query|params|headers)\b|\b(?:searchParams|formData)\s*\.\s*get\s*\("
                           r"|\b(?:req|request)\s*\.\s*json\s*\(")
FILTER_HELPER = re.compile(r"(?i)filter|scope|owner|tenant|namespace|where")
# a system prompt (LLM032): an OpenAI-style message, LangChain's SystemMessage or ("system", ...) tuple, Anthropic's
# `system=`, a `system_prompt = f"..."` assignment; it ends at the next message or Anthropic's `messages=`
SYSTEM_MSG = re.compile(r"""(?i)['"]?role['"]?\s*[:=]\s*['"]system['"]|\bSystemMessage\s*\(|\(\s*['"]system['"]\s*,"""
                        r"""|\bsystem(?:_?prompt)?\s*[:=]\s*[fF]?['"`]""")
MSG_END = re.compile(r"""(?i)\brole\b|['"](?:human|user|assistant)['"]|HumanMessage|\bmessages\s*[:=]""")
RAG_SLOT = re.compile(r"(?i)(?:\$\{|\{|\+)\s*(?:\w+\.)?(?:context|docs|documents?|chunks?|retrieved\w*|sources|passages"
                      r"|search_results|relevant_\w+|snippets?)\b")
RAG_FILE = re.compile(r"(?i)\bretriever\b|similarity_search|vector_?store|vectorStore|as_query_engine|pinecone|chromadb|qdrant"
                      r"|weaviate|pgvector|\bembeddings?\b")
_RETIRED: List["re.Pattern[str]"] = []


def retired_models() -> "re.Pattern[str]":
    """A quoted model id from data/retired_models.txt or the threat feed's sunset calendar (both refreshed by
    `vibeaudit update`); `*` is any id suffix."""
    if not _RETIRED:
        from . import feed
        from .updater import data_bytes, model_ids

        ids = set(model_ids(data_bytes("retired_models.txt"))) | set(feed.sunsets())
        alts = sorted((re.escape(i[:-1]) + r"[\w.@-]*" if i.endswith("*") else re.escape(i) for i in ids), key=len, reverse=True)
        _RETIRED.append(re.compile(r"""['"`](""" + "|".join(alts) + r""")['"`]"""))
    return _RETIRED[0]
AGENT = re.compile(r"\b(?:create_react_agent|initialize_agent|AgentExecutor|create_openai_tools_agent|create_tool_calling_agent"
                   r"|createReactAgent|createToolCallingAgent|AgentExecutor\.fromAgentAndTools|Agent)\s*\(|\bnew\s+Agent\s*\(")
TOOL_NAME = re.compile(r"""@tool(?:\(\s*['"]([\w-]+)['"])?\s*\n\s*(?:async\s+)?def\s+(\w+)|\bTool\s*\(\s*name\s*=\s*['"]([\w-]+)['"]"""
                       r"""|\b(\w+)\s*:\s*tool\s*\(|name\s*:\s*['"]([\w-]+)['"]\s*,\s*description""")
UNTRUSTED_TOOL = re.compile(r"(?i)search|browse|browser|fetch|scrape|crawl|web|url|read_page|read_?email|inbox|rss|youtube|wikipedia|tavily|serp|duckduckgo|http_get|requests_get|read_file|download")
DANGEROUS_TOOL = re.compile(r"(?i)shell|bash|terminal|exec|python|run_code|run_command|send_?email|email_?send|write_?file|delete|remove|sql|query_?db|transfer|pay|post_|tweet|slack_?send|create_?issue|git_?push|deploy")


def _retired_message(model: str) -> str:
    from . import feed

    entry = feed.sunsets().get(model)
    if entry is None:
        return f"Model `{model}` has been retired or deprecated by its provider."
    when = "was retired on" if entry["date"] <= dt.date.today().isoformat() else "is scheduled for retirement on"
    instead = f"; the provider recommends `{entry['replacement']}`" if entry.get("replacement") else ""
    return f"Model `{model}` {when} {entry['date']}{instead}."


class AiScanner:
    def __init__(self, project: Project, emit: Emit, routes: List[Route]):
        self.p = project
        self.emit = emit
        self.routes = routes
        self.retired_seen: set = set()
        self._ingests: Optional[bool] = None

    def add(self, sf: SourceFile, rule: str, line: int, msg: str, sev: str = "") -> None:
        self.emit(Finding(rule, sf.rel, line, msg, sev, sf.line(line).strip()[:200]))

    def run(self) -> None:
        GUARD.run("<project>", "vector search filters", self._vector)
        for sf in self.p.files:
            if sf.text is None or sf.is_test or sf.kind not in ("py", "js"):
                continue
            GUARD.run(sf.rel, "AI checks", self._file, sf)

    def _vector(self) -> None:
        for r in self.routes:
            if not r.has_auth:
                continue  # a public docs bot shares one index on purpose
            ingest = INGEST.search(r.body) if UPLOAD.search(r.body) and not OWNER_META.search(r.body) else None
            usf = self.p.get(r.file) if ingest else None
            if ingest and usf is not None:
                self.add(usf, "LLM031", self._call_line(usf, r, ingest),
                         f"{r.path} indexes the uploaded file in a shared vector store with no owner or tenant in its "
                         "metadata, so every user's searches can retrieve it.")
            for m in finditer(VECTOR_QUERY, r.body):
                if ".rpc" in m.group(0) and not SERVICE_ROLE.search(r.body):
                    continue  # a Supabase client carrying the user's JWT is filtered by row-level security
                # the filter is often built on the lines before the call (`scoped = {...}; search(q, **scoped)`)
                window = r.body[max(0, m.start() - 300):m.start() + 400]
                sf = self.p.get(r.file)
                if sf is None:
                    break
                if not TENANT_FILTER.search(window):
                    self.add(sf, "LLM010", self._call_line(sf, r, m),
                             f"{r.path} searches the vector store without a user or tenant filter.")
                    break
                why = self._unbound_filter(r, window)
                if why:
                    self.add(sf, "LLM033", self._call_line(sf, r, m), f"{r.path} searches the vector store with {why}")
                    break

    def _owner_ingest(self) -> bool:
        """Documents are stored with an owner or tenant in their metadata somewhere in the project."""
        if self._ingests is None:
            self._ingests = False
            for sf in self.p.files:
                text = sf.text or ""
                if sf.is_test or sf.kind not in ("py", "js") or not INGEST.search(text):
                    continue
                for m in finditer(INGEST, text):
                    if OWNER_KEY.search(text[max(0, m.start() - 400):m.end() + 400]):
                        self._ingests = True
                        return True
        return self._ingests

    def _helper(self, name: str) -> Optional[str]:
        """The body of a project function with this name (the first definition found), or None."""
        from .agentmap import _close, _py_body

        rx = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+" + re.escape(name) + r"[ \t]*\(|\bfunction\s+" + re.escape(name)
                        + r"\s*\(|\b(?:const|let|var)\s+" + re.escape(name) + r"\s*=\s*(?:async\s*)?\(")
        for sf in self.p.files:
            text = sf.text or ""
            if sf.is_test or sf.kind not in ("py", "js") or name not in text:
                continue
            m = rx.search(text)
            if m is None:
                continue
            if sf.kind == "py":
                return _py_body(text, text.index("def", m.start()))
            brace = text.find("{", m.end())
            close = _close(text, brace) if brace >= 0 else -1
            return text[m.start():close + 1] if close > 0 else None
        return None

    def _unbound_filter(self, r: Route, window: str) -> str:
        """Why the filter on this search does not keep results to the signed-in user, or "" when it does (or when a
        library helper builds it, which cannot be judged here)."""
        sig = re.search(r"\bdef\s+\w+\s*\(([^)]*)\)", r.body)
        tainted = [p.split(":")[0].split("=")[0].strip() for p in (sig.group(1).split(",") if sig else [])
                   if p.strip() and not re.search(r"Depends|Security|\bself\b|\bcls\b", p)]
        tainted += [n for n, rhs in re.findall(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]*)?=(?!=)([^\n]*)", r.body)
                    if REQUEST_INPUT.search(rhs)]
        for names, rhs in re.findall(r"\{([^{}]*)\}\s*=\s*(?:await\s+)?([^\n;]*)", r.body):
            if REQUEST_INPUT.search(rhs):
                tainted += [n.split(":")[-1].strip() for n in names.split(",")]
        for line in window.splitlines():
            key = OWNER_KEY.search(line)
            if key is None:
                continue
            # the key's value: `"user_id": v`, `user_id=v`, `key="user_id", value=v`
            val = re.match(r"""['"]?\s*(?:[:=]|,\s*value\s*=)\s*([^,}\n]{0,120})""", line[key.end():])
            after = val.group(1) if val else ""
            if REQUEST_INPUT.search(after) or any(re.search(r"(?<![\w.])" + re.escape(t) + r"\b", after) for t in tainted if t):
                return (f"an owner or tenant filter (`{key.group(0)}`) whose value comes from the request, so a signed-in "
                        "user can name another user's or tenant's id and read their documents.")
        # project helpers that build the filter (`owner_filter(user)`); library classes (`MetadataFilters(...)`) are not
        helpers = [h for h in dict.fromkeys(re.findall(r"(?<![\w.])([a-z_]\w*)\s*\(", window)) if FILTER_HELPER.search(h)]
        bodies = {h: self._helper(h) for h in helpers}
        if any(b and OWNER_KEY.search(b) and SESSION_USER.search(b) for b in bodies.values()):
            return ""
        if SESSION_USER.search(window) and not any(bodies.values()):
            return ""
        bad = [h for h, b in bodies.items() if b is not None]
        if bad:
            return (f"a filter built by `{bad[0]}`, whose body does not filter on the signed-in user's id, so every "
                    "user's documents can be returned.")
        if any(b is None for b in bodies.values()):
            return ""  # a library helper: not judged
        if self._owner_ingest():
            return ("a filter that does not use the signed-in user's id, although documents are stored with an owner or "
                    "tenant in their metadata: the metadata is never enforced, so every user's documents can be returned.")
        return ""

    @staticmethod
    def _call_line(sf: SourceFile, r: Route, m: "re.Match[str]") -> int:
        """The line of the search call itself (stable when the route above it grows), else the route line."""
        text = sf.text or ""
        nth = r.body.count(m.group(0), 0, m.start())  # earlier calls of the same kind in this route
        pos = len("\n".join(sf.lines[:max(0, r.line - 4)]))  # from just above the route (decorators)
        for _ in range(nth + 1):
            pos = text.find(m.group(0), pos)
            if pos < 0:
                return r.line
            pos += 1
        return sf.line_at(pos - 1)

    @staticmethod
    def _docstring_spans(sf: SourceFile) -> List[Tuple[int, int]]:
        if sf.kind != "py" or not sf.text:
            return []
        import ast

        try:
            tree = ast.parse(sf.text)
        except SyntaxError:
            return []
        lines = sf.lines
        offsets: List[int] = []
        pos = 0
        for ln in lines:
            offsets.append(pos)
            pos += len(ln) + 1
        spans: List[Tuple[int, int]] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) or not node.body:
                continue
            for idx, stmt in enumerate(node.body):
                is_doc = idx == 0 or isinstance(node.body[idx - 1], (ast.Assign, ast.AnnAssign))
                if is_doc and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    sl, el = stmt.lineno, stmt.end_lineno or stmt.lineno
                    if 1 <= sl <= len(offsets) and 1 <= el <= len(offsets):
                        start = offsets[sl - 1] + stmt.col_offset
                        end = offsets[el - 1] + (stmt.end_col_offset or len(lines[el - 1]))
                        spans.append((start, end))
        return spans

    @staticmethod
    def _is_retired_model_rejection(sf: SourceFile, line_no: int) -> bool:
        lines = sf.lines
        if not (1 <= line_no <= len(lines)):
            return False
        cur = lines[line_no - 1]
        if not re.search(r"===?|(?<![\w$])in(?![\w$])", cur):
            return False
        window = "\n".join(lines[line_no - 1:min(len(lines), line_no + 2)])
        return bool(re.search(r"(?i)\b(?:raise|throw)\b|\b400\b|not\s+supported|unsupported|deprecated", window))

    def _file(self, sf: SourceFile) -> None:
        v = sf.cache.get("views")
        code = v.code if v is not None else (sf.text or "")
        doc_spans = self._docstring_spans(sf) if sf.kind == "py" and retired_models().search(code) else []
        for m in finditer(retired_models(), code):
            if doc_spans and any(a <= m.start() < b for a, b in doc_spans):
                continue  # model names cited in docstrings are documentation, not hardcoded API calls
            line_no = sf.line_at(m.start())
            if self._is_retired_model_rejection(sf, line_no):
                continue
            if m.group(1) not in self.retired_seen:  # model lists repeat ids across files; once per project is enough
                self.retired_seen.add(m.group(1))
                self.add(sf, "LLM012", line_no, _retired_message(m.group(1)))
        if RAG_FILE.search(code):
            for m in finditer(SYSTEM_MSG, code):
                end = MSG_END.search(code, m.end(), m.end() + 600)
                slot = RAG_SLOT.search(code, m.end(), end.start() if end else m.end() + 600)
                if slot:
                    self.add(sf, "LLM032", sf.line_at(slot.start()), "Retrieved documents are placed in the system "
                             "prompt, so instructions hidden in a document carry system-level authority.")
                    break
        agent = AGENT.search(code)
        if agent is None:
            return
        names = {next(g for g in m.groups() if g) for m in TOOL_NAME.finditer(code) if any(m.groups())}
        untrusted = sorted(n for n in names if UNTRUSTED_TOOL.search(n))
        dangerous = sorted(n for n in names if DANGEROUS_TOOL.search(n) and n not in untrusted)
        if untrusted and dangerous:
            self.add(sf, "LLM015", sf.line_at(agent.start()),
                     f"The agent reads untrusted content ({', '.join(untrusted[:3])}) and can act ({', '.join(dangerous[:3])}); "
                     "injected instructions in that content can trigger those actions.")
