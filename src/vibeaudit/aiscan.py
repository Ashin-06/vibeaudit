"""More AI checks: vector search without a tenant filter, retired model ids, and agents that combine untrusted
input with dangerous tools (the "lethal trifecta")."""
from __future__ import annotations

import datetime as dt
import re
from typing import Callable, List

from .files import Project, SourceFile
from .guard import GUARD, finditer
from .model import Finding, Route

Emit = Callable[[Finding], None]

VECTOR_QUERY = re.compile(
    r"\.\s*similarity_search(?:_with_score|_by_vector)?\s*\(|\.\s*as_retriever\s*\(|\.\s*max_marginal_relevance_search\s*\("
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
                if not TENANT_FILTER.search(window):
                    sf = self.p.get(r.file)
                    if sf is not None:
                        self.add(sf, "LLM010", self._call_line(sf, r, m),
                                 f"{r.path} searches the vector store without a user or tenant filter.")
                    break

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

    def _file(self, sf: SourceFile) -> None:
        v = sf.cache.get("views")
        code = v.code if v is not None else (sf.text or "")
        for m in finditer(retired_models(), code):
            if m.group(1) not in self.retired_seen:  # model lists repeat ids across files; once per project is enough
                self.retired_seen.add(m.group(1))
                self.add(sf, "LLM012", sf.line_at(m.start()), _retired_message(m.group(1)))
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
