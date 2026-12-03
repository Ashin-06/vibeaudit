"""Persistent agent memory checks (OWASP Agentic ASI06, memory and context poisoning): LLM034-LLM036, all preview.

LLM034 shared memory        long-term memory read or written under a key or namespace not derived from the signed-in user
LLM035 untrusted memory     tool output, fetched pages, retrieved documents or (steered) model output saved to long-term
                            memory with no provenance marker and no review step
LLM036 unscoped retrieval   a signed-in route reads long-term memory under a key that comes from the request, or from a
                            project helper whose body never uses the signed-in user (its name is not trusted)

Memory backends: LangGraph stores (InMemoryStore, PostgresStore, RedisStore, a `store: BaseStore` node argument), mem0
(Memory, MemoryClient), Zep, Letta, and LangChain chat message histories (Redis, Postgres, SQL, Mongo, File, ...).
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

from .aiscan import REQUEST_INPUT, SESSION_USER, AiScanner
from .files import Project, SourceFile
from .guard import finditer
from .model import Route

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

BACKEND = re.compile(r"\bmem0\b|\blanggraph\b|\bzep_?\w*\b|\bletta\b|ChatMessageHistory|\bBaseStore\b")
# `name = Ctor(...)`, `with Ctor.from_conn_string(...) as name`, and a LangGraph node's `store: BaseStore` argument
CTORS = (r"(?P<lg>InMemoryStore|(?:Async)?(?:Postgres|Redis|Sqlite|MongoDB)Store)|(?P<mem0>Async(?:Memory(?:Client)?)|MemoryClient|Memory)"
         r"|(?P<zep>(?:Async)?Zep(?:Client)?)|(?P<letta>(?:Async)?Letta)|(?P<history>\w*ChatMessageHistory)")
ASSIGN_CTOR = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?([\w.]+)[ \t]*(?::[^=\n]{0,60})?=[ \t]*(?:await[ \t]+|new[ \t]+)?"
                         r"(?:[\w]+\.)?(?:" + CTORS + r")\b(?:\s*\.\s*from_\w+)?\s*\(")
WITH_CTOR = re.compile(r"\b(?:" + CTORS + r")\s*\.\s*from_\w+\s*\([^\n]*?\)\s+as\s+(\w+)")
STORE_PARAM = re.compile(r"\b(\w+)\s*:\s*(?:Async)?BaseStore\b")
HISTORY_CTOR = re.compile(r"\b(\w*ChatMessageHistory)\s*\(")

# calls per backend: (method group, is_write)
LG_CALL = r"\.\s*a?(put|get|search|delete)\s*\("
MEM0_CALL = r"\.\s*(add|search|get_all|delete_all|update)\s*\("
ZEP_CALL = r"(?:\.\s*memory|\.\s*thread)?\s*\.\s*(add|add_messages|get|search\w*|get_user_context)\s*\("
LETTA_CALL = r"\.\s*agents\s*\.\s*(?:passages|messages|blocks|core_memory)\s*\.\s*(create|insert|list|search|modify|send)\s*\("
WRITES = {"put", "add", "update", "add_messages", "create", "insert", "modify", "send", "add_message", "add_ai_message",
          "add_user_message"}
HISTORY_WRITE = re.compile(r"\.\s*(add_messages?|add_ai_message|add_user_message)\s*\(")

USER_KW = re.compile(r"\b(?:user_?id|userId|session_?id|sessionId|thread_?id|agent_?id)\s*[=:]\s*")
FILTERS_USER = re.compile(r"(?i)\bfilters?\s*[=:][^\n]{0,200}\buser_?id\b")

# LLM035: where untrusted content comes from, model output, and signs the write is marked or reviewed
UNTRUSTED = re.compile(
    r"\brequests\s*\.\s*(?:get|post)\s*\(|\bhttpx\s*\.\s*\w+\s*\(|\b(?:client|session)\s*\.\s*get\s*\(\s*(?:url|link)\b|\burlopen\s*\("
    r"|\bfetch\s*\(|\bBeautifulSoup\s*\(|\b\w*(?:scrape|crawl|browse|web_search|search_web|tavily|serpapi)\w*\s*\("
    r"|\.\s*page_content\b|\.\s*(?:a?similarity_search\w*|a?get_relevant_documents|a?invoke)\s*\(\s*(?:query|question)\b"
    r"|\bretriever\s*\.\s*a?invoke\s*\(|\bToolMessage\s*\(|\btool_(?:output|result)s?\b|\bobservation\b"
    r"|\b\w*tool\w*\s*\.\s*a?(?:invoke|run|call)\s*\(")
# provenance that changes how the entry is recalled: it is marked untrusted or unverified, or its trust comes from a
# verification call. A bare `source`/`origin` field is metadata, and `"trusted": True` on fetched content is a claim.
TRUST_MARK = re.compile(r"""(?i)['"]?\b(?:trust\w*|provenance|verified|untrusted)\b['"]?\s*[:=]\s*"""
                        r"""(?:['"](?:untrusted|unverified|external|low|tainted)['"]|False\b|false\b|\w*verif\w*\s*\()"""
                        r"""|['"]?\buntrusted['"]?\s*[:=]\s*(?:True|true)\b""")
# a review of a value: approval, moderation, sanitising, injection classification, a human interrupt
REVIEW = re.compile(r"(?i)\b\w*(?:approv|review|moderat|sanitiz|guardrail|classify_injection|detect_injection)\w*\s*\(|\binterrupt\s*\(")
# assignment targets: names, attributes (`self.notes`), subscripts (`d["k"]`, base `d`) and tuples; and in-place mutation
ASSIGN_ANY = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?((?:[A-Za-z_][\w.]*(?:\[[^\]\n]*\])*)(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*)*)"
                        r"[ \t]*(?::[^=\n]{0,40})?[ \t]*[+|]?=(?!=)[ \t]*([^\n]*)")
MUTATE = re.compile(r"(?m)^[ \t]*([A-Za-z_][\w.]*?)\s*\.\s*(?:append|extend|update|add|insert|setdefault|push)\s*\(([^\n]*)\)")
MAX_ASSIGNS = 400
FUNC_START = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+\w+|^[ \t]*(?:export[ \t]+)?(?:async[ \t]+)?function\b"
                        r"|^[ \t]*(?:export[ \t]+)?(?:const|let)[ \t]+\w+[ \t]*=[ \t]*(?:async[ \t]*)?\([^)]*\)\s*=>")
ASSIGN = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]{0,40})?=(?!=)[ \t]*([^\n]*)")
STRING = re.compile(r"""^(?:[rbuRBU]?(['"])[^'"{}$]*\1|`[^`$]*`)$""")


def run(project: Project, routes: List[Route], add: Add) -> None:
    files = [sf for sf in project.files if sf.text and not sf.is_test and not sf.is_example and sf.kind in ("py", "js")
             and BACKEND.search(sf.text)]
    if not files:
        return
    # a single-user script may keep one shared memory; a web app or LangGraph deployment serves many users
    multi_user = bool(routes) or project.get("langgraph.json") is not None
    MemoryScan(project, routes, add, multi_user).files(files)


class MemoryScan:
    def __init__(self, project: Project, routes: List[Route], add: Add, multi_user: bool):
        self.p, self.add, self.multi = project, add, multi_user
        self.routes: Dict[str, List[Route]] = {}
        for r in routes:
            self.routes.setdefault(r.file, []).append(r)
        self._helpers = AiScanner(project, lambda f: None, routes)
        self.seen: set = set()

    def files(self, files: List[SourceFile]) -> None:
        for sf in files:
            text = sf.text or ""
            recv: Dict[str, str] = {}
            for m in finditer(ASSIGN_CTOR, text):
                kind = next(k for k in ("lg", "mem0", "zep", "letta", "history") if m.group(k))
                if kind == "mem0" and "mem0" not in text:
                    continue  # `Memory(` is too common a name without the mem0 import
                recv[m.group(1)] = kind
            for m in finditer(WITH_CTOR, text):
                kind = next(k for k in ("lg", "mem0", "zep", "letta", "history") if m.group(k))
                recv[m.group(m.lastindex or 0)] = kind
            for m in finditer(STORE_PARAM, text):
                recv[m.group(1)] = "lg"
            for name, kind in recv.items():
                if kind != "history":
                    self._calls(sf, text, name, kind)
            for m in finditer(HISTORY_CTOR, text):
                self._history(sf, text, m)

    # ------------------------------------------------------------------ helpers
    def _route(self, sf: SourceFile, line: int) -> Optional[Route]:
        for r in self.routes.get(sf.rel, []):
            if r.line <= line <= r.line + r.body.count("\n") + 1:
                return r
        return None

    @staticmethod
    def _args(text: str, open_idx: int) -> str:
        depth, i = 0, open_idx
        while i < len(text) and i - open_idx < 4000:
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1:i]
            i += 1
        return text[open_idx + 1:i]

    @staticmethod
    def _split(args: str) -> List[str]:
        out, depth, cur = [], 0, ""
        for c in args:
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            if c == "," and depth == 0:
                out.append(cur.strip())
                cur = ""
            else:
                cur += c
        if cur.strip():
            out.append(cur.strip())
        return out

    @staticmethod
    def _window(text: str, pos: int) -> str:
        """The enclosing function up to `pos` (or the 60 lines before it)."""
        start = max(0, text.rfind("\n", 0, max(0, pos - 6000)))
        last = None
        for m in FUNC_START.finditer(text, start, pos):
            last = m
        return text[last.start() if last else start:pos]

    def _origin(self, expr: str, window: str, route: Optional[Route], depth: int = 0) -> str:
        """Where a key's value comes from: "session", "request", "helper:<name>", "literal" or "unknown"."""
        expr = expr.strip()
        if not expr or depth > 3:
            return "unknown"
        if SESSION_USER.search(expr):
            return "session"
        if REQUEST_INPUT.search(expr):
            return "request"
        if STRING.match(expr):
            return "literal"
        inner = re.fullmatch(r"[\(\[]\s*(.*?)\s*,?\s*[\)\]]", expr, re.S)
        if inner:  # a tuple or list namespace: the most specific element decides
            parts = [self._origin(p, window, route, depth + 1) for p in self._split(inner.group(1))]
            for want in ("session", "request"):
                if want in parts:
                    return want
            helper = next((p for p in parts if p.startswith("helper:")), "")
            if helper:
                return helper
            return "literal" if parts and all(p == "literal" for p in parts) else "unknown"
        fstr = re.fullmatch(r"""[fF](['"])(.*)\1|`(.*)`""", expr, re.S)
        if fstr:
            body = fstr.group(2) if fstr.group(2) is not None else fstr.group(3) or ""
            holes = re.findall(r"\{([^{}]+)\}", body)
            parts = [self._origin(h, window, route, depth + 1) for h in holes]
            return next((w for w in ("session", "request") if w in parts), "literal" if not holes else "unknown")
        call = re.fullmatch(r"([a-z_]\w*)\s*\((.*)\)", expr, re.S)
        if call and call.group(1) not in ("str", "int", "tuple", "list", "f", "dict"):
            body = self._helpers._helper(call.group(1))
            if body is None:
                return "unknown"  # a library function: not judged
            return "session" if SESSION_USER.search(body) or SESSION_USER.search(call.group(2)) else f"helper:{call.group(1)}"
        name = re.fullmatch(r"[A-Za-z_]\w*", expr)
        if name:
            assigned = [rhs for n, rhs in ASSIGN.findall(window) if n == expr]
            if assigned:
                return self._origin(assigned[-1].rstrip(";"), window, route, depth + 1)
            if route is not None:
                sig = re.search(r"\bdef\s+\w+\s*\(([^)]*)\)", route.body)
                params = [p.split(":")[0].split("=")[0].strip() for p in (sig.group(1).split(",") if sig else [])
                          if p.strip() and not re.search(r"Depends|Security|\bself\b", p)]
                if expr in params:
                    return "request"
        return "unknown"

    def _report(self, sf: SourceFile, pos: int, rule: str, msg: str) -> None:
        line = sf.text.count("\n", 0, pos) + 1 if sf.text else 1
        if (sf.rel, line, rule) not in self.seen:
            self.seen.add((sf.rel, line, rule))
            self.add(sf, line, rule, msg)

    def _judge(self, sf: SourceFile, pos: int, what: str, origin: str, write: bool, route: Optional[Route]) -> None:
        if origin == "literal" and self.multi:
            self._report(sf, pos, "LLM034", f"{what} uses a fixed key, so every user shares one memory: what one user's "
                                            "session writes, another user's session reads.")
        elif origin == "request" and route is not None and write:
            self._report(sf, pos, "LLM034", f"{what} is keyed by a value from the request, so a caller can write into "
                                            "another user's memory.")
        elif (origin == "request" or origin.startswith("helper:")) and route is not None and route.has_auth and not write:
            src = "comes from the request" if origin == "request" else \
                f"is built by `{origin[7:]}`, whose body never uses the signed-in user"
            self._report(sf, pos, "LLM036", f"{route.path} reads long-term memory under a key that {src}, so a "
                                            "signed-in user can read another user's memories.")

    @staticmethod
    def _refs(name: str, text: str) -> bool:
        return re.search(r"(?<![\w.])" + re.escape(name) + r"\b(?!\s*\()", text) is not None

    @staticmethod
    def _assigns(code: str) -> List[Tuple[List[str], str, int]]:
        """(targets, right-hand side, position) for every assignment and in-place mutation, in source order."""
        out = []
        for m in ASSIGN_ANY.finditer(code):
            targets = []
            for t in m.group(1).split(","):
                t = re.sub(r"\[.*$", "", t.strip())  # `d["k"]` taints `d`; `self.notes` stays a node of its own
                if t:
                    targets.append(t)
            out.append((targets, m.group(2), m.start()))
        out += [([m.group(1)], m.group(2), m.start()) for m in MUTATE.finditer(code)]
        return sorted(out, key=lambda a: a[2])[:MAX_ASSIGNS]

    def _flow(self, code: str, seeds: set, depth: int = 0) -> Dict[str, int]:
        """Names holding untrusted content in `code` (name -> position of its first tainting assignment): a bounded
        worklist to a fixed point over the assignment graph. A value passes through a project helper only when the
        helper's return value depends on its arguments; a helper whose body fetches content is itself a source;
        a sanitiser or review call's result is clean."""
        assigns = []
        for targets, rhs, pos in self._assigns(code):
            if REVIEW.search(rhs) and re.match(r"\s*(?:await\s+)?[\w.]+\s*\(", rhs):
                continue  # `clean = sanitize(page)`
            source = bool(UNTRUSTED.search(rhs))
            for call in re.finditer(r"(?<![\w.])([a-z_]\w*)\s*\(", rhs):
                summary = self._helper_flow(call.group(1), depth)
                if summary is None:
                    continue
                fetches, passes = summary
                source = source or fetches
                if not passes:  # its arguments do not reach the return value
                    inner = self._args(rhs, call.end() - 1)
                    rhs = rhs.replace(inner, "", 1)
            assigns.append((targets, rhs, pos, source))
        tainted: Dict[str, int] = {n: -1 for n in seeds}
        work = list(seeds)
        for targets, _, pos, source in assigns:
            if source:
                for t in targets:
                    if t not in tainted:
                        tainted[t] = pos
                        work.append(t)
        steps = 0
        while work and steps < 4 * MAX_ASSIGNS:
            steps += 1
            name = work.pop()
            for targets, rhs, pos, _ in assigns:
                if self._refs(name, rhs):
                    for t in targets:
                        if t not in tainted:
                            tainted[t] = pos
                            work.append(t)
        return tainted

    def _helper_flow(self, name: str, depth: int) -> Optional[Tuple[bool, bool]]:
        """For a project function: (its body fetches untrusted content, its return value depends on its arguments)."""
        if depth > 2 or name in ("str", "dict", "list", "tuple", "len", "print", "isinstance", "f"):
            return None
        cache = self.__dict__.setdefault("_flow_cache", {})
        if name not in cache:
            cache[name] = None
            body = self._helpers._helper(name)
            if body is not None:
                sig = re.search(r"\(([^)]*)\)", body)
                params = {re.split(r"[:=\s]", p.strip().lstrip("*"))[0] for p in (sig.group(1).split(",") if sig else [])}
                params -= {"", "self", "cls"}
                rest = body[sig.end():] if sig else body
                flows = self._flow(rest, params, depth + 1)
                returns = re.findall(r"\breturn\b([^\n]*)", rest)
                cache[name] = (bool(UNTRUSTED.search(rest)), any(self._refs(n, r) for r in returns for n in flows))
        return cache[name]

    def _untrusted(self, sf: SourceFile, pos: int, what: str, args: str, window: str) -> None:
        if TRUST_MARK.search(args):
            return
        tainted = self._flow(window, set())
        stored = [n for n in tainted if self._refs(n, args)]
        if not stored and not UNTRUSTED.search(args):
            return
        # a review counts only for the value it reviewed, after that value's last assignment and before the write
        if stored and not UNTRUSTED.search(args):
            last = {n: max((p for t, _, p in self._assigns(window) if n in t), default=-1) for n in stored}
            reviewed = set()
            for m in REVIEW.finditer(window):
                inner = self._args(window, m.end() - 1)
                reviewed |= {n for n in stored if self._refs(n, inner) and m.start() > last[n]}
            if reviewed == set(stored):
                return
        self._report(sf, pos, "LLM035", f"{what} saves tool output, fetched or retrieved content to long-term memory "
                                        "without marking it untrusted and without a review of the stored value, so later "
                                        "sessions treat it as trusted context.")

    # ------------------------------------------------------------------ backends
    def _calls(self, sf: SourceFile, text: str, name: str, kind: str) -> None:
        pat = {"lg": LG_CALL, "mem0": MEM0_CALL, "zep": ZEP_CALL, "letta": LETTA_CALL}[kind]
        for m in finditer(re.compile(r"(?<![\w.])" + re.escape(name) + pat), text):
            method = m.group(1)
            args = self._args(text, m.end() - 1)
            parts = self._split(args)
            window = self._window(text, m.start())
            line = text.count("\n", 0, m.start()) + 1
            route = self._route(sf, line)
            write = method in WRITES
            what = f"`{name}.{method}()`"
            if kind == "lg":
                ns = next((p for p in parts if not re.match(r"\w+\s*=", p)), "")
                ns = re.sub(r"^namespace(?:_prefix)?\s*=\s*", "", next((p for p in parts if p.startswith("namespace")), ns))
                self._judge(sf, m.start(), what, self._origin(ns, window, route), write, route)
            else:
                kw = USER_KW.search(args)
                if kw is None:
                    if kind == "mem0" and not FILTERS_USER.search(args) and self.multi:
                        self._report(sf, m.start(), "LLM034", f"{what} has no `user_id`, so every user shares one memory: "
                                                              "what one user's session writes, another user's session reads.")
                else:
                    val = self._split(args[kw.end():])[0] if args[kw.end():].strip() else ""
                    self._judge(sf, m.start(), what, self._origin(val, window, route), write, route)
            if write:
                self._untrusted(sf, m.start(), what, args, window)

    def _history(self, sf: SourceFile, text: str, m: "re.Match[str]") -> None:
        args = self._args(text, m.end() - 1)
        parts = self._split(args)
        kw = next((p for p in parts if re.match(r"(?:session_?id|sessionId|file_path)\s*[=:]", p)), None)
        val = re.sub(r"^\w+\s*[=:]\s*", "", kw) if kw else next((p for p in parts if not re.match(r"\w+\s*[=:]", p)), "")
        if not val:
            return
        window = self._window(text, m.start())
        line = text.count("\n", 0, m.start()) + 1
        route = self._route(sf, line)
        # the history object is read (prior turns loaded into the prompt) as soon as it is used: judge as a read
        self._judge(sf, m.start(), f"`{m.group(1)}(...)`", self._origin(val, window, route), False, route)
        assigned = re.search(r"(\w+)\s*=\s*$", text[max(0, m.start() - 80):m.start()])
        if assigned:
            for w in finditer(re.compile(r"(?<![\w.])" + re.escape(assigned.group(1)) + HISTORY_WRITE.pattern), text[m.end():]):
                at = m.end() + w.start()
                self._untrusted(sf, at, f"`{assigned.group(1)}.{w.group(1)}()`", self._args(text, m.end() + w.end() - 1),
                                self._window(text, at))
