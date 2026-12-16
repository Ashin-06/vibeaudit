"""`vibeaudit map`: a short overview of a repository and three focused questions about it, printed within a token
budget, so that an assistant (or a person) reads only the part of a codebase it needs.

Works on the graph of repomap.py only; nothing here opens a file of the repository.

Tokens are estimated as characters / CHARS_PER_TOKEN. Tokenizers differ between models and paths cost more tokens than
prose, so the divisor is on the low side: a map should come out under its budget, not over it.
"""
from __future__ import annotations

import difflib
import math
import posixpath
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .repomap import NOTICE, SCHEMA, clean

CHARS_PER_TOKEN = 3.0
DEFAULT_BUDGET = 2000
MIN_BUDGET = 300
MAX_BUDGET = 200_000
MAX_CANDIDATES = 20
VERB = {"imports": "imports", "calls": "calls", "refers": "refers to", "handles": "is handled by", "reads": "reads", "writes": "writes",
        "uses": "uses tool"}
Section = Tuple[str, List[str]]


def tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN)


def fit(head: str, sections: List[Section], budget: int, tail: str = "") -> str:
    """The sections that have rows, cut to the budget: each section gets its first rows before any gets more, and the
    last line says what was left out."""
    sections = [(title, rows) for title, rows in sections if rows]
    shown = [0] * len(sections)

    def text() -> str:
        out = [head]
        for (title, rows), n in zip(sections, shown, strict=True):
            if n:
                out += ["", f"## {title}", *rows[:n]]
        cut = [f"{len(rows) - n} of {len(rows)} {title.split(' (')[0].lower()}" for (title, rows), n in zip(sections, shown, strict=True) if n < len(rows)]
        if cut:
            out += ["", f"Cut to fit {budget} tokens: {'; '.join(cut)}. Raise --budget (budget) or ask a focused question."]
        return "\n".join([*out, *(["", tail] if tail else [])]) + "\n"
    # the note about cuts is paid for first: its longest form is when nothing is shown
    room = budget * CHARS_PER_TOKEN - len(text())
    open_ = list(range(len(sections)))
    while open_:
        for i in list(open_):
            title, rows = sections[i]
            cost = len(rows[shown[i]]) + 1 + (len(title) + 5 if not shown[i] else 0)
            if cost > room:
                open_.remove(i)
                continue
            room -= cost
            shown[i] += 1
            if shown[i] == len(rows):
                open_.remove(i)
    return text()


class View:
    def __init__(self, doc: Dict[str, Any]):
        self.doc = doc
        self.nodes: Dict[str, Dict[str, Any]] = {n["id"]: n for n in doc["nodes"]}
        self.out: Dict[str, List[Dict[str, Any]]] = {}
        self.into: Dict[str, List[Dict[str, Any]]] = {}
        for e in doc["edges"]:
            self.out.setdefault(e["from"], []).append(e)
            self.into.setdefault(e["to"], []).append(e)
        self.inside: Dict[str, List[Dict[str, Any]]] = {}  # file -> the functions and classes in it
        for n in doc["nodes"]:
            if n["kind"] in ("function", "class"):
                self.inside.setdefault(n["file"], []).append(n)

    # ------------------------------------------------------------ overview
    def overview(self, budget: int = DEFAULT_BUDGET) -> str:
        d, st = self.doc, self.doc["stats"]
        count = st["nodes"]
        files = {n["name"]: n for n in d["nodes"] if n["kind"] == "file"}
        main = {f for f, n in files.items() if not n.get("test") and not n.get("context")}
        if not any(self.inside.get(f) for f in main):  # a sample project: all of it is sample code
            main = {f for f, n in files.items() if not n.get("test")}
        of_kind = lambda k: [n for n in d["nodes"] if n["kind"] == k]  # noqa: E731

        used: Dict[str, Set[str]] = {}  # file -> other files that import it or call into it
        callers: Dict[str, Set[str]] = {}
        callees: Dict[str, Set[str]] = {}
        for e in d["edges"]:
            a, b = self.nodes[e["from"]], self.nodes[e["to"]]
            if a.get("test") or a["file"] not in main:
                continue
            if e["resolved"] and a["file"] != b["file"] and b["kind"] in ("file", "function", "class") and a["kind"] != "route":
                used.setdefault(b["file"], set()).add(a["file"])
            if e["resolved"] and e["kind"] in ("calls", "refers", "handles") and b["kind"] in ("function", "class") and a is not b:
                callers.setdefault(b["id"], set()).add(a["id"])
                callees.setdefault(a["id"], set()).add(b["id"])

        folders: Dict[str, List[int]] = {}
        for f, n in files.items():
            if not n.get("test"):
                c = folders.setdefault(posixpath.dirname(f) or ".", [0, 0])
                c[0] += 1
                c[1] += len(self.inside.get(f, []))
        tests = sum(1 for n in files.values() if n.get("test"))

        def defines(f: str) -> str:
            top = sorted((n for n in self.inside.get(f, []) if "." not in n["name"]),
                         key=lambda n: (-len(callers.get(n["id"], ())), n["line"]))
            return ", ".join(n["name"] for n in top[:5]) + (f" +{len(top) - 5}" if len(top) > 5 else "")

        modules = sorted(main, key=lambda f: (-len(used.get(f, ())), -len(self.inside.get(f, [])), f))
        hubs = sorted(callers, key=lambda i: (-len(callers[i]), -len(callees.get(i, ())), i))
        state = lambda n: f"auth {n['auth']}" + (", writes" if n.get("writes_data") else "")  # noqa: E731
        bad = {"missing": 0, "conflicting": 1, "unknown": 2}
        routes = sorted(of_kind("route"), key=lambda n: (bad.get(n["auth"], 3), not n.get("writes_data"), n["file"], n["line"]))
        auth: Dict[str, int] = {}
        for n in routes:
            auth[n["auth"]] = auth.get(n["auth"], 0) + 1

        def touched(n: Dict[str, Any]) -> str:
            by = {k: len({e["from"] for e in self.into.get(n["id"], []) if e["kind"] == k}) for k in ("reads", "writes", "calls", "imports")}
            return ", ".join(f"{k} {v}" for k, v in by.items() if v)
        stores = sorted(of_kind("store"), key=lambda n: (-len(self.into.get(n["id"], [])), n["id"]))
        services = sorted(of_kind("service"), key=lambda n: (-len(self.into.get(n["id"], [])), n["id"]))

        head = [f"# Map of {d['project']}", "", f"> {d['notice']}", "",
                f"{', '.join(f'{k} {v}' for k, v in st['languages'].items()) or 'No source files'} files"
                f" ({tests} test files); {count.get('function', 0)} functions, {count.get('class', 0)} classes, {count.get('route', 0)} routes, "
                f"{count.get('store', 0)} data stores, {count.get('service', 0)} external services, {count.get('tool', 0)} agent tools.",
                f"{st['edges']} links: {st['edges_resolved']} resolved, {st['edges'] - st['edges_resolved']} guessed from a name. "
                "Counts below use resolved links outside tests."]
        head += [f"Note: {n}" for n in d["notes"][:3]]
        sections: List[Section] = [
            ("Entry points", [f"- {e['file']}:{e['line']} {e['what']}" for e in d["entry_points"]]),
            ("Main modules (by how many files use them)",
             [f"- {f} used by {len(used.get(f, ()))}" + (f": {defines(f)}" if self.inside.get(f) else "") for f in modules
              if used.get(f) or self.inside.get(f)]),
            (f"Routes ({', '.join(f'{v} auth {k}' for k, v in sorted(auth.items()))})",
             [f"- {n['name']} {state(n)} {n['file']}:{n['line']}" for n in routes]),
            ("Most connected code (callers / callees)",
             [f"- {self.nodes[i]['name']} {len(callers[i])}/{len(callees.get(i, ()))} {self.where(self.nodes[i])}" for i in hubs if len(callers[i]) > 1]),
            ("Findings by file", [f"- {s['file']}: {', '.join(f'{v} {k}' for k, v in s['severities'].items())} ({', '.join(s['rules'][:6])})"
                                  for s in d["hot_spots"]]),
            ("Agents and tools", [f"- agent {n['name']} {self.where(n)}: "
                                  + (", ".join(self.nodes[e["to"]]["name"] for e in self.out.get(n["id"], []) if e["kind"] == "uses") or "no tools found")
                                  for n in of_kind("agent")]
             + [f"- tool {n['name']} {self.where(n)}: {', '.join(n.get('actions', [])) or 'no dangerous action'}"
                + (f"; guards: {', '.join(n['guards'])}" if n.get("guards") else "") for n in of_kind("tool")]),
            ("Data stores", [f"- {n['name']} {self.where(n)} {touched(n)}".rstrip() for n in stores]),
            ("External services", [f"- {n['name']} {touched(n)}, first at {self.where(n)}" for n in services]),
            ("Folders", [f"- {f}/ {c[0]} files, {c[1]} definitions" for f, c in sorted(folders.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))]),
        ]
        return fit("\n".join(head), sections, budget, "Next, for one function, file or connection: `vibeaudit map --symbol NAME`, `--file PATH` or "
                   "`--path A B` (MCP: map_symbol, map_file, map_path). Token counts are estimates: characters / 3.")

    @staticmethod
    def where(n: Dict[str, Any]) -> str:
        return f"{n['file']}:{n['line']}" + (f"-{n['end_line']}" if n.get("end_line", n["line"]) > n["line"] else "")

    # ------------------------------------------------------------ names
    def find(self, name: str) -> List[Dict[str, Any]]:
        """The nodes a name means: an id, `file`, `file:name`, `file:line`, a full name, then a last name. Code outside
        tests wins over tests; more than one hit is an ambiguous name."""
        name = name.strip().replace("\\", "/")
        if name in self.nodes:
            return [self.nodes[name]]
        every = self.doc["nodes"]
        path, _, rest = name.rpartition(":")
        if rest.isdigit() and path:
            n = int(rest)
            hits = [d for d in self.inside.get(path, []) if d["line"] <= n <= d.get("end_line", d["line"])]
            return sorted(hits, key=lambda d: (d["end_line"] - d["line"], -d["line"]))[:1]
        tries = [lambda n: n["kind"] == "file" and (n["name"] == name or "/" in name and n["name"].endswith("/" + name)),
                 lambda n: bool(path) and n["kind"] in ("function", "class") and n["name"] == rest and ("/" + n["file"]).endswith("/" + path),
                 lambda n: bool(path) and n["kind"] in ("function", "class") and ("/" + n["file"]).endswith("/" + path) and n["name"].endswith("." + rest),
                 lambda n: n["name"] == name,
                 lambda n: n["kind"] == "route" and n["name"].split(" ", 1)[-1] == name,
                 lambda n: n["kind"] == "file" and posixpath.basename(n["name"]) == name,
                 lambda n: n["kind"] in ("function", "class") and n["name"].endswith("." + name),
                 lambda n: n["name"].lower() == name.lower()]
        for t in tries:
            hits = [n for n in every if t(n)]
            # a tool is the function that implements it: the function answers for both
            made = {e["to"] for n in hits if n["kind"] == "tool" for e in self.out.get(n["id"], []) if e["kind"] == "handles"}
            hits = [n for n in hits if n["kind"] != "tool" or not made & {h["id"] for h in hits}]
            live = [n for n in hits if not n.get("test") and n["file"] not in self._test_files()]
            if hits:
                return live or hits
        return []

    def _test_files(self) -> Set[str]:
        cached = self.__dict__.get("_tests")
        if cached is None:
            cached = self.__dict__["_tests"] = {n["name"] for n in self.doc["nodes"] if n["kind"] == "file" and n.get("test")}
        return cached

    def resolve(self, name: str) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
        """(node, {}) or (None, the answer that says the name is unknown or ambiguous)."""
        hits = self.find(name)
        if len(hits) == 1:
            return hits[0], {}
        if hits:
            hits = sorted(hits, key=lambda n: (n["file"], n["line"], n["id"]))
            return None, {"status": "ambiguous", "name": clean(name), "matches": len(hits), "candidates": [self.brief(n) for n in hits[:MAX_CANDIDATES]]}
        known = {n["name"].rsplit(".", 1)[-1] if n["kind"] in ("function", "class") else n["name"]: n for n in reversed(self.doc["nodes"])}
        close = difflib.get_close_matches(name[:200], list(known), 5, 0.75) if len(known) < 50_000 else []
        return None, {"status": "not_found", "name": clean(name), "candidates": [self.brief(known[c]) for c in close]}

    def brief(self, n: Dict[str, Any], e: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        out: Dict[str, Any] = {k: n[k] for k in ("id", "kind", "name", "file", "line", "end_line", "auth", "test") if k in n}
        if e is not None:
            out["via"] = {k: e[k] for k in ("kind", "file", "line", "resolved")}
        return out

    def _ends(self, edges: Iterable[Dict[str, Any]], end: str) -> List[Dict[str, Any]]:
        rows = [self.brief(self.nodes[e[end]], e) for e in edges]
        return sorted(rows, key=lambda r: (bool(r.get("test")), not r["via"]["resolved"], r["file"], r["line"], r["id"]))

    # ------------------------------------------------------------ questions
    def symbol(self, name: str) -> Dict[str, Any]:
        n, answer = self.resolve(name)
        if n is None:
            return {"query": "symbol", **answer}
        if n["kind"] == "file":
            return self.file(n["name"])
        return {"query": "symbol", "status": "found", "symbol": self.brief(n),
                "methods": [self.brief(x) for x in self.inside.get(n["file"], []) if n["kind"] == "class" and x["name"].startswith(n["name"] + ".")],
                "used_by": self._ends(self.into.get(n["id"], []), "from"), "uses": self._ends(self.out.get(n["id"], []), "to")}

    def file(self, path: str) -> Dict[str, Any]:
        path = path.strip().replace("\\", "/")
        path = path[2:] if path.startswith("./") else path
        n, answer = self.resolve("file:" + path if "file:" + path in self.nodes else path)
        if n is None or n["kind"] != "file":
            if n is not None:
                answer = {"status": "not_found", "name": clean(path), "candidates": [self.brief(self.nodes["file:" + n["file"]])]
                          if "file:" + n["file"] in self.nodes else []}
            return {"query": "file", **answer}
        f = n["name"]
        own = {n["id"], *(x["id"] for x in self.inside.get(f, []))}
        uses: Dict[str, Dict[str, Any]] = {}
        used: Dict[str, Dict[str, Any]] = {}
        for i in sorted(own):  # one row for each other file, store or service: what connects them
            for edges, end, rows in ((self.out, "to", uses), (self.into, "from", used)):
                for e in edges.get(i, []):
                    other = self.nodes[e[end]]
                    if other["id"] in own:
                        continue
                    local = other["kind"] in ("file", "function", "class")
                    key = other["file"] if local else other["id"]
                    row = rows.setdefault(key, {"name": key if local else other["name"], "kind": "file" if local else other["kind"],
                                                "names": set(), "resolved": False, "test": other["file"] in self._test_files()})
                    row["resolved"] |= e["resolved"]
                    target = self.nodes[e["to"]]
                    if target["kind"] in ("function", "class"):
                        row["names"].add(target["name"])

        def flat(rows: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
            return sorted(({**r, "names": sorted(r["names"])} for r in rows.values()), key=lambda r: (r["test"], not r["resolved"], r["kind"], r["name"]))
        return {"query": "file", "status": "found", "file": {k: n[k] for k in ("name", "language", "lines")},
                "defines": [self.brief(x) for x in self.inside.get(f, [])],
                "routes": [self.brief(x) for x in self.doc["nodes"] if x["kind"] == "route" and x["file"] == f],
                "findings": next((s for s in self.doc["hot_spots"] if s["file"] == f), None), "uses": flat(uses), "used_by": flat(used)}

    def path(self, a: str, b: str) -> Dict[str, Any]:
        """The shortest way from A to B along the links, through resolved links only when there is one. A file stands
        for everything in it, a class for its methods."""
        ends = []
        for name in (a, b):
            n, answer = self.resolve(name)
            if n is None:
                return {"query": "path", **answer}
            group = {n["id"]}
            if n["kind"] == "file":
                group |= {x["id"] for x in self.inside.get(n["name"], [])}
            elif n["kind"] == "class":
                group |= {x["id"] for x in self.inside.get(n["file"], []) if x["name"].startswith(n["name"] + ".")}
            ends.append((n, group))
        (start, src), (goal, dst) = ends
        out = {"query": "path", "from": self.brief(start), "to": self.brief(goal)}
        for backwards in (False, True):
            for sure in (True, False):
                steps = self._search(dst if backwards else src, src if backwards else dst, sure)
                if steps is not None:
                    return {**out, "status": "found", "reversed": backwards, "resolved": sure, "steps": steps}
        return {**out, "status": "no_path"}

    def _search(self, src: Set[str], dst: Set[str], sure: bool) -> Optional[List[Dict[str, Any]]]:
        if src & dst:
            return []
        came: Dict[str, Optional[Dict[str, Any]]] = {i: None for i in src}
        level = sorted(src)
        while level:
            nxt: List[str] = []
            for i in level:
                for e in self.out.get(i, []):
                    if e["to"] in came or sure and not e["resolved"]:
                        continue
                    came[e["to"]] = e
                    if e["to"] in dst:
                        steps: List[Dict[str, Any]] = []
                        step: Optional[Dict[str, Any]] = e
                        while step is not None:
                            steps.append({"from": self.brief(self.nodes[step["from"]]), **self.brief(self.nodes[step["to"]], step)})
                            step = came[step["from"]]
                        return steps[::-1]
                    nxt.append(e["to"])
            level = nxt
        return None

    # ------------------------------------------------------------ printing
    def _row(self, r: Dict[str, Any], at_edge: bool = False) -> str:
        """One line for a node at the other end of a link. `at_edge`: show where the link is, not the node."""
        via = r.get("via")
        spot = f"{via['file']}:{via['line']}" if at_edge and via else self.where(r)
        kind = "" if r["kind"] in ("function", "file") else r["kind"] + " "
        note = [] if via is None or via["kind"] == "calls" else [VERB[via["kind"]]]
        note += ["test"] if r.get("test") else []
        note += ["guess"] if via is not None and not via["resolved"] else []
        name = "top level of the file" if r["kind"] == "file" and at_edge else r["name"]
        return f"- {kind}{name} {spot}" + (f" ({', '.join(note)})" if note else "") + (f" auth {r['auth']}" if "auth" in r else "")

    def render(self, r: Dict[str, Any], budget: int = DEFAULT_BUDGET) -> str:
        note = f"> {self.doc['notice']}"
        if r["status"] in ("ambiguous", "not_found"):
            many = r["status"] == "ambiguous"
            head = f"{r['matches']} definitions match `{r['name']}`; ask again with one of these:" if many else \
                f"Nothing in the map is called `{r['name']}`." + (" Close names:" if r["candidates"] else "")
            rows = [f"- {c['file'] + ':' if c['kind'] in ('function', 'class') else ''}{c['name']} ({c['kind']}, {self.where(c)})" for c in r["candidates"]]
            return fit(f"{note}\n\n{head}", [("Candidates", rows)], budget)
        if r["query"] == "symbol":
            s = r["symbol"]
            head = f"# {s['kind']} {s['name']}\n{self.where(s)}" + (f"\nauth {s['auth']}" if "auth" in s else "")
            verb = {"store": "Read and written by", "service": "Used by"}.get(s["kind"], "Callers")
            return fit(f"{note}\n\n{head}" + ("" if r["used_by"] else "\nNothing in the map calls or refers to it."),
                       [(f"{verb} ({len(r['used_by'])})", [self._row(x, True) for x in r["used_by"]]),
                        (f"Calls and uses ({len(r['uses'])})", [self._row(x) for x in r["uses"]]),
                        (f"Methods ({len(r['methods'])})", [self._row(x) for x in r["methods"]])], budget)
        if r["query"] == "file":
            f, hot = r["file"], r["findings"]
            head = f"# {f['name']}\n{f['language']}, {f['lines']} lines"
            if hot:
                head += f"\nFindings: {', '.join(f'{v} {k}' for k, v in hot['severities'].items())} ({', '.join(hot['rules'])})"

            def link(x: Dict[str, Any]) -> str:
                names = x["names"]
                return (f"- {'' if x['kind'] == 'file' else x['kind'] + ' '}{x['name']}" + (f": {', '.join(names[:8])}" if names else "")
                        + (f" +{len(names) - 8}" if len(names) > 8 else "") + ("" if x["resolved"] else " (guess)"))
            tests = [x for x in r["used_by"] if x["test"]]
            return fit(f"{note}\n\n{head}",
                       [(f"Defines ({len(r['defines'])})", [self._row(x).replace(f" {f['name']}:", " :") for x in r["defines"]]),
                        ("Routes", [self._row(x) for x in r["routes"]]), (f"Uses ({len(r['uses'])})", [link(x) for x in r["uses"]]),
                        (f"Used by ({len(r['used_by']) - len(tests)})", [link(x) for x in r["used_by"] if not x["test"]]),
                        ("Used by tests", [link(x) for x in tests])], budget)
        a, b = r["from"], r["to"]
        head = f"# From {a['name']} ({self.where(a)}) to {b['name']} ({self.where(b)})"
        if r["status"] == "no_path":
            return f"{note}\n\n{head}\nNo path in either direction. Calls the map cannot see (reflection, string dispatch) may still connect them.\n"
        if not r["steps"]:
            return f"{note}\n\n{head}\nOne contains the other.\n"
        if r["reversed"]:
            head += "\nNo path that way; this is how the second reaches the first."
        if not r["resolved"]:
            head += "\nThere is no path over resolved links only: check the guesses."
        first = r["steps"][0]["from"]
        rows = [f"- {first['name']} {self.where(first)}"]
        rows += [f"- {VERB[s['via']['kind']]} {s['name']} {self.where(s)}, at {s['via']['file']}:{s['via']['line']}" + ("" if s["via"]["resolved"] else " (guess)")
                 for s in r["steps"]]
        return fit(f"{note}\n\n{head}", [("Steps", rows)], budget)


def answer(doc: Dict[str, Any], symbol: Optional[str] = None, file: Optional[str] = None, path: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
    """The answer to one focused question, or None when the overview was asked for."""
    v = View(doc)
    r = v.symbol(symbol) if symbol is not None else v.file(file) if file is not None else v.path(path[0], path[1]) if path else None
    return {"schema": SCHEMA, "notice": NOTICE, **r} if r is not None else None
