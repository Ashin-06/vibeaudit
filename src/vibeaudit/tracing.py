"""Flow traces for data-flow findings whose scanner records no propagation steps (the regex engines: JS/TS, Go, PHP
and the rest).

From the sink line, walk back through the enclosing function and follow the assignments that feed the names the sink
reads, to the line that reads request data or to a parameter. The steps join the finding's evidence as `steps`
(model.flow_trace turns them into the source -> propagation -> sink trace). A trace explains a finding; it never
creates or removes one. Python findings carry the steps their taint engine recorded and are left alone.
"""
from __future__ import annotations

import re
from typing import List, Optional, Set, Tuple

from .files import Project
from .model import Finding, make_evidence

# injection-shaped weaknesses: the findings a trace is for
TAINT_CWES = {"CWE-22", "CWE-23", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-90", "CWE-94", "CWE-95",
              "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-917", "CWE-918", "CWE-943", "CWE-1336"}
MAX_BACK = 120
MAX_STEPS = 12
MAX_LINE = 400
NAME = re.compile(r"\$?[A-Za-z_]\w*")
KEYWORDS = {"if", "else", "for", "while", "return", "const", "let", "var", "func", "function", "def", "await", "async",
            "new", "true", "false", "null", "nil", "None", "True", "False", "and", "or", "not", "in", "of", "is", "as",
            "this", "self", "string", "int", "err", "echo", "print", "range", "make", "len", "str", "fmt", "typeof",
            "undefined", "with", "from", "import", "public", "private", "static", "global", "$this"}
REQUEST = re.compile(r"\b(?:req|request|ctx|c|r)\s*\.\s*(?:query|params|body|args|form|json|data|files|headers|cookies|URL"
                     r"|FormValue|PostFormValue|Param|Query|PostForm|DefaultQuery|GetQuery|Bind\w*|ShouldBind\w*|input"
                     r"|get_json|values|GET|POST|nextUrl|searchParams)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"
                     r"|\bmux\.Vars\b|\bchi\.URLParam\b|\bsearchParams\b|\bparams\s*\.\s*\w|\$request\b|\bInput::")
HEADER = re.compile(r"^\s*(?:export\s+)?(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?(?:def|func|function)\b"
                    r"|=>\s*\{?\s*$")
# bounded and anchored at the line start: each pattern is tried once per line, at most 120 characters of target
ASSIGN = re.compile(r"^[ \t]*(?:(?:const|let|var|my|final|auto)[ \t]+)?([$\w,\[\]{}.*&:-][$\w,\[\]{}.*&: \t-]{0,120}?)"
                    r"(:=|\+=|\.=|\|\|=|\?\?=|=)(?![=>~])(.*)$")
LOOP = re.compile(r"^[ \t]*for[ \t]*\(?[ \t]*(?:(?:const|let|var)[ \t]+)?([$\w,]{1,60}(?:[ \t]*,[ \t]*[$\w]{1,60})?)[ \t]+"
                  r"(?:of|in|:=[ \t]*range)[ \t]+([^\n]{1,200}?)\)?[ \t]*[:{]?[ \t]*$")
FOREACH = re.compile(r"\bforeach[ \t]*\([ \t]*([^()\n]{1,200}?)[ \t]+as[ \t]+(?:\$\w+[ \t]*=>[ \t]*)?(\$\w+)")


def _names(text: str) -> Set[str]:
    """Variables a piece of code reads: no keywords, no called names, no attribute names (only their base)."""
    out = set()
    for m in NAME.finditer(text):
        before = text[max(0, m.start() - 2):m.start()]
        after = text[m.end():m.end() + 2].lstrip()
        if m.group(0) in KEYWORDS or before.endswith(".") or before.endswith("->") or after.startswith("("):
            continue
        out.add(m.group(0))
    return out


def _statement(lines: List[str], line: int) -> str:
    """The sink line plus continuation lines while its brackets are open (at most 4 more)."""
    text = lines[line - 1]
    i = line
    while text.count("(") > text.count(")") and i < len(lines) and i < line + 4:
        text += " " + lines[i]
        i += 1
    return text


def backward_slice(lines: List[str], line: int) -> Tuple[List[Tuple[int, str]], Optional[int]]:
    """(steps as (line, note) in source order, the line that reads request data or None)."""
    if not 0 < line <= len(lines):
        return [], None
    tracked = _names(_statement(lines, line)[:MAX_LINE])
    steps: List[Tuple[int, str]] = []
    source = None
    for n in range(line - 1, max(0, line - MAX_BACK), -1):
        if not tracked or len(steps) >= MAX_STEPS:
            break
        text = lines[n - 1]
        if len(text) > MAX_LINE:  # minified or generated code: no trace through it
            break
        if HEADER.search(text):
            params = tracked & _names(text.split("(", 1)[-1])
            if params:
                steps.append((n, "parameter " + ", ".join(sorted(params))))
            break
        hit, rhs, op = None, "", "="
        lm, fm = LOOP.match(text), FOREACH.search(text)
        if fm and fm.group(2) in tracked:
            hit, rhs = fm.group(2), fm.group(1)
        elif lm:
            got = [x.strip() for x in lm.group(1).split(",") if x.strip() in tracked]
            if got:
                hit, rhs = got[-1], lm.group(2)
        else:
            am = ASSIGN.match(text)
            if am and "==" not in am.group(1):
                lhs = [NAME.findall(part)[-1] for part in am.group(1).split(",") if NAME.findall(part)]
                got = [x for x in lhs if x in tracked]
                if got:
                    hit, rhs, op = got[-1], am.group(3), am.group(2)
        if hit is None:
            continue
        steps.append((n, f"assigned to {hit.lstrip('$')}"))
        if op == "=" or op == ":=":
            tracked.discard(hit)
        tracked |= _names(rhs)
        if REQUEST.search(text):
            source = n
            break
    steps.reverse()
    return steps, source


def add_traces(project: Project, findings: List[Finding]) -> None:
    """Attach propagation steps to data-flow findings that have none."""
    from .rules import RULES

    for f in findings:
        ev = f.evidence if isinstance(f.evidence, dict) else None
        if ev is not None and ("steps" in ev or not isinstance(ev.get("sink"), dict)):
            continue
        rule = RULES.get(f.rule_id)
        if ev is None and (rule is None or rule.cwe not in TAINT_CWES or not f.line):
            continue
        sf = project.get(f.file)
        if sf is None:
            continue
        steps, source = backward_slice((sf.text or "").split("\n"), f.line)
        if not steps:
            continue
        if ev is None:
            ev = make_evidence("request" if source else "unknown", f.rule_id, f.file, f.line,
                               source_line=source or steps[0][0], source_expr=sf.line(source or steps[0][0]).strip()[:120])
        else:  # copied: the scan cache and vibeaudit watch hold the same evidence dicts
            ev = dict(ev)
            if not ev["source"].get("line") and source and ev["source"].get("file") in (None, f.file):
                ev["source"] = dict(ev["source"], line=source, expr=sf.line(source).strip()[:120], file=f.file)
        ev["steps"] = [{"file": f.file, "line": n, "note": note} for n, note in steps]
        f.evidence = ev
