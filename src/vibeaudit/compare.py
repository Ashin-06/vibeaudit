"""Match the findings of two scans: `vibeaudit compare A.json B.json`, and the before/after check of `vibeaudit fix`.

A finding is the same finding when its rule and its code are the same, even when the code moved. Each pass below is
looser than the one before it and only sees what is still unmatched, so two identical lines never swap places.
"""
from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any, Callable, Dict, Hashable, List, Optional, Sequence, Tuple

from .model import SEVERITIES, Finding

Where = Callable[[Finding, bool], Hashable]  # (finding, it is from the later scan) -> a place both scans agree on


def code_text(f: Finding) -> str:
    """What identifies the finding apart from its place: the flagged line, or the message when there is no line."""
    return re.sub(r"\s+", " ", f.snippet).strip() or f.message


def match(before: Sequence[Finding], after: Sequence[Finding], where: Optional[Where] = None,
          ) -> Tuple[List[Tuple[Finding, Finding]], List[Finding], List[Finding]]:
    """(pairs of the same finding, findings only in `before`, findings only in `after`).

    With `where` (see `edited_places`) the files are known to be one edit apart, so a finding whose line was rewritten
    is still the same finding. Without it, the same code in another file is the same finding, moved."""
    place: Where = where or (lambda f, _later: f.line)
    passes: List[Callable[[Finding, bool], Hashable]] = [
        lambda f, later: (f.rule_id, f.file, code_text(f), f.message, place(f, later)),
        lambda f, later: (f.rule_id, f.file, code_text(f), place(f, later)),
        lambda f, _later: (f.rule_id, f.file, code_text(f)),
        (lambda f, later: (f.rule_id, f.file, place(f, later))) if where else
        (lambda f, _later: (f.rule_id, "", code_text(f) if f.snippet.strip() else id(f))),
    ]
    pairs: List[Tuple[Finding, Finding]] = []
    gone, new = list(before), list(after)
    for key in passes:
        waiting: Dict[Hashable, List[Finding]] = {}
        for f in gone:
            waiting.setdefault(key(f, False), []).append(f)
        left = []
        matched = set()
        for f in new:
            same = waiting.get(key(f, True))
            if same:
                old = same.pop(0)
                pairs.append((old, f))
                matched.add(id(old))
            else:
                left.append(f)
        gone, new = [f for f in gone if id(f) not in matched], left
    return pairs, gone, new


def edited_places(files: Dict[str, Tuple[str, str]]) -> Where:
    """Places that survive an edit, for files given as (text before, text after): a line outside the edit is its line
    number after the edit, and every line of one edited block is that block."""
    maps: Dict[str, Tuple[List[Hashable], List[Hashable]]] = {}
    for rel, (old, new) in files.items():
        a, b = old.split("\n"), new.split("\n")
        was: List[Hashable] = [None] * len(a)
        now: List[Hashable] = [None] * len(b)
        for n, (tag, i1, i2, j1, j2) in enumerate(difflib.SequenceMatcher(None, a, b).get_opcodes()):
            for k in range(i1, i2):
                was[k] = j1 + (k - i1) + 1 if tag == "equal" else ("edit", n)
            for k in range(j1, j2):
                now[k] = k + 1 if tag == "equal" else ("edit", n)
        maps[rel] = (was, now)

    def where(f: Finding, later: bool) -> Hashable:
        lines = maps[f.file][later] if f.file in maps else []
        return lines[f.line - 1] if 0 < f.line <= len(lines) else f.line
    return where


# ------------------------------------------------------------------ vibeaudit compare
def read_report(path: str) -> List[Finding]:
    """The findings of a JSON report (`scan --report json`); ValueError when the file is not one."""
    from .store import loads_json, read_bounded_bytes

    data = loads_json(read_bounded_bytes(Path(path), 50 * 1024 * 1024).decode("utf-8"))
    rows = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError("not a vibeaudit JSON report (no `findings` list)")
    out = []
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("rule_id"), str) or not isinstance(r.get("file"), str):
            raise ValueError("a finding has no rule_id or file")
        line = r.get("line")
        sev = str(r.get("severity") or "medium")
        out.append(Finding(r["rule_id"], r["file"], line if isinstance(line, int) else 0, str(r.get("message") or ""),
                           sev if sev in SEVERITIES else "medium", str(r.get("snippet") or ""),
                           title=str(r.get("title") or ""), fingerprint=str(r.get("fingerprint") or "")))
    return out


def compare(before: Sequence[Finding], after: Sequence[Finding]) -> Dict[str, Any]:
    """new, fixed, moved (the same code on another line or in another file) and unchanged findings."""
    def row(f: Finding) -> Dict[str, Any]:
        return {"rule_id": f.rule_id, "severity": f.severity, "file": f.file, "line": f.line, "title": f.title,
                "message": f.message, "fingerprint": f.fingerprint}

    pairs, gone, new = match(before, after)
    moved = [dict(row(b), **{"from": {"file": a.file, "line": a.line}}) for a, b in pairs if (a.file, a.line) != (b.file, b.line)]
    out: Dict[str, Any] = {"new": [row(f) for f in new], "fixed": [row(f) for f in gone], "moved": moved,
                           "unchanged": [row(b) for a, b in pairs if (a.file, a.line) == (b.file, b.line)]}
    out["summary"] = {k: len(v) for k, v in out.items()}
    return out


def render(d: Dict[str, Any]) -> str:
    out = []
    for kind, sign in (("new", "+"), ("fixed", "-"), ("moved", ">")):
        for r in d[kind]:
            came = f"  (was {r['from']['file']}:{r['from']['line']})" if kind == "moved" else ""
            out.append(f"{sign} {r['severity']:<8} {r['rule_id']:<9} {r['file']}:{r['line']}  {r['message']}{came}")
    out.append(", ".join(f"{n} {k}" for k, n in d["summary"].items()))
    return "\n".join(out)
