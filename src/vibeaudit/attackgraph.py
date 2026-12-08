"""Attack graph: entry points, auth checks, model output, database and outbound calls, and sinks, joined into ranked
multi-step paths. Every step names the finding or route behind it, so a path can be checked by hand.

Nodes come from the route model (entry points and their auth check) and from findings (each placed on one stage by its
rule and its data-flow evidence). Edges follow the order data moves inside one handler, plus the evidence trace of a
finding whose source is in another file. Findings a probe refuted stay in the graph but add nothing to a path's rank."""
from __future__ import annotations

from typing import Dict, List, Optional

from .model import SEVERITY_RANK, Finding, Route, evidence_summary

STAGES = ("entry", "auth", "llm_output", "db", "outbound", "sink")
STAGE_LABEL = {"entry": "entry point", "auth": "auth check", "llm_output": "model output", "db": "database",
               "outbound": "outbound request", "sink": "sink"}
AUTH_RULES = {"AUTH001", "AUTH002", "AUTH003", "AUTH008", "AUTH016", "AUTH017", "AUTH018", "AUTH019", "JAVA001",
              "JAVA003", "CSHARP001"}
DB_RULES = {"BE001", "AUTH005", "AUTH006", "LLM010"}
OUTBOUND_RULES = {"BE005", "MCP005", "LLM030"}
SINK_STAGE = {"sql": "db", "network": "outbound"}
MODEL_SOURCES = {"model_output", "tool_argument", "retrieved_document"}
WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
MAX_PATHS = 50


def stage(f: Finding) -> str:
    """Where a finding sits on a path: auth (a missing or broken check), db, outbound, llm_output or sink."""
    if f.rule_id in AUTH_RULES:
        return "auth"
    sink = ((f.evidence or {}).get("sink") or {}).get("kind") if isinstance(f.evidence, dict) else None
    if sink in SINK_STAGE:
        return SINK_STAGE[sink]
    if f.rule_id in DB_RULES:
        return "db"
    if f.rule_id in OUTBOUND_RULES:
        return "outbound"
    if f.rule_id.startswith(("LLM", "MCP")) and not sink:
        return "llm_output"
    return "sink"


def _source(f: Finding) -> dict:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    src = ev.get("source")
    return src if isinstance(src, dict) else {}


def route_of(f: Finding, routes: List[Route]) -> Optional[Route]:
    """The route whose handler holds the finding, or whose handler holds the finding's traced source."""
    for file, line in ((f.file, f.line), (_source(f).get("file"), _source(f).get("line"))):
        if not file or not line:
            continue
        for r in routes:
            if r.file == file and r.line <= line <= r.line + r.body.count("\n") + 1:
                return r
    return None


def _verification(f: Finding) -> str:
    return (f.verification or {}).get("status", "static")


def _step(f: Finding) -> dict:
    v = f.verification or {}
    step = {"stage": stage(f), "rule_id": f.rule_id, "title": f.title or f.rule_id, "severity": f.severity,
            "file": f.file, "line": f.line, "fingerprint": f.fingerprint,
            "evidence": evidence_summary(f.evidence) or f.snippet[:160] or f.message[:160],
            "verification": _verification(f)}
    if v.get("reason"):
        step["verification_reason"] = v["reason"]
    return step


def _rank(entry_open: bool, steps: List[dict]) -> int:
    live = [s for s in steps if s["verification"] != "dynamically_refuted"]
    score = sum(WEIGHT.get(s["severity"], 0) for s in live)
    score += 3 * max(0, len({s["stage"] for s in live}) - 1)  # a chain across stages beats one isolated finding
    score += 8 * sum(s["verification"] == "dynamically_confirmed" for s in live)
    return score + (5 if entry_open and live else 0)


def build(findings: List[Finding], routes: List[Route]) -> dict:
    """{"nodes", "edges", "paths"}; paths are ranked, highest first, and each step carries its evidence."""
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []
    by_route: Dict[int, List[Finding]] = {}
    by_model: Dict[str, List[Finding]] = {}
    for f in findings:
        r = route_of(f, routes)
        if r is not None:
            by_route.setdefault(id(r), []).append(f)
        elif _source(f).get("kind") in MODEL_SOURCES:  # no HTTP entry, but model output reaches it
            by_model.setdefault(str(_source(f).get("file") or f.file), []).append(f)

    def node(nid: str, **attrs) -> str:
        nodes.setdefault(nid, {"id": nid, **attrs})
        return nid

    def chain(ids: List[str], why: str) -> None:
        for a, b in zip(ids, ids[1:], strict=False):
            edges.append({"from": a, "to": b, "why": why})

    paths: List[dict] = []
    for r in routes:
        fs = by_route.get(id(r))
        if not fs:
            continue
        method = "/".join(r.methods) or "ANY"
        entry = node(f"route:{r.file}:{r.line}", kind="entry", label=f"{method} {r.path}", file=r.file, line=r.line)
        gate = node(f"auth:{r.file}:{r.line}", kind="auth", label="auth check" if r.has_auth else "no auth check",
                    file=r.file, line=r.line)
        steps = sorted((_step(f) for f in fs), key=lambda s: (STAGES.index(s["stage"]), SEVERITY_RANK.get(s["severity"], 9)))
        ids = [entry, gate]
        for s in steps:
            ids.append(node(f"finding:{s['fingerprint'] or s['rule_id'] + ':' + s['file'] + ':' + str(s['line'])}",
                            kind=s["stage"], label=f"{s['rule_id']} {s['title']}", file=s["file"], line=s["line"],
                            verification=s["verification"]))
        chain(ids, f"handler of {method} {r.path}")
        open_entry = not r.has_auth or any(s["stage"] == "auth" and s["verification"] == "dynamically_confirmed" for s in steps)
        head: List[dict] = [{"stage": "entry", "title": f"{method} {r.path}", "file": r.file, "line": r.line,
                 "evidence": f"{r.framework} route"},
                {"stage": "auth", "title": "auth check found" if r.has_auth else "no auth check found",
                 "file": r.file, "line": r.line, "evidence": "route model (has_auth)"}]
        paths.append(_path(f"{'anonymous' if not r.has_auth else 'signed-in'} {method} {r.path}", open_entry, head, steps))

    for file, fs in sorted(by_model.items()):
        entry = node(f"model:{file}", kind="llm_output", label=f"model output in {file}", file=file, line=0)
        steps = sorted((_step(f) for f in fs), key=lambda s: STAGES.index(s["stage"]))
        chain([entry] + [node(f"finding:{s['fingerprint']}", kind=s["stage"], label=f"{s['rule_id']} {s['title']}",
                              file=s["file"], line=s["line"], verification=s["verification"]) for s in steps],
              "evidence trace from model output")
        head = [{"stage": "llm_output", "title": "model output or a model-chosen tool argument", "file": file, "line": 0,
                 "evidence": "untrusted for the code that uses it"}]
        paths.append(_path(f"model output in {file}", True, head, steps))

    paths.sort(key=lambda p: (-p["score"], p["title"]))
    for i, p in enumerate(paths[:MAX_PATHS], 1):
        p["rank"] = i
    return {"nodes": list(nodes.values()), "edges": edges, "paths": paths[:MAX_PATHS]}


def _path(title: str, entry_open: bool, head: List[dict], steps: List[dict]) -> dict:
    live = [s for s in steps if s["verification"] != "dynamically_refuted"]
    sev = min((s["severity"] for s in live), key=lambda s: SEVERITY_RANK.get(s, 9), default="info")
    stages = [s["stage"] for s in head + steps]
    return {"title": title + ": " + " -> ".join(dict.fromkeys(STAGE_LABEL[s] for s in stages)),
            "severity": sev, "score": _rank(entry_open, steps), "anonymous": entry_open,
            "confirmed": sum(s["verification"] == "dynamically_confirmed" for s in steps),
            "refuted": sum(s["verification"] == "dynamically_refuted" for s in steps),
            "steps": head + steps}
