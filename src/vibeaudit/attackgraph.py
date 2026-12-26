"""Attack graph: entry points, findings and the evidence that links them, in three labelled tiers.

- code association: findings that share a route handler but have no data flow between them. They are listed per
  route and never chained into a path.
- potential attack path (a "candidate"): an entry point (an HTTP route or model output) linked to one or more findings
  by evidence the static analysis recorded: a taint flow, a call argument or return value (interprocedural or
  cross-module), model output, or a named shared store.
- verified attack path: a candidate whose every finding step has a `vibeaudit verify` dynamically_confirmed result.

Every edge names its two nodes, both locations, the evidence type, a confidence and a verification state. Paths are
ranked by evidence strength, reachability, trust-boundary crossings, attacker control, auth bypass and runtime
confirmation, never by how many stages or categories they touch. A refuted step breaks the path (score 0)."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .model import SEVERITY_RANK, Finding, Route, evidence_summary

STAGES = ("entry", "auth", "llm_output", "db", "outbound", "sink")
STAGE_LABEL = {"entry": "entry point", "auth": "auth check", "llm_output": "model output", "db": "database",
               "outbound": "outbound request", "sink": "sink"}
AUTH_RULES = {"AUTH001", "AUTH002", "AUTH003", "AUTH008", "AUTH016", "AUTH017", "AUTH018", "AUTH019", "JAVA001",
              "JAVA003", "CSHARP001", "TRUST001", "CTL005"}
DB_RULES = {"BE001", "AUTH005", "AUTH006", "LLM010"}
OUTBOUND_RULES = {"BE005", "MCP005", "LLM030"}
SINK_STAGE = {"sql": "db", "network": "outbound"}
MODEL_SOURCES = {"model_output", "tool_argument", "retrieved_document"}
CONFIRMED, REFUTED = "dynamically_confirmed", "dynamically_refuted"

# Edge evidence types, strongest first, with the points each adds to a path's rank and its confidence.
TAINT, CALL, MODEL, SHARED, ASSOC = "taint_flow", "call_arg_return", "model_output", "shared_state", "same_route_association"
EVIDENCE_WEIGHT = {TAINT: 6, CALL: 6, MODEL: 5, SHARED: 3, ASSOC: 0}
EVIDENCE_CONFIDENCE = {TAINT: "high", CALL: "high", MODEL: "medium", SHARED: "medium", ASSOC: "low"}
TIER_ASSOC, TIER_POTENTIAL, TIER_VERIFIED = "code_association", "potential_attack_path", "verified_attack_path"
TIER_LABEL = {TIER_ASSOC: "code association (no data flow shown)", TIER_POTENTIAL: "candidate attack path",
              TIER_VERIFIED: "verified attack path"}
SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
GENERIC_NAMES = {"self", "this", "req", "request", "res", "response", "ctx", "app", "os", "json", "str", "data", "args"}
SHARED_STORE_NAME = re.compile(
    r"(?i)(?:session|cache|redis|store|memory|state|queue|topic|bucket|table|db|collection|context|prompt_store)"
)
NAME = re.compile(r"[A-Za-z_$][\w$]{2,}")
MAX_PATHS = 50
MAX_DEPTH = 6


def stage(f: Finding) -> str:
    """Where a finding sits: auth (a missing or broken check), db, outbound, llm_output or sink."""
    if f.rule_id in AUTH_RULES:
        return "auth"
    sink = _ev(f, "sink").get("kind")
    if sink in SINK_STAGE:
        return SINK_STAGE[sink]
    if f.rule_id in DB_RULES:
        return "db"
    if f.rule_id in OUTBOUND_RULES:
        return "outbound"
    if f.rule_id.startswith(("LLM", "MCP")) and not sink:
        return "llm_output"
    return "sink"


def _is_capability_only(f: Finding) -> bool:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    return ev.get("tier") == "capability_combination" or ev.get("kind") == "capability combination"


def _ev(f: Finding, key: str) -> dict:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    part = ev.get(key)
    return part if isinstance(part, dict) else {}


def _source(f: Finding) -> dict:
    return _ev(f, "source")


def _loc(file: object, line: object) -> dict:
    return {"file": str(file or ""), "line": int(line) if isinstance(line, int) else 0}


def _sink_loc(f: Finding) -> Tuple[str, int]:
    s = _ev(f, "sink")
    return (str(s.get("file") or f.file), int(s.get("line") or f.line))


def route_of(f: Finding, routes: List[Route]) -> Optional[Route]:
    """The route whose handler holds the finding, or whose handler holds the finding's traced source."""
    for file, line in ((f.file, f.line), (_source(f).get("file"), _source(f).get("line"))):
        if not file or not line:
            continue
        for r in routes:
            if r.file == file and r.line <= line <= r.line + r.body.count("\n") + 1:
                return r
    return None


def _in_route(r: Route, file: object, line: object) -> bool:
    return bool(file == r.file and isinstance(line, int) and r.line <= line <= r.line + r.body.count("\n") + 1)


def _verification(f: Finding) -> str:
    """Only a `vibeaudit verify` result counts; anything else is static."""
    return str((f.verification or {}).get("status") or "static")


def _fid(f: Finding) -> str:
    return "finding:" + (f.fingerprint or f"{f.rule_id}:{f.file}:{f.line}")


def _step(f: Finding) -> dict:
    v = f.verification or {}
    step = {"stage": stage(f), "rule_id": f.rule_id, "title": f.title or f.rule_id, "severity": f.severity,
            "file": f.file, "line": f.line, "fingerprint": f.fingerprint,
            "evidence": evidence_summary(f.evidence) or f.snippet[:160] or f.message[:160],
            "verification": _verification(f)}
    if v.get("reason"):
        step["verification_reason"] = v["reason"]
    return step


def _names(text: object) -> set:
    return {n for n in NAME.findall(str(text or "")) if n.lower() not in GENERIC_NAMES}


def relation(a: Finding, b: Finding, *, same_route: bool = False) -> Optional[Tuple[str, str]]:
    """(evidence type, why) when the static evidence shows data moving from finding `a` to finding `b`, else None."""
    if a is b or not _ev(a, "sink"):  # only a data-flow finding (one with a traced sink) can feed another
        return None
    src = _source(b)
    a_sink = _sink_loc(a)
    if src.get("file") and src.get("line") and (src["file"], src["line"]) in {a_sink, (a.file, a.line)}:
        kind = MODEL if src.get("kind") in MODEL_SOURCES else TAINT
        return kind, f"{b.rule_id}'s traced source ({src.get('kind')}) is {a.rule_id}'s sink at {src['file']}:{src['line']}"
    flow = b.evidence.get("flow") if isinstance(b.evidence, dict) else None
    for hop in flow if isinstance(flow, list) else []:
        if isinstance(hop, dict) and (hop.get("file"), hop.get("line")) in {a_sink, (a.file, a.line)}:
            return CALL, f"{b.rule_id}'s data passes {a.rule_id} at {hop['file']}:{hop['line']} ({hop.get('note') or 'call'})"
    a_call, b_expr = _ev(a, "sink").get("call"), src.get("expr")
    shared = _names(a_call) & _names(b_expr)
    if shared and a_sink[0] == src.get("file") and isinstance(src.get("line"), int) and a_sink[1] < src["line"]:
        store_hits = [n for n in sorted(shared) if SHARED_STORE_NAME.search(n)]
        if not same_route and not store_hits:
            return None
        name = store_hits[0] if store_hits else sorted(shared)[0]
        return SHARED, f"{a.rule_id} writes `{name}` at {a_sink[0]}:{a_sink[1]} and {b.rule_id} reads it at line {src['line']}"
    return None


def _edge(a: str, a_loc: dict, b: str, b_loc: dict, kind: str, why: str, states: List[str]) -> dict:
    if REFUTED in states:
        state = REFUTED
    elif states and all(s == CONFIRMED for s in states):
        state = CONFIRMED
    else:
        state = "inconclusive" if "inconclusive" in states else "static"
    return {"from": a, "to": b, "from_location": a_loc, "to_location": b_loc, "evidence_type": kind,
            "confidence": EVIDENCE_CONFIDENCE[kind], "verification": state, "why": why}


def _mcp_entry_paths(
    fs: List[Finding],
    node,
    fnode,
    edges: List[dict],
    out: Dict[str, List[Tuple[str, dict]]],
    by_id: Dict[str, Finding],
    incoming: set,
    paths: List[dict],
) -> None:
    """Create MCP tool/server entry paths for MCP exposure/authz findings not already linked under a route."""
    mcp_entries = {"MCP003", "MCP004", "MCP005", "MCP007"}
    already = {step.get("fingerprint") for p in paths for step in p.get("steps", []) if step.get("fingerprint")}
    for f in fs:
        if f.rule_id not in mcp_entries or _fid(f) in incoming or (f.fingerprint and f.fingerprint in already):
            continue
        if _is_capability_only(f):
            continue
        kind = "mcp_server" if f.rule_id == "MCP007" else "mcp_tool"
        entry = node(f"{kind}:{f.file}:{f.line}", kind=kind, label=f"{f.rule_id} entry in {f.file}", file=f.file, line=f.line)
        e = _edge(entry, _loc(f.file, f.line), fnode(f), _loc(f.file, f.line), MODEL,
                  f"MCP entry {f.rule_id} at {f.file}:{f.line}", [_verification(f)])
        edges.append(e)
        head = [{"stage": "entry", "title": f"{kind.replace('_', ' ')} ({f.rule_id})", "file": f.file, "line": f.line,
                 "evidence": f.title or f.rule_id}]
        _walk([(f, e)], out, by_id, head, f"{kind.replace('_', ' ')} in {f.file}", True, f.rule_id in ("MCP003", "MCP007"),
              external=(f.rule_id == "MCP007"), paths=paths)


def build(findings: List[Finding], routes: List[Route]) -> dict:
    """{"nodes", "edges", "paths", "associations"}: paths are ranked candidates (or verified), each step and edge
    carries its evidence; associations list same-route findings that no evidence links."""
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []
    fs = [f for f in findings if f.rule_id not in AUTH_RULES]  # auth findings qualify an entry, they carry no data
    by_id = {_fid(f): f for f in findings}

    def node(nid: str, **attrs) -> str:
        nodes.setdefault(nid, {"id": nid, **attrs})
        return nid

    def fnode(f: Finding) -> str:
        return node(_fid(f), kind=stage(f), label=f"{f.rule_id} {f.title or f.rule_id}", file=f.file, line=f.line,
                    verification=_verification(f))

    # finding -> finding edges, from evidence only
    out: Dict[str, List[Tuple[str, dict]]] = {}
    incoming: set = set()
    touches: Dict[tuple, List[Finding]] = {}  # where each finding's evidence starts or passes, so pairs are not O(n^2)
    for b in fs:
        src = _source(b)
        flow = b.evidence.get("flow") if isinstance(b.evidence, dict) else None
        keys = {(src.get("file"), src.get("line"))} | {(src.get("file"), n) for n in _names(src.get("expr"))}
        keys |= {(h.get("file"), h.get("line")) for h in (flow if isinstance(flow, list) else []) if isinstance(h, dict)}
        for k in keys:
            touches.setdefault(k, []).append(b)
    route_by_f = {id(f): route_of(f, routes) for f in fs}
    for a in fs:
        if not _ev(a, "sink"):
            continue
        sink = _sink_loc(a)
        ra = route_by_f.get(id(a))
        at = [sink, (a.file, a.line)] + [(sink[0], n) for n in sorted(_names(_ev(a, "sink").get("call")))]
        for b in {id(b): b for k in at for b in touches.get(k, [])}.values():
            rb = route_by_f.get(id(b))
            rel = relation(a, b, same_route=(ra is not None and ra is rb))
            if rel:
                e = _edge(fnode(a), _loc(*_sink_loc(a)), fnode(b), _loc(_source(b).get("file"), _source(b).get("line")),
                          rel[0], rel[1], [_verification(a), _verification(b)])
                edges.append(e)
                out.setdefault(e["from"], []).append((e["to"], e))
                incoming.add(e["to"])

    paths: List[dict] = []
    associations: List[dict] = []
    for r in routes:
        in_route = [f for f in findings if route_of(f, [r]) is r]
        if not in_route:
            continue
        method = "/".join(r.methods) or "ANY"
        entry = node(f"route:{r.file}:{r.line}", kind="entry", label=f"{method} {r.path}", file=r.file, line=r.line,
                     authenticated=r.has_auth)
        auth = [f for f in in_route if f.rule_id in AUTH_RULES]
        bypass = [f for f in auth if _verification(f) != REFUTED]
        anonymous = not r.has_auth or any(_verification(f) == CONFIRMED for f in auth)
        head = [{"stage": "entry", "title": f"{method} {r.path}", "file": r.file, "line": r.line,
                 "evidence": f"{r.framework} route"},
                {"stage": "auth", "title": "auth check found" if r.has_auth else "no auth check found",
                 "file": r.file, "line": r.line, "evidence": "route model (has_auth)"}]
        head += [_step(f) for f in auth]
        starts = []
        for f in in_route:
            src = _source(f)
            if (f.rule_id in AUTH_RULES or _is_capability_only(f) or src.get("kind") != "request"
                    or not _in_route(r, src.get("file"), src.get("line"))):
                continue
            e = _edge(entry, _loc(r.file, r.line), fnode(f), _loc(src.get("file"), src.get("line")), TAINT,
                      f"request data read at {src['file']}:{src['line']} reaches {f.rule_id}", [_verification(f)])
            edges.append(e)
            starts.append((f, e))
        linked = _walk(starts, out, by_id, head, f"{method} {r.path}", anonymous, bool(bypass), external=True, paths=paths)
        loose = [f for f in in_route if f.rule_id not in AUTH_RULES and _fid(f) not in linked and _fid(f) not in incoming]
        if loose:
            for f in loose:
                edges.append(_edge(entry, _loc(r.file, r.line), fnode(f), _loc(f.file, f.line), ASSOC,
                                   f"in the handler of {method} {r.path}; no data flow from the request was traced",
                                   [_verification(f)]))
            associations.append({"tier": TIER_ASSOC, "label": TIER_LABEL[TIER_ASSOC], "route": f"{method} {r.path}",
                                 "file": r.file, "line": r.line, "anonymous": anonymous,
                                 "findings": [_step(f) for f in sorted(loose, key=lambda f: f.line)]})

    by_model: Dict[str, List[Finding]] = {}
    for f in fs:  # model output reaching a sink that no other finding feeds
        if not _is_capability_only(f) and _source(f).get("kind") in MODEL_SOURCES and _fid(f) not in incoming:
            by_model.setdefault(str(_source(f).get("file") or f.file), []).append(f)
    for file, group in sorted(by_model.items()):
        entry = node(f"model:{file}", kind="llm_output", label=f"model output in {file}", file=file, line=0)
        starts = []
        for f in group:
            src = _source(f)
            e = _edge(entry, _loc(src.get("file"), src.get("line")), fnode(f), _loc(f.file, f.line), MODEL,
                      f"{src.get('kind')} read at {src.get('file')}:{src.get('line')} reaches {f.rule_id}",
                      [_verification(f)])
            edges.append(e)
            starts.append((f, e))
        head = [{"stage": "llm_output", "title": "model output or a model-chosen tool argument", "file": file,
                 "line": 0, "evidence": "untrusted for the code that uses it"}]
        _walk(starts, out, by_id, head, f"model output in {file}", True, False, external=False, paths=paths)

    _mcp_entry_paths(fs, node, fnode, edges, out, by_id, incoming, paths)

    paths.sort(key=lambda p: (-p["score"], p["title"]))
    for i, p in enumerate(paths[:MAX_PATHS], 1):
        p["rank"] = i
    return {"nodes": list(nodes.values()), "edges": edges, "paths": paths[:MAX_PATHS], "associations": associations}


def _walk(starts, out, by_id, head, where, anonymous, bypass, external, paths) -> set:
    """One path per maximal evidence chain from the entry; returns the ids of the findings it reached."""
    seen: set = set()

    def go(chain: List[Tuple[Finding, dict]]) -> None:
        last = _fid(chain[-1][0])
        seen.add(last)
        nxt = [(to, e) for to, e in out.get(last, []) if to not in {_fid(f) for f, _ in chain}]
        if not nxt or len(chain) >= MAX_DEPTH:
            paths.append(_path(where, head, chain, anonymous, bypass, external))
            return
        for to, e in nxt:
            go(chain + [(by_id[to], e)])

    for f, e in starts:
        go([(f, e)])
    return seen


def _path(where: str, head: List[dict], chain: List[Tuple[Finding, dict]], anonymous: bool, bypass: bool,
          external: bool) -> dict:
    steps = [_step(f) for f, _ in chain]
    states = [s["verification"] for s in steps]
    refuted = REFUTED in states
    verified = bool(states) and all(s == CONFIRMED for s in states)
    tier = TIER_VERIFIED if verified else TIER_POTENTIAL
    files = [head[0]["file"]] + [s["file"] for s in steps]
    factors = {
        "evidence": sum(EVIDENCE_WEIGHT[e["evidence_type"]] for _, e in chain),
        "reachability": 6 if external and anonymous else 4 if external else 3,
        "trust_boundaries": 2 * (sum(a != b for a, b in zip(files, files[1:], strict=False))
                                 + sum(e["evidence_type"] == MODEL for _, e in chain)),
        "attacker_control": 4 if external or any(e["evidence_type"] == MODEL for _, e in chain) else 0,
        "auth_bypass": 5 if bypass else 0,
        "runtime_confirmation": 8 * states.count(CONFIRMED),
        "severity": max((SEVERITY_WEIGHT.get(s["severity"], 0) for s in steps), default=0),
    }
    sev = min((s["severity"] for s in steps), key=lambda s: SEVERITY_RANK.get(s, 9), default="info")
    word = "Verified" if verified else "Candidate"
    route_head = "anonymous " if external and anonymous else "signed-in " if external else ""
    return {"tier": tier, "label": TIER_LABEL[tier], "evidence_tier": "data_flow_evidence",
            "title": f"{word}: {route_head}{where} -> " + " -> ".join(f"{s['rule_id']} ({STAGE_LABEL[s['stage']]})"
                                                                     for s in steps),
            "severity": sev, "score": 0 if refuted else sum(factors.values()), "ranking": factors,
            "anonymous": anonymous, "confirmed": states.count(CONFIRMED), "refuted": states.count(REFUTED),
            "steps": head + steps, "edges": [e for _, e in chain]}
