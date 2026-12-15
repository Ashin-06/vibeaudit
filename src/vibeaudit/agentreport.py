"""`vibeaudit agents --security` and `--simulate TOOL`: one view of what the project's agents may do and how they could be
turned, built from the tool inventory (agentmap), the scan's findings and the attack graph. Nothing is executed: a
finding is a static suspicion unless a `vibeaudit verify` result says it was confirmed."""
from __future__ import annotations

import html
from typing import Any, Dict, List, Set, Tuple

from . import __version__, attackgraph
from .agentmap import AUTHORITY
from .mcp_probe import printable
from .model import SEVERITY_RANK, Finding

STATUS = {attackgraph.CONFIRMED: "dynamically-confirmed", attackgraph.REFUTED: "not-reproduced"}
SUSPICION = "static-suspicion"
NOTE = ("Static analysis: nothing was run. A finding is a suspicion until a test confirms it (`vibeaudit verify` for web "
        "routes, `vibeaudit mcp-test` for your own MCP servers), and an empty section means no rule matched, not that "
        "the risk is absent.")
# (id, title, what it answers, rules)
SECTIONS: Tuple[Tuple[str, str, str, frozenset], ...] = (
    ("permissions", "Permissions", "What may each agent do, and with which credentials?", frozenset((
        "LLM005", "LLM006", "LLM013", "LLM014", "LLM016", "MCP002", "MCP003", "MCP004", "MCP006", "MCP007"))),
    ("tool_execution", "Tool execution", "Where does a model's choice run as code, a command or a write?", frozenset((
        "LLM002", "LLM009", "LLM015", "LLM019", "LLM020", "LLM028", "LLM029"))),
    ("prompt_injection", "Prompt injection", "Where can outside text become instructions?", frozenset((
        "LLM001", "LLM021", "LLM025", "LLM026", "LLM027", "LLM032"))),
    ("memory_retrieval", "Memory and retrieval poisoning", "Can one user or document change what others' agents read?",
     frozenset(("LLM010", "LLM022", "LLM031", "LLM033", "LLM034", "LLM035", "LLM036"))),
    ("cross_agent", "Cross-agent trust", "Which agent can make another one act, or feed it content?", frozenset()),
    ("exfiltration", "Data exfiltration paths", "How could private data leave?", frozenset(("LLM030", "MCP001", "MCP005"))),
)


def _finding(f: Finding) -> Dict[str, Any]:
    state = str((f.verification or {}).get("status") or "")
    return {"rule_id": f.rule_id, "severity": f.severity, "title": f.title, "file": f.file, "line": f.line, "message": f.message,
            "fingerprint": f.fingerprint, "preview": f.preview, "status": STATUS.get(state, SUSPICION)}


def _crosses(f: Finding) -> bool:
    """An agent chain (LLM029, LLM030) whose steps belong to more than one agent."""
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    chain = ev.get("chain")
    return bool(ev.get("handoff") or ev.get("authority_path")
                or any(isinstance(s, dict) and s.get("context_flow") for s in (chain if isinstance(chain, list) else [])))


def _does(tool: Dict[str, Any]) -> str:
    what = ", ".join(f"{cap} ({call})" for cap, call in tool["actions"].items())
    return f"tool {tool['name']} ({tool['file']}:{tool['line']}): {what}; guards: {', '.join(tool['guards']) or 'none'}"


def _facts(inv: Dict[str, Any]) -> Dict[str, List[str]]:
    """What the inventory says for each section, whether or not a rule fired."""
    tools, agents = inv["tools"], inv["agents"]
    held = {tid for a in agents for tid in a["tool_ids"]}
    permissions = [f"agent {a['name']} ({a['file']}:{a['line']}): {', '.join(a['privileges']) or 'no sensitive capability found'}; "
                   f"tools: {', '.join(a['tools']) or 'none'}" for a in agents]
    permissions += [f"tool {t['name']} ({t['file']}:{t['line']}) is not linked to an agent" for t in tools if t["id"] not in held]
    cross: List[str] = []
    memory: List[str] = []
    for a in agents:
        for e in a["edges"]:
            line = f"{a['name']} {e['kind']} {e['to']}"
            (memory if e["kind"] == "shares_memory_with" else cross).append(
                line + (" (passes authority)" if e["kind"] in AUTHORITY else " (passes content)"))
        cross += [f"{a['name']} gains {', '.join(e['gains'])} through {e['to']} ({e['edge']})" for e in a["escalations"]]
    return {
        "permissions": permissions,
        "tool_execution": [_does(t) for t in tools if t["actions"]],
        "prompt_injection": [f"tool {t['name']} ({t['file']}:{t['line']}) returns untrusted content: {t['reads_untrusted']}"
                             for t in tools if t["reads_untrusted"]],
        "memory_retrieval": memory,
        "cross_agent": cross,
        "exfiltration": [f"tool {t['name']} ({t['file']}:{t['line']}) sends data to a destination the model chooses: {t['sends_out']}"
                         for t in tools if t["sends_out"]]
        + [f"tool {t['name']} ({t['file']}:{t['line']}) reads private data: {t['reads_private']}" for t in tools if t["reads_private"]],
    }


def build(root: str, inv: Dict[str, Any], findings: List[Finding], graph: Dict[str, Any]) -> Dict[str, Any]:
    facts = _facts(inv)
    sections, used = [], {}
    for key, title, question, rules in SECTIONS:
        picked = [f for f in findings if f.rule_id in rules or (key == "cross_agent" and _crosses(f))]
        picked.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line))
        used.update({f.fingerprint: _finding(f) for f in picked})
        sections.append({"id": key, "title": title, "question": question, "facts": facts[key],
                         "findings": [_finding(f) for f in picked]})
    paths = [{"title": p["title"], "severity": p["severity"], "score": p["score"],
              "status": "dynamically-confirmed" if p["tier"] == attackgraph.TIER_VERIFIED else
              "not-reproduced" if p["refuted"] else SUSPICION,
              "steps": [{k: s.get(k, "") for k in ("stage", "rule_id", "title", "file", "line", "evidence")} for s in p["steps"]]}
             for p in graph.get("paths", [])
             if any(s.get("fingerprint") in used or s["stage"] == "llm_output" for s in p["steps"])]
    states = [f["status"] for f in used.values()]
    return {"schema_version": 1, "root": root, "note": NOTE,
            "summary": {"agents": len(inv["agents"]), "tools": len(inv["tools"]), "findings": len(used),
                        "by_status": {s: states.count(s) for s in ("dynamically-confirmed", "not-reproduced", SUSPICION)}},
            "sections": sections, "attack_paths": paths, "unresolved": inv.get("unresolved", [])}


# ---------------------------------------------------------------- --simulate TOOL

EVERYTHING = {"shell": "commands", "code": "code"}


def _powers(tool: Dict[str, Any]) -> Dict[str, List[str]]:
    """What whoever fills this tool's arguments could read, change and send."""
    out: Dict[str, List[str]] = {"read": [], "change": [], "send": []}
    for cap, call in tool["actions"].items():
        if cap in EVERYTHING:
            how = f"by running {EVERYTHING[cap]} the model writes ({call})"
            out["read"].append(f"any file, environment variable or local service the app's account can reach, {how}")
            out["change"].append(f"any file or process the app's account can change, {how}")
            out["send"].append(f"anything it read, to any reachable host, {how}")
        elif cap == "file write":
            out["change"].append(f"files: the model chooses what is written, moved or deleted, or where ({call})")
        elif cap == "database":
            out["change"].append(f"database rows, within the app's database account ({call})")
        elif cap == "payment":
            out["change"].append(f"money: charges, refunds or transfers ({call})")
        elif cap == "message":
            out["send"].append(f"messages in the app's name ({call})")
        else:
            out["change"].append(f"{cap} ({call})")
    if tool["reads_private"]:
        out["read"].append(f"private data: {tool['reads_private']}")
    if tool["reads_untrusted"]:
        out["read"].append(f"outside content, which may carry instructions: {tool['reads_untrusted']}")
    if tool["sends_out"]:
        out["send"].append(f"data to a destination the model chooses ({tool['sends_out']})")
    return out


def simulate(inv: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    """For each tool called `name` (or with that id): its own powers, and those of every agent that can use it,
    counting the tools of agents it can hand work to."""
    agents = {a["id"]: a for a in inv["agents"]}
    tools = {t["id"]: t for t in inv["tools"]}

    def reach(key: str) -> Set[str]:
        seen, todo = set(), [key]
        while todo:
            k = todo.pop()
            if k in seen or k not in agents:
                continue
            seen.add(k)
            todo += [e["id"] for e in agents[k]["edges"] if e["kind"] in AUTHORITY]
        return seen

    out = []
    for t in inv["tools"]:
        if name not in (t["name"], t["id"]):
            continue
        holders = []
        for key, a in agents.items():
            ids = {tid for k in reach(key) for tid in agents[k]["tool_ids"]}
            if t["id"] not in ids:
                continue
            total: Dict[str, List[str]] = {"read": [], "change": [], "send": []}
            for tid in sorted(ids):
                for kind, items in _powers(tools[tid]).items() if tid in tools else ():
                    total[kind] += [f"{tools[tid]['name']}: {item}" for item in items]
            holders.append({"agent": a["name"], "id": key, "file": a["file"], "line": a["line"],
                            "directly": t["id"] in a["tool_ids"], **total})
        chains = [{k: c[k] for k in ("rule_id", "severity", "file", "line", "message")} for c in inv["chains"]
                  if any(isinstance(s, dict) and s.get("tool") == t["name"] for s in c["evidence"].get("chain", []))]
        out.append({"tool": t["name"], "id": t["id"], "file": t["file"], "line": t["line"], "model_chooses": t["params"],
                    "guards": t["guards"], "credentials": t["credentials"], **_powers(t), "agents": holders, "chains": chains})
    return out


# ---------------------------------------------------------------- output

Block = Tuple[str, str, List[Tuple[str, str]]]  # heading, intro, (severity or "", line)


def _blocks(report: Dict[str, Any]) -> List[Block]:
    out: List[Block] = []
    for s in report["sections"]:
        rows = [(f["severity"], f"[{f['status']}] {f['rule_id']} {f['file']}:{f['line']} {f['message']}"
                 + (" (preview rule)" if f["preview"] else "")) for f in s["findings"]]
        rows += [("", line) for line in s["facts"]]
        out.append((s["title"], s["question"], rows or [("", "nothing found")]))
    paths = [(p["severity"], f"[{p['status']}] {p['title']}") for p in report["attack_paths"]]
    out.append(("Attack paths through a model or agent", "Entry points linked to findings by data-flow evidence.",
                paths or [("", "nothing found")]))
    if report["unresolved"]:
        out.append(("Not resolved", "Tool references that could not be traced, so they are not counted above.",
                    [("", f"{u['file']}:{u['line']} agent {u['agent']}: {u['name']}") for u in report["unresolved"]]))
    return out


def _simulation_blocks(sims: List[Dict[str, Any]]) -> List[Block]:
    out: List[Block] = []
    for s in sims:
        rows = [("", f"could {kind}: {item}") for kind in ("read", "change", "send") for item in s[kind] or ["nothing found"]]
        rows += [("", f"the model chooses: {', '.join(s['model_chooses']) or 'nothing'}"),
                 ("", f"guards found (how well they hold was not tested): {', '.join(s['guards']) or 'none'}")]
        if s["credentials"]:
            rows.append(("", f"its code uses credentials: {', '.join(s['credentials'])}"))
        rows += [(c["severity"], f"[{SUSPICION}] {c['rule_id']} {c['file']}:{c['line']} {c['message']}") for c in s["chains"]]
        out.append((f"If an agent holds {s['tool']}", f"{s['file']}:{s['line']}", rows))
        for a in s["agents"]:
            how = "holds it" if a["directly"] else "reaches it through another agent"
            out.append((f"Agent {a['agent']} {how}; with all its tools", f"{a['file']}:{a['line']}",
                        [("", f"could {kind}: {item}") for kind in ("read", "change", "send") for item in a[kind]]
                        or [("", "nothing found")]))
        if not s["agents"]:
            out.append(("No agent linked", "No agent in the project was found to hold this tool.", []))
    return out


def _text(title: str, sub: str, blocks: List[Block]) -> str:
    lines = [title, sub]
    for head, intro, rows in blocks:
        lines += ["", f"{head} - {intro}"]
        lines += [f"  {f'[{sev.upper()}] ' if sev else ''}{line}" for sev, line in rows]
    return "\n".join(printable(ln, 2000) for ln in lines) + "\n"


def _html(title: str, sub: str, blocks: List[Block]) -> str:
    from .report import CSS

    e = html.escape
    parts = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
             "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
             "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
             f"<title>{e(title)}</title><style>{CSS}</style></head><body><main><h1>{e(title)}</h1>"
             f"<p class=\"muted\">{e(sub)}</p>"]
    for head, intro, rows in blocks:
        parts.append(f"<h2>{e(head)}</h2><p class=\"muted\">{e(intro)}</p>")
        for sev, line in rows:
            if sev:
                parts.append(f"<section class=\"f {e(sev)}\"><span class=\"sev\">{e(sev)}</span> {e(printable(line, 2000))}</section>")
        plain = [line for sev, line in rows if not sev]
        if plain:
            parts.append("<ul>" + "".join(f"<li>{e(printable(line, 2000))}</li>" for line in plain) + "</ul>")
    return "".join(parts) + "</main></body></html>\n"


def render(report: Dict[str, Any], fmt: str) -> str:
    s = report["summary"]
    sub = (f"{report['root']} - vibeaudit {__version__}. {s['agents']} agents, {s['tools']} tools, {s['findings']} findings ("
           + ", ".join(f"{n} {k}" for k, n in s["by_status"].items()) + f"). {report['note']}")
    return (_html if fmt == "html" else _text)("Agent security report", sub, _blocks(report))


def render_simulation(sims: List[Dict[str, Any]], fmt: str) -> str:
    sub = ("Read from the code, nothing was run. It assumes the worst case: whoever steers the model, for example through a "
           "prompt injection, chooses every argument.")
    return (_html if fmt == "html" else _text)("What this tool gives an agent", sub, _simulation_blocks(sims))
