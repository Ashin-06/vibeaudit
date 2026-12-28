"""`vibeaudit agents --security` and `--simulate TOOL`: one view of what the project's agents may do and how they could be
turned, built from the tool inventory (agentmap), the scan's findings and the attack graph. Nothing is executed: a
finding is a static suspicion unless a `vibeaudit verify` result says it was confirmed."""
from __future__ import annotations

import html
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__, attackgraph
from .agentmap import AUTHORITY, TIER_CAPABILITY, TIER_DATA_FLOW, TIER_LABELS, TIER_PLAUSIBLE
from .mcp_probe import printable
from .model import SEVERITY_RANK, Finding

STATUS = {attackgraph.CONFIRMED: "dynamically-confirmed", attackgraph.REFUTED: "not-reproduced"}
SUSPICION = "static-suspicion"
STATIC_SIM = "static-simulation"
CAPABILITY_WARN = "capability-warning"
CONFIRMED_STATES = {attackgraph.CONFIRMED, "confirmed", "dynamically-confirmed", "dynamically_confirmed"}
NOTE = ("Static analysis: nothing was run. A finding is a suspicion until a test confirms it (`vibeaudit verify` for web "
        "routes, `vibeaudit mcp-test` for your own MCP servers), and an empty section means no rule matched, not that "
        "the risk is absent.")
# (id, title, what it answers, rules)
SECTIONS: Tuple[Tuple[str, str, str, frozenset], ...] = (
    ("permissions", "Permissions", "What may each agent do, and with which credentials?", frozenset((
        "LLM005", "LLM006", "LLM013", "LLM014", "LLM016", "MCP002", "MCP003", "MCP004", "MCP006", "MCP007", "MCP008"))),
    ("tool_execution", "Tool execution", "Where does a model's choice run as code, a command or a write?", frozenset((
        "LLM002", "LLM009", "LLM015", "LLM019", "LLM020", "LLM028", "LLM029", "LLM038", "MCP009"))),
    ("prompt_injection", "Prompt injection", "Where can outside text become instructions?", frozenset((
        "LLM001", "LLM021", "LLM025", "LLM026", "LLM027", "LLM032", "LLM039"))),
    ("memory_retrieval", "Memory and retrieval poisoning", "Can one user or document change what others' agents read?",
     frozenset(("LLM010", "LLM022", "LLM031", "LLM033", "LLM034", "LLM035", "LLM036"))),
    ("cross_agent", "Cross-agent trust", "Which agent can make another one act, or feed it content?", frozenset(("LLM037",))),
    ("exfiltration", "Data exfiltration paths", "How could private data leave?", frozenset(("LLM030", "MCP001", "MCP005"))),
)


def _finding(f: Finding) -> Dict[str, Any]:
    state = str((f.verification or {}).get("status") or "")
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    return {"rule_id": f.rule_id, "severity": f.severity, "title": f.title, "file": f.file, "line": f.line, "message": f.message,
            "fingerprint": f.fingerprint, "preview": f.preview, "status": STATUS.get(state, SUSPICION),
            "evidence_tier": str(ev.get("tier") or "")}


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


def _missing_controls_for(src_tool: Optional[Dict[str, Any]], target_tool: Optional[Dict[str, Any]],
                          escalation_hops: List[str], auth_gaps: Set[str]) -> List[Dict[str, str]]:
    """Evaluate authorization, user approval, provenance, argument validation, and execution restriction."""
    gaps: List[Dict[str, str]] = []
    guards = set((target_tool or {}).get("guards") or [])
    actions = dict((target_tool or {}).get("actions") or {})
    irrev = dict((target_tool or {}).get("irreversible") or {})
    irrev_guarded = bool((target_tool or {}).get("irreversible_guarded"))
    if escalation_hops or auth_gaps or ((actions or irrev) and "approval" not in guards):
        why = ("Cross-agent delegation escalates privileges without an authorization boundary." if escalation_hops else
               f"Related tool/transport auth gaps detected ({', '.join(sorted(auth_gaps))})." if auth_gaps else
               "Sensitive tool executes without caller authorization or human approval gate.")
        gaps.append({"control": "missing_authorization", "detail": why})
    if "approval" not in guards and (actions or irrev) and not irrev_guarded:
        gaps.append({"control": "missing_user_approval",
                     "detail": "No needs_approval flag or human-in-the-loop confirmation gate protects the operation."})
    if src_tool and not src_tool.get("provenance_guarded"):
        gaps.append({"control": "missing_provenance_check",
                     "detail": f"Untrusted source `{src_tool['name']}` injects external content without trust-boundary framing or prompt guard."})
    elif not src_tool:
        gaps.append({"control": "missing_provenance_check",
                     "detail": "Input origin has no explicit untrusted-data provenance framing before entering model context."})
    if (actions or irrev) and not (guards & {"allowlist", "path confinement"}):
        gaps.append({"control": "missing_argument_validation",
                     "detail": f"Model-chosen parameters ({', '.join((target_tool or {}).get('params') or []) or 'args'}) lack allowlist or path confinement."})
    if ({"shell", "code"} & set(actions) and "sandbox" not in guards) or (irrev and not irrev_guarded):
        gaps.append({"control": "missing_execution_restriction",
                     "detail": "Privileged shell/code/irreversible operation runs without sandbox isolation or dry-run/confirmation cap."})
    return gaps


def simulate_attack_paths(inv: Dict[str, Any], findings: Optional[List[Finding]] = None,
                          tool_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """Build 5-stage static attack-path simulations separated from dynamically confirmed findings."""
    tools_by_name: Dict[str, Dict[str, Any]] = {}
    tools_by_id: Dict[str, Dict[str, Any]] = {}
    for t in inv.get("tools") or []:
        tools_by_name.setdefault(t["name"], t)
        tools_by_id[t["id"]] = t
    confirmed_rules = {
        (f.rule_id, f.file, f.line) for f in (findings or [])
        if str((f.verification or {}).get("status") or "").lower() in CONFIRMED_STATES
    }
    auth_gaps = {f.rule_id for f in (findings or []) if f.rule_id in {"MCP003", "MCP004", "AUTH001"}}
    sims: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()

    for ch in inv.get("chains") or []:
        rid = ch.get("rule_id", "")
        ev = ch.get("evidence") or {}
        chain_steps = [s for s in ev.get("chain") or [] if isinstance(s, dict)]
        src_step = next((s for s in chain_steps if s.get("step") == "untrusted content"), None)
        tgt_name = str(ev.get("tool") or "")
        if not tgt_name:
            for s in reversed(chain_steps):
                if s.get("tool"):
                    tgt_name = str(s["tool"])
                    break
        tgt_tool = tools_by_name.get(tgt_name) if tgt_name else None
        src_tool = tools_by_name.get(str(src_step.get("tool") or "")) if src_step else None
        if tool_filter and tool_filter not in (tgt_name, (tgt_tool or {}).get("id"), (src_tool or {}).get("name"), (src_tool or {}).get("id")):
            continue
        agent_name = str(ev.get("agent") or ev.get("to_agent") or "")
        sim_id = f"{rid}:{tgt_name or ev.get('to_agent') or ch['file']}:{ch['line']}"
        if sim_id in seen_ids:
            continue
        seen_ids.add(sim_id)
        hops = list(ev.get("authority_path") or [])
        if ev.get("from_agent") and ev.get("to_agent"):
            hops.append(f"{ev['from_agent']} {ev.get('edge', 'delegates_to')} {ev['to_agent']}")
        ctx_hops = list((src_step or {}).get("context_flow") or [])
        ops = (dict((tgt_tool or {}).get("actions") or {})
               or dict((tgt_tool or {}).get("irreversible") or {})
               or dict(ev.get("irreversible_actions") or {})
               or ({"egress": ev.get("to_agent")} if ev.get("gained_privileges") else {}))
        stages = [
            {
                "stage": "untrusted_input",
                "source": (src_tool or {}).get("name") or (src_step or {}).get("tool") or "prompt/document",
                "file": (src_step or {}).get("file") or ch.get("file", ""),
                "line": (src_step or {}).get("line") or ch.get("line", 0),
                "detail": (src_step or {}).get("via") or (src_tool or {}).get("reads_untrusted") or "user or retrieved content",
            },
            {
                "stage": "model_context",
                "agent": ev.get("from_agent") or agent_name or "default-model-context",
                "hops": ctx_hops,
                "detail": "Content enters model instructions/context window" + (f" via {'; '.join(ctx_hops)}" if ctx_hops else ""),
            },
            {
                "stage": "tool_selection",
                "agent": agent_name or "agent",
                "tool": tgt_name or str(ev.get("to_agent") or ch.get("file")),
                "escalation_hops": hops,
                "detail": "Model chooses tool and arguments" + (f" across {'; '.join(hops)}" if hops else ""),
            },
            {
                "stage": "privileged_function",
                "tool": tgt_name or str(ev.get("to_agent") or ""),
                "file": (tgt_tool or {}).get("file") or ch.get("file", ""),
                "line": (tgt_tool or {}).get("line") or ch.get("line", 0),
                "params": list((tgt_tool or {}).get("params") or []),
            },
            {
                "stage": "sensitive_operation",
                "operations": ops,
                "detail": ch.get("message", ""),
            },
        ]
        missing = _missing_controls_for(src_tool, tgt_tool, hops, auth_gaps)
        is_confirmed = (ch.get("rule_id"), ch.get("file"), ch.get("line")) in confirmed_rules
        raw_tier = str(ev.get("tier") or "")
        evidence_tier = raw_tier if raw_tier in (TIER_DATA_FLOW, TIER_PLAUSIBLE, TIER_CAPABILITY) else TIER_CAPABILITY
        if is_confirmed:
            status = "dynamically-confirmed"
            classification = "dynamically_confirmed"
            note = "Dynamically confirmed in verification run."
        elif evidence_tier == TIER_CAPABILITY:
            status = CAPABILITY_WARN
            classification = "capability_warning_only"
            note = ("Capability combination warning only: holding co-located capabilities does not prove "
                    "context or argument transfer between them.")
        elif evidence_tier == TIER_DATA_FLOW:
            status = STATIC_SIM
            classification = "demonstrated_data_flow"
            note = "Static simulation backed by traced code data-flow evidence; not dynamically executed."
        else:
            status = STATIC_SIM
            classification = "plausible_agent_path"
            note = ("Static simulation over agent/delegation graph (plausible path without full variable-level "
                    "data flow); not dynamically executed.")
        sims.append({
            "id": sim_id,
            "rule_id": rid,
            "severity": ch.get("severity", "high"),
            "status": status,
            "evidence_tier": evidence_tier,
            "evidence_label": TIER_LABELS.get(evidence_tier, evidence_tier),
            "classification": classification,
            "reproduced": is_confirmed,
            "stages": stages,
            "missing_controls": missing,
            "note": note,
        })
    return sims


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
              "evidence_tier": str(p.get("evidence_tier") or TIER_DATA_FLOW),
              "status": "dynamically-confirmed" if p["tier"] == attackgraph.TIER_VERIFIED else
              "not-reproduced" if p["refuted"] else SUSPICION,
              "steps": [{k: s.get(k, "") for k in ("stage", "rule_id", "title", "file", "line", "evidence")} for s in p["steps"]]}
             for p in graph.get("paths", [])
             if any(s.get("fingerprint") in used or s["stage"] == "llm_output" for s in p["steps"])]
    all_sims = simulate_attack_paths(inv, findings)
    sim_paths = [s for s in all_sims if s["reproduced"] or s["evidence_tier"] != TIER_CAPABILITY]
    cap_warnings = [s for s in all_sims if not s["reproduced"] and s["evidence_tier"] == TIER_CAPABILITY]
    states = [f["status"] for f in used.values()]
    by_tier = {t: sum(1 for s in all_sims if s["evidence_tier"] == t) for t in (TIER_DATA_FLOW, TIER_PLAUSIBLE, TIER_CAPABILITY)}
    return {"schema_version": 1, "root": root, "note": NOTE,
            "summary": {"agents": len(inv["agents"]), "tools": len(inv["tools"]), "findings": len(used),
                        "simulated_paths": len(sim_paths),
                        "capability_warnings": len(cap_warnings),
                        "by_evidence_tier": by_tier,
                        "by_status": {s: states.count(s) for s in ("dynamically-confirmed", "not-reproduced", SUSPICION)}},
            "sections": sections, "attack_paths": paths, "simulated_attack_paths": sim_paths,
            "capability_warnings": cap_warnings,
            "unresolved": inv.get("unresolved", [])}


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


def simulate(inv: Dict[str, Any], name: str, findings: Optional[List[Finding]] = None) -> List[Dict[str, Any]]:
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
        all_sims = simulate_attack_paths(inv, findings, tool_filter=t["name"])
        sim_paths = [sp for sp in all_sims if sp["reproduced"] or sp["evidence_tier"] != TIER_CAPABILITY]
        cap_warns = [sp for sp in all_sims if not sp["reproduced"] and sp["evidence_tier"] == TIER_CAPABILITY]
        out.append({"tool": t["name"], "id": t["id"], "file": t["file"], "line": t["line"], "model_chooses": t["params"],
                    "guards": t["guards"], "credentials": t["credentials"], **_powers(t), "agents": holders,
                    "chains": chains, "simulated_attack_paths": sim_paths, "capability_warnings": cap_warns})
    return out


# ---------------------------------------------------------------- output

Block = Tuple[str, str, List[Tuple[str, str]]]  # heading, intro, (severity or "", line)


def _format_sim_path(sp: Dict[str, Any]) -> str:
    stage_str = " -> ".join(
        f"{s['stage']}({s.get('source') or s.get('agent') or s.get('tool') or ','.join(s.get('operations') or {})})"
        for s in sp.get("stages") or []
    )
    gaps = ", ".join(m["control"] for m in sp.get("missing_controls") or []) or "none"
    tier = sp.get("evidence_tier") or TIER_CAPABILITY
    return f"[{sp['status']}] [{tier}] {sp['rule_id']} {stage_str} | missing controls: {gaps}"


def _blocks(report: Dict[str, Any]) -> List[Block]:
    out: List[Block] = []
    for s in report["sections"]:
        rows = [(f["severity"],
                 f"[{f['status']}]"
                 + (f" [{f['evidence_tier']}]" if f.get("evidence_tier") else "")
                 + f" {f['rule_id']} {f['file']}:{f['line']} {f['message']}"
                 + (" (preview rule)" if f["preview"] else "")) for f in s["findings"]]
        rows += [("", line) for line in s["facts"]]
        out.append((s["title"], s["question"], rows or [("", "nothing found")]))
    paths = [(p["severity"], f"[{p['status']}] {p['title']}") for p in report["attack_paths"]]
    out.append(("Attack paths through a model or agent", "Entry points linked to findings by data-flow evidence.",
                paths or [("", "nothing found")]))
    sims = [(sp["severity"], _format_sim_path(sp)) for sp in report.get("simulated_attack_paths") or []]
    if sims:
        out.append(("Simulated agent attack paths",
                    "Static simulation of paths backed by data-flow evidence or plausible delegation links (not dynamically confirmed unless marked).",
                    sims))
    caps = [(sp["severity"], _format_sim_path(sp)) for sp in report.get("capability_warnings") or []]
    if caps:
        out.append(("Agent capability warnings (no data flow traced)",
                    "Co-located untrusted input and dangerous/egress tools without traced context or argument flow; capability warnings only, not confirmed attack paths.",
                    caps))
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
        rows += [(sp["severity"], _format_sim_path(sp)) for sp in s.get("simulated_attack_paths") or []]
        rows += [(sp["severity"], _format_sim_path(sp)) for sp in s.get("capability_warnings") or []]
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
