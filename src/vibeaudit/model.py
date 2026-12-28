"""Core data types shared by every scanner."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SUPPRESS = re.compile(
    r"vibeaudit\s*:\s*ignore(?:\[([A-Za-z0-9_:,\s-]+)\])?(?:\s*(?:--\s*|reason\s*[:=]\s*)?([^\n*]+?))?(?:\s*\*/|\s*-->)?\s*$",
    re.I,
)
EXPIRES_RE = re.compile(r"(?i)\bexpires?\s*[:=]\s*(\d{4}-\d{2}-\d{2})\b")
# real credentials matter even in tests and examples; the TQ rules are about the tests themselves
TEST_FILE_RULES = {"SEC001", "SEC002", "SEC009", "TQ001", "TQ002", "TQ003", "TQ004"}
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower is worse


def parse_suppression_meta(
    line_text: str, extra_lines: Tuple[str, ...] = ()
) -> Optional[Tuple[object, str, Optional[str]]]:
    """Return (rules_or_star, reason, expires_iso) if `line_text` has an inline suppression comment, else None."""
    m = SUPPRESS.search(line_text)
    if m is None:
        return None
    rules = "*" if not m.group(1) else {x.strip().upper() for x in m.group(1).split(",") if x.strip()}
    raw_reason = (m.group(2) or "").strip()
    exp_m = EXPIRES_RE.search(raw_reason)
    if exp_m is None:
        for extra in extra_lines:
            if re.match(r"^\s*(?:#|//|/\*)\s*expires?\s*[:=]", extra, re.I):
                exp_m = EXPIRES_RE.search(extra)
                if exp_m is not None:
                    break
    expires = exp_m.group(1) if exp_m is not None else None
    clean_reason = EXPIRES_RE.sub("", raw_reason).strip(" \t;-:,")
    return rules, clean_reason, expires


def parse_suppression(line_text: str) -> Optional[Tuple[object, str]]:
    """Return (rules_or_star, reason) if `line_text` has an inline suppression comment, else None."""
    parsed = parse_suppression_meta(line_text)
    return (parsed[0], parsed[1]) if parsed is not None else None


def worse(a: str, b: str) -> str:
    return a if SEVERITY_RANK[a] <= SEVERITY_RANK[b] else b


def at_least(sev: str, threshold: str) -> bool:
    """True when `sev` is as bad as or worse than `threshold`."""
    return SEVERITY_RANK[sev] <= SEVERITY_RANK[threshold]


@dataclass
class Finding:
    rule_id: str
    file: str  # posix path relative to the scan root
    line: int  # 1-based; 0 when the finding is about the file as a whole
    message: str
    severity: str = ""  # empty means "use the rule default"
    snippet: str = ""
    source: str = "vibeaudit"  # or the external tool that produced it
    # filled in by the scanner from the rule catalog
    title: str = ""
    category: str = ""
    why: str = ""
    fix: str = ""
    cwe: str = ""
    owasp: str = ""
    asi: str = ""  # OWASP Agentic Top 10 (ASI01-ASI10)
    fingerprint: str = ""
    priority: str = ""  # P0 (fix now) to P3, from severity and whether the code is publicly reachable
    preview: bool = False  # from a preview rule: reported, but not counted in --fail-on or the score by default
    gates_in_preview: bool = False  # ...except severe preview rules, which count unless --no-gate-severe-preview
    memory: str = ""  # a similar finding dismissed in another repository (feedback memory)
    llm_verdict: Optional[str] = None
    llm_reason: Optional[str] = None
    confirmed: Optional[str] = None  # what `vibeaudit probe` observed when a running app proved the finding
    inconclusive: Optional[str] = None  # what a dynamic check saw when it could neither prove nor rule out the finding
    confidence: str = "high"  # high | medium | low
    context: str = "production"  # production | example | test | documentation | generated
    reachable: str = "unknown"  # external | model | internal | unknown
    # vulnerable dependencies (DEP004/DEP009): reachable | unreachable | unknown, from the project's imports and the
    # advisory's affected symbols. Unreachable lowers the priority; it never hides the finding.
    dependency_reachability: str = ""
    secret_validity: str = ""  # committed secrets under --verify-secrets: active | inactive | unknown
    gates: Optional[bool] = None
    evidence: Optional[dict] = None
    # `vibeaudit verify`: {"status": not_tested | dynamically_confirmed | dynamically_refuted | inconclusive,
    #  "check", "reason", "conditions", "scope" (refuted), "missing" (inconclusive), "evidence": [redacted
    #  request/response pairs with a curl line]}; None when no verify run looked at it
    verification: Optional[dict] = None
    # `vibeaudit fix`: {"status": proposed | validated | pattern-removed-only | failed, "reason", "proved", "tests"};
    # None when no fix of this finding was checked
    fix_validation: Optional[dict] = None

    def compute_fingerprint(self) -> str:
        # Line numbers move when code is edited, so the fingerprint uses the
        # normalized line text instead. That keeps baselines stable.
        text = re.sub(r"\s+", " ", self.snippet).strip()
        raw = "|".join([self.rule_id, self.file, text or str(self.line), self.message if not text else ""])
        self.fingerprint = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]
        return self.fingerprint

    @property
    def verification_status(self) -> str:
        """static, dynamically_confirmed, dynamically_refuted or inconclusive, apart from severity and confidence.
        Taken from a `vibeaudit verify` result when there is one; otherwise a finding is dynamically confirmed only
        when a probe result is recorded in `confirmed`."""
        if self.verification and self.verification.get("status"):
            return str(self.verification["status"])
        if self.confirmed:
            return "dynamically_confirmed"
        return "inconclusive" if self.inconclusive else "static"

    @property
    def confidences(self) -> dict:
        """Three separate answers, each `{"level": high | medium | low | unknown, "basis"}`: is the finding real
        (detection), can an attacker use it (exploitability), does its fix work (remediation). They rest on different
        evidence, so they are never merged into one number, and one without evidence says `unknown`."""
        return {"detection": _answer(*self._detection()), "exploitability": _answer(*self._exploitability()),
                "remediation": _answer(*self._remediation())}

    def _detection(self) -> Tuple[str, str]:
        if self.verification_status == "dynamically_confirmed":
            return "high", "reproduced against the running app"
        level = self.confidence or "high"
        if self.source != "vibeaudit" and level == "high":  # the field's default: nobody said so
            return "unknown", f"reported by {self.source} without a confidence"
        if self.memory:
            return level, self.memory
        if self.preview:
            return level, "static analysis, by a rule whose precision is not established yet"
        if evidence_summary(self.evidence):
            return level, "traced static data-flow analysis"
        return level, "static analysis"

    def _exploitability(self) -> Tuple[str, str]:
        status = self.verification_status
        if status == "dynamically_confirmed":
            return "high", "the attack worked against the running app"
        if status == "dynamically_refuted":
            return "low", "the attack did not work against the running app under the conditions tested"
        if self.secret_validity in ("active", "inactive"):
            live = self.secret_validity.startswith("a")
            return ("high", "the provider accepts the credential") if live else ("low", "the provider rejects the credential")
        if self.dependency_reachability in ("reachable", "unreachable"):
            return ("medium", "the project uses the vulnerable package or function") \
                if self.dependency_reachability == "reachable" else ("low", "the project does not use the vulnerable package or function")
        # reading code alone never gives more than medium: nothing here has run
        flow = evidence_summary(self.evidence)
        if self.reachable in ("external", "model"):
            who = "a request" if self.reachable == "external" else "model output"
            return "medium", (f"a traced flow from {who} reaches the sink" if flow else f"reachable from {who}, with no traced flow")
        if self.reachable == "internal":
            return "low", "only internal input reaches it"
        return "unknown", "no reachability, flow or runtime evidence"

    def _remediation(self) -> Tuple[str, str]:
        v = self.fix_validation
        if not v:
            return "unknown", "no fix was checked"
        if v["status"] == "validated":
            return "high", v["reason"]
        if v["status"] == "failed":
            return "low", v["reason"]
        if v.get("proved") or v.get("tests"):
            return "medium", v["reason"]
        return ("low", v["reason"]) if v["status"] == "pattern-removed-only" else ("unknown", "the fix was not checked")

    def checklist(self) -> List[str]:
        """Steps a reviewer takes to verify the finding and its fix."""
        loc = f"{self.file}:{self.line}" if self.line else self.file
        out = [f"Open {loc} and check that this code runs in production (detected context: {self.context or 'production'})."]
        flow = evidence_summary(self.evidence)
        if flow:
            out.append(f"Follow the flow {flow} and check that no validation or sanitizer on that path was missed.")
        out.append("Apply the fix, then run `vibeaudit scan` again (or `vibeaudit fix --apply`): this finding "
                   "should be gone and no new one should appear.")
        if self.confirmed:
            out.append(f"Run the probe again after the fix; it reproduced this: {self.confirmed}")
        else:
            out.append("Not dynamically confirmed" + (f" ({self.inconclusive})" if self.inconclusive else "")
                       + ": with the app running locally, `vibeaudit probe` or `vibeaudit test-exploit FILE:LINE --send` can test it.")
        return out

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "why": self.why,
            "fix": self.fix,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "asi": self.asi,
            "source": self.source,
            "confidence": self.confidence or "high",
            "confidences": self.confidences,
            "verification_status": self.verification_status,
            "context": self.context or "production",
            "reachable": self.reachable or "unknown",
            **({"dependency_reachability": self.dependency_reachability} if self.dependency_reachability else {}),
            **({"secret_validity": self.secret_validity} if self.secret_validity else {}),
            "priority": self.priority or "P2",
            **({"memory": self.memory} if self.memory else {}),
            "fingerprint": self.fingerprint,
        }
        if self.gates is not None:
            d["gates"] = self.gates
        if self.evidence:
            d["evidence"] = self.evidence
            trace = flow_trace(self.evidence)
            if trace:
                d["trace"] = trace
        if self.verification:
            d["verification"] = self.verification
        if self.fix_validation:
            d["fix_validation"] = self.fix_validation
        if self.confirmed:
            d["confirmed"] = self.confirmed
        if self.inconclusive:
            d["inconclusive"] = self.inconclusive
        d["checklist"] = self.checklist()
        from .rules import evidence_state

        if evidence_state(self.rule_id):  # promoted, held-out, or legacy-evidence (stable before promotion records)
            d["rule_evidence"] = evidence_state(self.rule_id)
        if self.preview:
            d["preview"] = True
            if self.gates_in_preview:
                d["gates_in_preview"] = True
        if self.llm_verdict:
            d["llm_verdict"] = self.llm_verdict
            d["llm_reason"] = self.llm_reason or ""
        return d


def _answer(level: str, basis: str) -> Dict[str, str]:
    return {"level": level, "basis": basis}


# Evidence on data-flow findings (Finding.evidence), one shape for every scanner (docs/USAGE.md "Evidence"):
# {"source": {"kind", "expr", "file", "line"}, "sink": {"kind", "call", "file", "line"},
#  "flow": [{"file", "line", "note"}], "sanitizers": [...], "reachability": "external|model|internal|unknown"}
TAINT_SOURCE = {"user": "request", "llm": "model_output", "tool": "tool_argument", "doc": "retrieved_document",
                "env": "env", "file": "file"}
SOURCE_REACH = {"request": "external", "model_output": "model", "tool_argument": "model", "retrieved_document": "model",
                "env": "internal", "file": "internal"}
RULE_SINK = {"BE001": "sql", "BE002": "shell", "BE003": "code", "BE005": "network", "BE008": "redirect",
             "FE001": "html", "LLM019": "shell"}


def make_evidence(taint_kind: str, rule: str, file: str, line: int, call: str = "", *, source_file: str = "",
                  source_line: int = 0, source_expr: str = "", flow: Tuple[Tuple[str, int, str], ...] = (),
                  sanitizers: Tuple[str, ...] = (), steps: Tuple[Tuple[str, int, str], ...] = ()) -> dict:
    """Build the common evidence dict. `taint_kind` is a scanner taint kind (user, llm, tool, ...) or a source kind;
    `rule` is the rule whose sink was reached (BE001...) or a sink kind (fs_write, deserialize, ...)."""
    kind = TAINT_SOURCE.get(taint_kind, taint_kind)
    return {
        "source": {"kind": kind, "expr": source_expr, "file": source_file or file, "line": source_line},
        "sink": {"kind": RULE_SINK.get(rule) or (rule if rule.islower() else "other"), "call": call, "file": file, "line": line},
        "flow": [{"file": f, "line": n, "note": note} for f, n, note in flow],
        "sanitizers": list(sanitizers),
        "reachability": SOURCE_REACH.get(kind, "unknown"),
        **({"steps": [{"file": f, "line": n, "note": note} for f, n, note in steps]} if steps else {}),
    }


def flow_trace(ev: Optional[dict]) -> List[dict]:
    """The ordered source -> propagation -> sink trace of a data-flow finding: `{"kind": source|step|sink, "file",
    "line", "note"}` per step. Propagation is the recorded assignments and calls (`steps`) when the scanner keeps
    them, else the calls the value went through (`flow`). Empty for other evidence shapes."""
    if ev is None or not evidence_summary(ev):
        return []
    src, snk = ev["source"], ev["sink"]
    out = [{"kind": "source", "file": src.get("file") or snk.get("file"), "line": src.get("line") or 0,
            "note": " ".join(filter(None, (src.get("kind"), src.get("expr"))))}]
    for s in ev.get("steps") or ev.get("flow") or []:
        step = {"kind": "step", "file": s.get("file"), "line": s.get("line") or 0, "note": s.get("note") or ""}
        if (step["file"], step["line"]) != (out[-1]["file"], out[-1]["line"]):
            out.append(step)
    out.append({"kind": "sink", "file": snk.get("file"), "line": snk.get("line") or 0,
                "note": " ".join(filter(None, (snk.get("kind"), snk.get("call"))))})
    return out


def trace_lines(ev: Optional[dict]) -> List[Tuple[str, int]]:
    """Every (file, line) on a finding's trace and on the flows merged into it (scanner.merge_same_sink)."""
    out = [(t["file"], t["line"]) for t in flow_trace(ev)]
    for m in (ev or {}).get("merged") or []:
        src = m.get("source") or {}
        out += [(src.get("file"), src.get("line") or 0)] + [(s.get("file"), s.get("line") or 0)
                                                              for s in (m.get("steps") or []) + (m.get("flow") or [])]
    return [(str(f), int(n)) for f, n in out if f and n]


def evidence_summary(ev: Optional[dict]) -> str:
    """One line: `request (app.py:3) -> sql cursor.execute (app.py:9) via 1 call`; empty for other evidence shapes."""
    if not isinstance(ev, dict) or not isinstance(ev.get("source"), dict) or not isinstance(ev.get("sink"), dict):
        return ""
    src, snk = ev["source"], ev["sink"]
    where = f" ({src.get('file')}:{src['line']})" if src.get("line") else ""
    call = f" {snk['call']}" if snk.get("call") else ""
    hops = len(ev.get("flow") or [])
    via = f" via {hops} call{'s' if hops > 1 else ''}" if hops else ""
    return f"{src.get('kind')}{where} -> {snk.get('kind')}{call} ({snk.get('file')}:{snk.get('line')}){via}"


def join_path(prefix: str, path: str) -> str:
    """`/api` + `/users` -> `/api/users`; an empty route path is the prefix itself."""
    if not prefix:
        return path
    if not path or path == "/":
        return prefix.rstrip("/") or "/"
    return prefix.rstrip("/") + "/" + path.lstrip("/")


@dataclass
class Route:
    """An HTTP entry point found in the code, used by the auth and rate-limit checks."""

    file: str
    line: int
    path: str
    methods: List[str]
    body: str  # source text of the handler (plus decorators / middleware args)
    framework: str
    lang: str  # "py" or "js"
    has_auth: bool = False
    calls_llm: bool = False
    reads_body: bool = False
    params: List[str] = field(default_factory=list)
    resolved: bool = True  # False: the handler's code was not found, so nothing is known about this route
    effects: Dict[str, str] = field(default_factory=dict)
    body_params: List[str] = field(default_factory=list)
    writes_data: Optional[bool] = None

    def to_dict(self) -> dict:
        from .heuristics import AUTH_EVIDENCE, AUTH_MIDDLEWARE, MUTATION_EVIDENCE

        why = None
        if self.has_auth:  # name the code that made it count as authenticated, so a wrong guess is visible
            m = AUTH_MIDDLEWARE.search(self.body) or AUTH_EVIDENCE.search(self.body)
            why = " ".join(m.group(0).split())[:60] if m else "router, class or config level"
        writes = self.writes_data if self.writes_data is not None else bool(MUTATION_EVIDENCE.search(self.body))
        d: Dict[str, object] = {
            "methods": self.methods, "path": self.path, "file": self.file, "line": self.line,
            "framework": self.framework, "authenticated": self.has_auth, "auth_evidence": why, "calls_llm": self.calls_llm,
            "writes_data": writes, "reads_body": self.reads_body,
            "handler_resolved": self.resolved,
        }
        if self.effects:
            d["effects"] = dict(self.effects)
        if self.body_params:
            d["body_params"] = list(self.body_params)
        return d

    @property
    def mutating(self) -> bool:
        return any(m in ("POST", "PUT", "PATCH", "DELETE", "ALL") for m in self.methods)
