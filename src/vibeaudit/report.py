"""Report renderers: terminal text, JSON, SARIF 2.1.0, Markdown and a self-contained HTML page."""
from __future__ import annotations

import html
import json
import math
import os
import re
import sys
from collections import Counter
from typing import Any, Dict, List, Optional

from . import __version__, compliance
from .model import SEVERITIES, TEST_FILE_RULES, Finding, evidence_summary
from .rules import CATEGORIES, RULES, SECURITY_SEVERITY, evidence_state

# a stable rule that has not yet shown 5 labelled held-out findings at 90%: see STABILITY.md#legacy-evidence
LEGACY_NOTE = " (rule with legacy evidence: stable before promotion records, being revalidated)"


def _legacy(rid: str) -> bool:
    return evidence_state(rid) == "legacy-evidence"


TOOL_URL = "https://github.com/Ashin-06/vibeaudit"


WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}
SCORE_MODELS = ("diminishing-v2", "linear-v1")
DEFAULT_SCORE_MODEL = "diminishing-v2"
DOMAINS = {
    "Security": ("secrets", "supply-chain", "backend", "frontend", "auth", "config"),
    "AI": ("llm", "llm-review"),
    "Quality": ("quality", "contracts", "custom"),
    "Data": ("data",),
    "Reliability": ("reliability",),
    "UI": ("ui",),
}


LIMITS_NOTE = ("Static analysis cannot prove runtime behaviour: model jailbreaks and prompt injection that succeed at run "
               "time, authorization against a live database, race conditions and deployed configuration need tests "
               "against the running app (vibeaudit probe). Known CVEs in dependencies are checked against OSV during "
               "the scan unless --offline; for a full audit also run pip-audit, npm audit or OSV-Scanner.")
# what vibeaudit does not check at all; every report links it, so a passing scan is never read as a certification
LIMITATIONS_URL = f"{TOOL_URL}/blob/main/docs/LIMITATIONS.md"


def _diminishing_score(penalty: int, files: int) -> int:
    """Diminishing exponential health score (0-100) scaled by repository size so large repos keep resolution."""
    if penalty <= 0:
        return 100
    scale = 100.0 * math.sqrt(max(1.0, float(files) / 25.0))
    return max(1, round(100.0 * math.exp(-penalty / scale)))


class Result:
    def __init__(self, root: str, findings: List[Finding], meta: Dict, routes: Optional[list] = None):
        self.root = root
        self.findings = findings
        self.meta = meta
        self.routes = routes or []
        for f in self.findings:
            f.gates = self._is_gating(f)

    def _is_gating(self, f: Finding) -> bool:
        ctx = getattr(f, "context", "production")
        if ctx != "production" and f.rule_id not in TEST_FILE_RULES:
            return False
        if self.meta.get("include_preview"):
            return True
        severe = self.meta.get("gate_severe_preview", True)
        return (not f.preview) or (severe and f.gates_in_preview and (f.rule_id != "FE001" or f.severity in ("high", "critical")))

    @property
    def is_empty_scan(self) -> bool:
        return "files_scanned" in self.meta and int(self.meta.get("files_scanned") or 0) == 0 and not self.findings

    @property
    def score_model(self) -> str:
        model = str(self.meta.get("score_model") or DEFAULT_SCORE_MODEL)
        return model if model in SCORE_MODELS else DEFAULT_SCORE_MODEL

    @property
    def gating(self) -> List[Finding]:
        """Findings that count for --fail-on, the score and the grade: non-production context findings do not
        gate (except committed secrets), and preview rules are left out unless --include-preview or severe."""
        return [f for f in self.findings if self._is_gating(f)]

    @property
    def counts(self) -> Dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c.get(s, 0) for s in SEVERITIES}

    @property
    def raw_penalty(self) -> int:
        return sum(WEIGHTS[f.severity] for f in self.gating)

    @property
    def density_per_100_files(self) -> float:
        files = max(1, int(self.meta.get("files_scanned") or 1))
        return round(self.raw_penalty * 100.0 / files, 2)

    @property
    def linear_score(self) -> int:
        return max(0, 100 - self.raw_penalty)

    @property
    def score(self) -> Optional[int]:
        if self.is_empty_scan:
            return None
        if self.score_model == "linear-v1":
            return self.linear_score
        files = max(1, int(self.meta.get("files_scanned") or 1))
        return _diminishing_score(self.raw_penalty, files)

    @property
    def normalized_score(self) -> Optional[int]:
        """Size-normalized health score (0-100); None when 0 files were scanned."""
        if self.is_empty_scan:
            return None
        files = max(1, int(self.meta.get("files_scanned") or 1))
        return _diminishing_score(self.raw_penalty, files)

    @property
    def domain_scores(self) -> Dict[str, int]:
        """The same score, computed separately for each domain (security, AI, quality, ...)."""
        if self.is_empty_scan:
            return {}
        gating = self.gating
        if self.score_model == "linear-v1":
            return {name: max(0, 100 - sum(WEIGHTS[f.severity] for f in gating if f.category in cats))
                    for name, cats in DOMAINS.items()}
        files = max(1, int(self.meta.get("files_scanned") or 1))
        return {name: _diminishing_score(sum(WEIGHTS[f.severity] for f in gating if f.category in cats), files)
                for name, cats in DOMAINS.items()}

    @property
    def grade(self) -> str:
        s = self.score
        if s is None:
            return "N/A"
        if any(f.severity == "critical" for f in self.gating):
            return "F"
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"


def _cat(c: str) -> str:
    return CATEGORIES.get(c, c)


def _baseline_trend(res: Result) -> str:
    base = res.meta.get("baseline_score")
    cur = res.meta.get("score_whole_project", res.score)
    if not isinstance(base, int) or isinstance(base, bool) or cur is None:
        return ""
    delta = int(cur) - base
    if delta > 0:
        return f"vs baseline {base}: +{delta}"
    if delta < 0:
        return f"vs baseline {base}: {delta}"
    return f"vs baseline {base}: unchanged"


def ai_fix_prompt(f: Finding) -> str:
    """Short copy-paste prompt for an AI coding assistant to fix a single finding in place."""
    loc = f"{f.file}:{f.line}" if f.line else f.file
    parts = [f"Fix {f.rule_id} ({f.title or f.rule_id}) at {loc}.", f"Issue: {f.message}"]
    if f.snippet:
        parts.append(f"Code: {f.snippet.strip()[:160]}")
    if f.fix:
        parts.append(f"Guidance: {f.fix}")
    parts.append("Keep behaviour unchanged; do not add ignore comments.")
    return " ".join(parts)


def _group_findings(findings: List[Finding], min_group: int = 4) -> List[List[Finding]]:
    """Collapse repetitive findings sharing (rule_id, severity, title) when there are >= min_group of them."""
    counts = Counter((f.rule_id, f.severity, f.title) for f in findings)
    grouped: List[List[Finding]] = []
    buckets: Dict[tuple, List[Finding]] = {}
    for f in findings:
        key = (f.rule_id, f.severity, f.title)
        if counts[key] >= min_group:
            if key not in buckets:
                buckets[key] = [f]
                grouped.append(buckets[key])
            else:
                buckets[key].append(f)
        else:
            grouped.append([f])
    return grouped


def _languages_line(res: Result) -> str:
    langs = res.meta.get("languages")
    if not isinstance(langs, dict) or not langs:
        return ""
    return ", ".join(f"{k} ({v})" for k, v in langs.items())


# ------------------------------------------------------------------- text
def render_text(res: Result, color: bool, verbose: bool = True) -> str:
    def paint(s: str, code: str) -> str:
        return f"\033[{code}m{s}\033[0m" if color else s

    colors = {"critical": "1;37;41", "high": "1;31", "medium": "33", "low": "36", "info": "2"}
    out = []
    out.append(paint(f"vibeaudit {__version__}", "1") + f"  scanned {res.meta.get('files_scanned', 0)} files in {res.root}")
    stack = res.meta.get("stack") or []
    if stack:
        out.append("Stack: " + ", ".join(stack))
    lang_line = _languages_line(res)
    if lang_line:
        out.append("Languages: " + lang_line)
    out.append("")
    groups = _group_findings(res.findings)
    if verbose and len(res.findings) > 5:
        out.append(paint("Top 5 findings (fix these first)", "1"))
        top_items = groups[:5] if len(groups) >= 5 else [[f] for f in res.findings[:5]]
        for grp in top_items:
            f = grp[0]
            loc = f"{f.file}:{f.line}" if f.line else f.file
            cnt = f" (x{len(grp)})" if len(grp) > 1 else ""
            conf = f" [{f.confidence}]" if getattr(f, "confidence", "high") != "high" else ""
            prio = f"{f.priority} " if getattr(f, "priority", "") else ""
            out.append(f"  [{prio}{f.severity.upper()}]{conf} {f.rule_id} {loc} - {f.title}{cnt}")
        out.append("")
    for grp in groups:
        f = grp[0]
        tag = paint(f"[{f.severity.upper()}]", colors[f.severity])
        conf_note = f" [confidence: {f.confidence}]" if getattr(f, "confidence", "high") != "high" else ""
        conf_note += " [legacy evidence]" if _legacy(f.rule_id) else ""
        ctx_val = getattr(f, "context", "production")
        ctx_note = f" [context: {ctx_val}]" if ctx_val != "production" else ""
        gate_note = " (non-gating)" if getattr(f, "gates", None) is False else ""
        if len(grp) > 1:
            n_files = len({item.file for item in grp})
            locs = ", ".join(f"{item.file}:{item.line}" if item.line else item.file for item in grp[:3])
            more = f" (+{len(grp) - 3} more)" if len(grp) > 3 else ""
            out.append(f"{tag} {f.rule_id} {f.title} (x{len(grp)} across {n_files} files){conf_note}{ctx_note}"
                       + (" (preview)" if f.preview else "") + gate_note)
            out.append(f"  Locations: {locs}{more}")
            out.append(f"  {f.message}")
        else:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out.append(f"{tag} {f.rule_id} {f.title}{conf_note}{ctx_note}" + (" (preview)" if f.preview else "") + gate_note)
            out.append(f"  {loc}  {f.message}")
        if verbose:
            out.append(f"  Severity: {f.severity} | Confidence: {f.confidence or 'high'} | Verification: {f.verification_status}")
            if len(grp) == 1 and f.snippet:
                out.append(f"    > {f.snippet[:160]}")
            if f.why:
                out.append(f"  Why: {f.why}")
            if f.fix:
                out.append(f"  Fix: {f.fix}")
            if len(grp) == 1 and f.memory:
                out.append(f"  Memory: {f.memory}")
            if len(grp) == 1 and f.llm_verdict:
                out.append(f"  LLM triage: {f.llm_verdict} - {f.llm_reason}")
        out.append("")
    c = res.counts
    out.append(paint("Summary", "1"))
    out.append("  " + "  ".join(f"{s}: {c[s]}" for s in SEVERITIES if s != "info") + f"   total: {len(res.findings)}")
    by_cat = Counter(f.category for f in res.findings)
    for cat, n in by_cat.most_common():
        out.append(f"  {_cat(cat)}: {n}")
    pen_note = f"  (raw penalty: {res.raw_penalty})" if res.raw_penalty else ""
    if res.is_empty_scan:
        out.append("  Score: N/A  Grade: N/A  (no files scanned)")
        out.append("  Domains: N/A")
    else:
        model_note = f" [{res.score_model}]" if res.score_model != DEFAULT_SCORE_MODEL else ""
        trend = _baseline_trend(res)
        trend_note = f"  ({trend})" if trend else ""
        out.append(f"  Score: {res.score}/100  Grade: {res.grade}{model_note}{trend_note}{pen_note}")
        out.append("  Domains: " + "  ".join(f"{k} {v}" for k, v in res.domain_scores.items()))
    cov = res.meta.get("coverage")
    if isinstance(cov, dict) and cov.get("overall_status") == "partial":
        reasons = "; ".join(cov.get("incomplete_reasons") or ["incomplete checks"])
        out.append(f"  Coverage: partial ({reasons})")
    if res.findings:
        from . import fix

        fixable = sum(1 for f in res.findings if f.rule_id in fix.FIXERS)
        if fixable:
            out.append(f"  Tip: {fixable} findings can be fixed automatically with `vibeaudit fix`.")
        # the three worst stable findings, one per rule, so a first-time user knows where to start
        first: List[str] = []
        seen: set = set()
        for f in sorted(res.gating, key=lambda f: SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9):
            if f.rule_id not in seen and f.severity in ("critical", "high"):
                seen.add(f.rule_id)
                first.append(f"{f.rule_id} {f.file}:{f.line}")
            if len(first) == 3:
                break
        if first:
            out.append("  Fix first: " + ";  ".join(first))
    if res.meta.get("packages"):
        width = max(len(p["path"]) for p in res.meta["packages"])
        out.append("  Packages (monorepo mode, each scanned against its own manifest):")
        for p in res.meta["packages"]:
            sc_str = f"{p['score']:3}" if p["score"] is not None else "N/A"
            out.append(f"    {p['path']:{width}}  score {sc_str} {p['grade']}  {p['findings']} findings, {p['files_scanned']} files")
    previews = len(res.findings) - len(res.gating)
    if previews:
        out.append(f"  {previews} findings come from preview rules and do not count toward --fail-on or the score "
                   "(use --include-preview to count them).")
    severe = sum(1 for f in res.gating if f.preview)
    if severe and not res.meta.get("include_preview"):
        out.append(f"  {severe} findings come from severe preview rules (injection, eval, deserialization, open "
                   "redirect, XSS) and do count (use --no-gate-severe-preview to leave them out).")
    for note in res.meta.get("notes", []):
        out.append(f"  Note: {note}")
    if verbose:
        out.append(f"  Limits: {LIMITS_NOTE}")
        out.append(f"  What vibeaudit does not check (a pass is not a certification): {LIMITATIONS_URL}")
    paths = (res.meta.get("attack_graph") or {}).get("paths") or []
    if paths:
        out.append(f"  Attack paths ({len(paths)}, linked by data-flow evidence; candidates unless verified):")
        for ap in paths[:5]:
            out.append(f"    - [{ap['severity'].upper()}] {ap['title']}")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------- json
def render_json(res: Result) -> str:
    return json.dumps({
        "tool": "vibeaudit", "version": __version__, "root": res.root,
        "summary": {"counts": res.counts, "total": len(res.findings), "score_model": res.score_model,
                    "score": res.score, "normalized_score": res.normalized_score,
                    "linear_score": None if res.is_empty_scan else res.linear_score,
                    "raw_penalty": res.raw_penalty, "density_per_100_files": res.density_per_100_files,
                    "grade": res.grade, "domains": res.domain_scores},
        "meta": res.meta, "coverage": res.meta.get("coverage"),
        "findings": [f.to_dict() for f in res.findings],
        "routes": [r.to_dict() for r in sorted(res.routes, key=lambda r: (r.file, r.line))],
    }, indent=2) + "\n"


# ------------------------------------------------------------------ sarif
def _code_flows(ev: Optional[dict]) -> List[dict]:
    """SARIF codeFlows for a data-flow finding: source, the calls it went through, then the sink."""
    if ev is None or not evidence_summary(ev):
        return []
    src, snk = ev["source"], ev["sink"]
    steps = ([(src.get("file"), src.get("line"), f"source: {src.get('kind')}")] if src.get("line") else [])         + [(s.get("file"), s.get("line"), s.get("note") or "call") for s in ev.get("flow") or [] if isinstance(s, dict)]         + [(snk.get("file"), snk.get("line"), f"sink: {snk.get('kind')}")]
    if len(steps) < 2:
        return []
    return [{"threadFlows": [{"locations": [{"location": {
        "physicalLocation": {"artifactLocation": {"uri": str(f), "uriBaseId": "%SRCROOT%"},
                             "region": {"startLine": max(1, int(n or 1))}},
        "message": {"text": note}}} for f, n, note in steps]}]}]


def render_sarif(res: Result) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rule_ids = sorted({f.rule_id for f in res.findings})
    index = {r: i for i, r in enumerate(rule_ids)}
    rules = []
    for rid in rule_ids:
        sample = next(f for f in res.findings if f.rule_id == rid)
        meta = RULES.get(rid)
        sev = meta.severity if meta else sample.severity
        tags = ["security", sample.category] + [t for t in (sample.cwe, sample.owasp, sample.asi) if t]
        rules.append({
            "id": rid, "name": rid.replace(":", "_"),
            "shortDescription": {"text": sample.title or rid},
            "fullDescription": {"text": sample.why or sample.title or rid},
            "help": {"text": sample.fix or "", "markdown": f"**Why:** {sample.why}\n\n**Fix:** {sample.fix}"},
            # code scanning links the alert to the rule's section of the catalogue for this release
            **({"helpUri": f"{TOOL_URL}/blob/v{__version__}/docs/RULES.md#{rid.lower()}"} if meta else {}),
            "defaultConfiguration": {"level": level[sev]},
            "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[sev], "precision": "medium"},
        })
    results = []
    for f in res.findings:
        results.append({
            "ruleId": f.rule_id, "ruleIndex": index[f.rule_id], "level": level[f.severity],
            "message": {"text": f.message + (f" Fix: {f.fix}" if f.fix else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, f.line)}}}],
            "partialFingerprints": {"vibeaudit/v1": f.fingerprint},
            **({"codeFlows": flows} if (flows := _code_flows(f.evidence)) else {}),
            "properties": {"severity": f.severity, "confidence": f.confidence or "high", "verification_status": f.verification_status,
                           **({"rule_evidence": evidence_state(f.rule_id)} if evidence_state(f.rule_id) else {}),
                           "checklist": f.checklist(),
                           "context": getattr(f, "context", "production") or "production",
                           "reachable": getattr(f, "reachable", "unknown") or "unknown",
                           **({"gates": f.gates} if getattr(f, "gates", None) is not None else {}),
                           "security-severity": SECURITY_SEVERITY[f.severity],
                           "category": f.category, "source": f.source,
                           **({"confirmed": f.confirmed} if f.confirmed else {})},
        })
    run_obj: Dict = {
        "tool": {"driver": {"name": "vibeaudit", "version": __version__, "informationUri": TOOL_URL, "rules": rules}},
        "automationDetails": {"id": "vibeaudit/"},
        "results": results,
    }
    cov = res.meta.get("coverage")
    props: Dict = {"score_model": res.score_model}
    if isinstance(cov, dict):
        props["coverage"] = cov
        run_obj["invocations"] = [{
            "executionSuccessful": cov.get("overall_status") == "complete",
            "toolExecutionNotifications": [
                {"level": "warning", "message": {"text": str(msg)}}
                for msg in (cov.get("incomplete_reasons") or [])
            ],
        }]
    run_obj["properties"] = props
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [run_obj],
    }
    return json.dumps(doc, indent=2) + "\n"


# --------------------------------------------------------------- markdown
def _md(s: str) -> str:
    """Text from the scanned code as inert Markdown: no HTML tags, no links, no table breaks."""
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", s).replace("\n", " ")


def _code(s: str) -> str:
    """A file location as an inline code span (where Markdown and HTML are inert) that cannot be closed early."""
    return "`" + s.replace("`", "'").replace("\n", " ") + "`"


def render_markdown(res: Result) -> str:
    c = res.counts
    out = ["# vibeaudit report", "", f"Scanned `{res.root}` ({res.meta.get('files_scanned', 0)} files) with vibeaudit {__version__}.", ""]
    if res.meta.get("stack"):
        out += [f"Stack: {', '.join(res.meta['stack'])}", ""]
    lang_line = _languages_line(res)
    if lang_line:
        out += [f"Languages: {lang_line}", ""]
    if res.is_empty_scan:
        out += ["**Score: N/A (grade N/A, no files scanned)**", "", "| Severity | Count |", "| --- | --- |"]
        out += [f"| {s} | {c[s]} |" for s in SEVERITIES if s != "info"]
    else:
        trend = _baseline_trend(res)
        trend_md = f", {trend}" if trend else ""
        out += [f"**Score: {res.score}/100 (grade {res.grade}, model {res.score_model}, raw penalty: {res.raw_penalty}{trend_md})**", "",
                "| Severity | Count |", "| --- | --- |"]
        out += [f"| {s} | {c[s]} |" for s in SEVERITIES if s != "info"]
        out += ["", "| Domain | Score |", "| --- | --- |"] + [f"| {k} | {v}/100 |" for k, v in res.domain_scores.items()]
    if res.meta.get("packages"):
        out += ["", "| Package | Score | Findings | Files |", "| --- | --- | --- | --- |"]
        out += [f"| `{p['path']}` | {p['score']}/100 ({p['grade']}) | {p['findings']} | {p['files_scanned']} |"
                if p["score"] is not None else
                f"| `{p['path']}` | N/A ({p['grade']}) | {p['findings']} | {p['files_scanned']} |"
                for p in res.meta["packages"]]
    out += ["", "| Category | Count |", "| --- | --- |"]
    out += [f"| {_cat(k)} | {v} |" for k, v in Counter(f.category for f in res.findings).most_common()]
    for note in res.meta.get("notes", []):
        out += ["", f"> Note: {note}"]
    out += ["", f"> Limits: {LIMITS_NOTE} [What vibeaudit does not check]({LIMITATIONS_URL}): a pass is not a certification."]
    out += ["", "## Findings", ""]
    if not res.findings:
        out.append("No findings.")
    for grp in _group_findings(res.findings):
        f = grp[0]
        if len(grp) > 1:
            n_files = len({item.file for item in grp})
            locs = ", ".join(_code(f"{item.file}:{item.line}" if item.line else item.file) for item in grp[:5])
            more = f" (+{len(grp) - 5} more)" if len(grp) > 5 else ""
            out += [
                f"### [{f.severity.upper()}] {f.rule_id} {_md(f.title)} (x{len(grp)} across {n_files} files)",
                "",
                f"Locations: {locs}{more} - {_md(f.message)}",
                "",
                f"- **Confidence:** {f.confidence or 'high'}{LEGACY_NOTE if _legacy(f.rule_id) else ''}",
                f"- **Verification:** {f.verification_status}",
                f"- **Why it matters:** {_md(f.why)}",
                f"- **Fix:** {_md(f.fix)}",
            ]
        else:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out += [f"### [{f.severity.upper()}] {f.rule_id} {_md(f.title)}", "", f"{_code(loc)} - {_md(f.message)}", ""]
            if evidence_summary(f.evidence):
                out += [f"Flow: {_code(evidence_summary(f.evidence))}", ""]
            if f.snippet:
                out += ["```", f.snippet.replace("```", "'''"), "```", ""]
            out += [
                f"- **Confidence:** {f.confidence or 'high'}{LEGACY_NOTE if _legacy(f.rule_id) else ''}",
                f"- **Verification:** {f.verification_status}",
                f"- **Why it matters:** {_md(f.why)}",
                f"- **Fix:** {_md(f.fix)}",
                "- **Verification checklist:**",
                *[f"  - {_md(c)}" for c in f.checklist()],
            ]
        refs = ", ".join(x for x in (f.cwe, f.owasp, f.asi) if x)
        if refs:
            out.append(f"- **References:** {refs}")
        if len(grp) == 1 and f.llm_verdict:
            out.append(f"- **LLM triage:** {f.llm_verdict} - {_md(f.llm_reason or '')}")
        out.append("")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------- html
CSS = """
:root{color-scheme:light dark;--bg:#ffffff;--fg:#1d2330;--muted:#5b6475;--card:#f5f7fa;--line:#dde2ea;--crit:#b3001b;--high:#d9480f;
--med:#b07d00;--low:#1971c2;--info:#868e96;--code:#eef1f5}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#11151c;--fg:#e6e9ef;--muted:#9aa3b2;
--card:#1a2029;--line:#2c3440;--crit:#ff6b6b;--high:#ff922b;--med:#fcc419;--low:#74c0fc;--info:#adb5bd;--code:#0c1016}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,
"Segoe UI",Roboto,sans-serif}main{max-width:1000px;margin:0 auto;padding:24px 16px 64px}h1{margin:0 0 4px;font-size:24px}
.muted{color:var(--muted)}.tiles{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}.tile{background:var(--card);
border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:110px}.tile b{display:block;font-size:22px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}.filters button{border:1px solid var(--line);
background:var(--card);color:var(--fg);border-radius:999px;padding:4px 12px;cursor:pointer;font:inherit}
.filters button[aria-pressed="true"]{outline:2px solid var(--low)}.f{background:var(--card);border:1px solid var(--line);
border-left:5px solid var(--info);border-radius:8px;padding:12px 14px;margin:10px 0}.f.critical{border-left-color:var(--crit)}
.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}
.sev{font-weight:700;text-transform:uppercase;font-size:12px}.critical .sev{color:var(--crit)}.high .sev{color:var(--high)}
.medium .sev{color:var(--med)}.low .sev{color:var(--low)}.loc{font-family:ui-monospace,Consolas,monospace;font-size:13px;
word-break:break-all}pre{background:var(--code);padding:8px 10px;border-radius:6px;overflow-x:auto;font-size:13px;margin:8px 0;scrollbar-color:var(--line) var(--code)}
dt{font-weight:600;margin-top:6px}dd{margin:0 0 0 0}
"""
JS = """
document.querySelectorAll('.filters button').forEach(function(b){b.addEventListener('click',function(){
var s=b.getAttribute('data-sev');document.querySelectorAll('.filters button').forEach(function(x){
x.setAttribute('aria-pressed',x===b?'true':'false')});document.querySelectorAll('.f').forEach(function(f){
f.hidden=!(s==='all'||f.classList.contains(s))})})});
"""


def render_html(res: Result) -> str:
    e = html.escape
    c = res.counts
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">",
        f"<title>vibeaudit report</title><style>{CSS}</style></head><body><main>",
        "<h1>vibeaudit report</h1>",
        f"<div class=\"muted\">{e(res.root)} - {res.meta.get('files_scanned', 0)} files - vibeaudit {e(__version__)}</div>",
    ]
    if res.meta.get("stack"):
        parts.append(f"<div class=\"muted\">Stack: {e(', '.join(res.meta['stack']))}</div>")
    lang_line = _languages_line(res)
    if lang_line:
        parts.append(f"<div class=\"muted\">Languages: {e(lang_line)}</div>")
    parts.append("<div class=\"tiles\">")
    if res.is_empty_scan:
        parts.append("<div class=\"tile\"><span class=\"muted\">Score</span><b>N/A</b>Grade N/A</div>")
    else:
        parts.append(f"<div class=\"tile\"><span class=\"muted\">Score</span><b>{res.score}/100</b>Grade {e(res.grade)}</div>")
    for s in SEVERITIES[:4]:
        parts.append(f"<div class=\"tile\"><span class=\"muted\">{s.title()}</span><b>{c[s]}</b></div>")
    parts.append("</div>")
    if res.domain_scores:
        parts.append("<div class=\"tiles\">" + "".join(
            f"<div class=\"tile\"><span class=\"muted\">{e(k)}</span><b>{v}</b>of 100</div>" for k, v in res.domain_scores.items()) + "</div>")
    for note in res.meta.get("notes", []):
        parts.append(f"<p class=\"muted\">Note: {e(note)}</p>")
    parts.append("<div class=\"filters\" role=\"group\" aria-label=\"Filter by severity\">"
                 "<button data-sev=\"all\" aria-pressed=\"true\">All</button>"
                 + "".join(f"<button data-sev=\"{s}\" aria-pressed=\"false\">{s.title()}</button>" for s in SEVERITIES[:4])
                 + "</div>")
    graph = res.meta.get("attack_graph") or {}
    paths = graph.get("paths") or []
    if paths:
        parts.append(f"<h2>Attack paths ({len(paths)}, ranked)</h2><p class=\"muted\">Each step is linked to the next by "
                     "data-flow evidence. A path is a candidate until vibeaudit verify confirms every finding step.</p>")
        for p in paths[:20]:
            parts.append(f"<section class=\"f {e(p['severity'])}\"><div><b>{p['rank']}.</b> <span class=\"sev\">{e(p['severity'])}</span> "
                         f"<span class=\"badge\">{e(p.get('label', 'candidate attack path'))}</span> "
                         f"{e(p['title'])} <span class=\"muted\">(score {p['score']}, {p['confirmed']} confirmed, "
                         f"{p['refuted']} refuted)</span></div><ol>")
            for st in p["steps"]:
                v = st.get("verification")
                badge = f" <span class=\"muted\">[{e(v)}]</span>" if v and v != "static" else ""
                parts.append(f"<li><b>{e(st['stage'])}</b> {e(st.get('rule_id', ''))} {e(st['title'])} "
                             f"<span class=\"loc\">{e(st['file'])}:{st['line']}</span>{badge}"
                             f"<div class=\"muted\">{e(st.get('evidence', ''))}</div></li>")
            parts.append("</ol>")
            for ed in p.get("edges") or []:
                parts.append(f"<div class=\"muted\">link: {e(ed['evidence_type'])} ({e(ed['confidence'])} confidence, "
                             f"{e(ed['verification'])}): {e(ed['why'])}</div>")
            parts.append("</section>")
    assoc = graph.get("associations") or []
    if assoc:
        parts.append(f"<h2>Code associations ({len(assoc)} routes)</h2><p class=\"muted\">Findings in the same handler "
                     "with no data flow traced between them or from the request: not an attack path.</p><ul>")
        for a in assoc[:40]:
            parts.append(f"<li>{e(a['route'])} <span class=\"loc\">{e(a['file'])}:{a['line']}</span>: "
                         + ", ".join(f"{e(st['rule_id'])} ({e(st['file'])}:{st['line']})" for st in a["findings"]) + "</li>")
        parts.append("</ul>")
    if paths or assoc:
        parts.append("<h2>Findings</h2>")
    if not res.findings:
        parts.append("<p>No findings.</p>")
    for f in res.findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        parts.append(f"<section class=\"f {e(f.severity)}\"><div><span class=\"sev\">{e(f.severity)}</span> "
                     f"<b>{e(f.rule_id)}</b> {e(f.title)} <span class=\"muted\">({e(_cat(f.category))}, confidence: {e(f.confidence or 'high')}{e(LEGACY_NOTE) if _legacy(f.rule_id) else ''}, verification: {e(f.verification_status)})</span></div>")
        parts.append(f"<div class=\"loc\">{e(loc)}</div><div>{e(f.message)}</div>")
        if evidence_summary(f.evidence):
            parts.append(f"<div class=\"muted\">Flow: {e(evidence_summary(f.evidence))}</div>")
        if f.snippet:
            parts.append(f"<pre>{e(f.snippet)}</pre>")
        v = f.verification or {}
        if v.get("status"):
            parts.append(f"<div><b>Verification:</b> {e(v['status'])} - {e(v.get('reason', ''))}</div>")
            if v.get("evidence"):
                parts.append(f"<details><summary>Request and response evidence (redacted)</summary>"
                             f"<pre>{e(json.dumps(v['evidence'], indent=1))}</pre></details>")
        parts.append(f"<dl><dt>Why it matters</dt><dd>{e(f.why)}</dd><dt>Fix</dt><dd>{e(f.fix)}</dd>")
        parts.append("<dt>Verification checklist</dt><dd><ul>" + "".join(f"<li>{e(c)}</li>" for c in f.checklist()) + "</ul></dd>")
        parts.append(f"<dt>AI assistant fix prompt</dt><dd><details><summary>Copy prompt</summary><pre>{e(ai_fix_prompt(f))}</pre></details></dd>")
        refs = ", ".join(x for x in (f.cwe, f.owasp, f.asi) if x)
        if refs:
            parts.append(f"<dt>References</dt><dd>{e(refs)}</dd>")
        if f.llm_verdict:
            parts.append(f"<dt>LLM triage</dt><dd>{e(f.llm_verdict)} - {e(f.llm_reason or '')}</dd>")
        parts.append("</dl></section>")
    parts.append(f'<footer><p>{e(LIMITS_NOTE)} <a href="{LIMITATIONS_URL}">What vibeaudit does not check</a>: '
                 "a pass is not a certification.</p></footer>")
    parts.append(f"</main><script>{JS}</script></body></html>")
    # Character references keep the page plain ASCII whatever the scanned code contains.
    return ("\n".join(parts) + "\n").encode("ascii", "xmlcharrefreplace").decode("ascii")


# ----------------------------------------------------------------- prompt
PROMPT_LIMIT = 100


def render_prompt(res: Result) -> str:
    """A brief to paste into an AI coding assistant: every issue with location, code and the fix."""
    c = res.counts
    head = [
        "Fix the security and quality issues below, found by vibeaudit in this repository.",
        "Rules: fix each issue in place; keep all other behaviour the same; do not disable checks or add",
        "suppression comments. If you are sure a finding is a false alarm, leave the code and say why.",
        "",
        f"Project: {res.root}" + (f" ({', '.join(res.meta['stack'])})" if res.meta.get("stack") else ""),
        f"{len(res.findings)} issues: " + ", ".join(f"{c[s]} {s}" for s in SEVERITIES[:4] if c[s]),
        "",
    ]
    if not res.findings:
        return "vibeaudit found no issues in this repository.\n"
    by_file: Dict[str, List[Finding]] = {}
    for f in res.findings[:PROMPT_LIMIT]:
        by_file.setdefault(f.file, []).append(f)
    body = []
    for file, items in by_file.items():
        body.append(f"## {file}")
        for f in items:
            where = f"line {f.line}" if f.line else "whole file"
            body.append(f"- [{f.severity.upper()}] {f.rule_id} {where}: {f.message}")
            if f.snippet:
                body.append(f"  Code: {f.snippet[:200]}")
            body.append(f"  Fix: {f.fix}")
        body.append("")
    tail = []
    if len(res.findings) > PROMPT_LIMIT:
        tail.append(f"({len(res.findings) - PROMPT_LIMIT} lower-priority issues are not listed; fix these first.)")
    tail.append("When done, run `vibeaudit scan .` again and confirm these issues are gone.")
    return "\n".join(head + body + tail) + "\n"


# ------------------------------------------------------------------ badge
BADGE_COLORS = {"A": "#2e7d32", "B": "#558b2f", "C": "#f9a825", "D": "#ef6c00", "F": "#c62828", "N/A": "#757575"}


def render_badge(res: Result) -> str:
    """A flat SVG badge for a README: `vibeaudit | 92 A`."""
    label = "vibeaudit"
    value = "N/A" if res.is_empty_scan else f"{res.score} {res.grade}"
    lw, vw = 6 * len(label) + 12, 7 * len(value) + 12
    color = BADGE_COLORS.get(res.grade, "#757575")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" aria-label="{label}: {value}">'
        f'<title>{label}: {value}</title>'
        f'<rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2}" y="14">{label}</text><text x="{lw + vw / 2}" y="14">{value}</text></g></svg>\n'
    )


CODECLIMATE_SEVERITY = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}


def render_codeclimate(res: Result) -> str:
    """GitLab Code Quality (the CodeClimate issue format): shown in merge requests and the pipeline."""
    issues = []
    for f in res.findings:
        security = any(f.category in cats for name, cats in DOMAINS.items() if name in ("Security", "AI"))
        issues.append({
            "type": "issue", "check_name": f.rule_id, "description": f"{f.title or f.rule_id}: {f.message}",
            "content": {"body": f"**Why:** {f.why}\n\n**Fix:** {f.fix}"}, "categories": ["Security" if security else "Bug Risk"],
            "severity": CODECLIMATE_SEVERITY.get(f.severity, "major"), "fingerprint": f.fingerprint,
            "location": {"path": f.file, "lines": {"begin": max(1, f.line)}}})
    return json.dumps(issues, indent=2)


def render_junit(res: Result) -> str:
    """JUnit XML for test-report views (GitLab, CircleCI, Jenkins): one test case per finding. Findings of
    preview rules that do not gate the build are reported as skipped; a clean scan is one passing case."""
    import xml.etree.ElementTree as ET

    gating = {id(f) for f in res.gating}
    suite = ET.Element("testsuite", name="vibeaudit", tests="0", failures="0", skipped="0")
    failures = skipped = 0
    for f in res.findings:
        case = ET.SubElement(suite, "testcase", classname=f"vibeaudit.{f.category}.{f.rule_id}",
                             name=f"{f.rule_id} {f.file}:{f.line}", file=f.file, line=str(max(1, f.line)))
        text = f"{f.message}\n{f.file}:{f.line}\n\nWhy: {f.why}\nFix: {f.fix}"
        if id(f) in gating:
            failures += 1
            ET.SubElement(case, "failure", message=f"{f.title}: {f.message}"[:500], type=f.severity).text = text
        else:
            skipped += 1
            ET.SubElement(case, "skipped", message=f"preview rule ({f.severity}): {f.message}"[:500])
    if not res.findings:
        ET.SubElement(suite, "testcase", classname="vibeaudit", name="no findings")
    suite.set("tests", str(max(1, len(res.findings))))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    root = ET.Element("testsuites", name="vibeaudit", tests=suite.get("tests", "1"), failures=str(failures))
    root.append(suite)
    from .docexport import xml_safe

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + xml_safe(ET.tostring(root, encoding="unicode")) + "\n"


def render_aibom(res: Result) -> str:
    from . import aibom

    return aibom.render(res)


def render_txt(res: Result) -> str:
    return render_text(res, False)


def render_docx(res: Result) -> bytes:
    from .docexport import to_docx
    return to_docx(render_text(res, False))


def render_pdf(res: Result) -> bytes:
    from .docexport import to_pdf
    return to_pdf(render_text(res, False))


RENDERERS: Dict[str, Any] = {
    "json": render_json, "sarif": render_sarif, "md": render_markdown, "markdown": render_markdown,
    "html": render_html, "prompt": render_prompt, "badge": render_badge, "codeclimate": render_codeclimate,
    "junit": render_junit, "aibom": render_aibom, "txt": render_txt, "text": render_txt, "docx": render_docx,
    "word": render_docx, "pdf": render_pdf}
EXTENSIONS = {"json": "json", "sarif": "sarif", "md": "md", "markdown": "md", "html": "html", "prompt": "txt", "badge": "svg",
              "codeclimate": "json", "junit": "xml", "aibom": "cdx.json", "txt": "txt", "text": "txt", "docx": "docx",
              "word": "docx", "pdf": "pdf"}
for _fw in compliance.FRAMEWORKS:  # --report compliance:soc2 and so on
    def _render_compliance(res, _fw: str = _fw):
        return compliance.render(res, _fw)

    RENDERERS[f"compliance:{_fw}"] = _render_compliance
    EXTENSIONS[f"compliance:{_fw}"] = "html"


def write_report(res: Result, fmt: str, path: str) -> None:
    text = RENDERERS[fmt](res)
    if isinstance(text, bytes):  # docx, pdf
        if path == "-":
            sys.stdout.buffer.write(text)
            return
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "wb") as bfh:
            bfh.write(text)
        return
    if path == "-":
        sys.stdout.write(text)
        return
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    # errors="replace": file names that are not valid UTF-8 must not abort the report.
    with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        fh.write(text)
