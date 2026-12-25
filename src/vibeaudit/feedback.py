"""Per-project feedback: findings a person has reviewed, stored in `.vibeaudit/feedback.json` so the team shares
it through version control. Findings marked as false positives are hidden from later scans; confirmed ones
are kept. Entries are matched by fingerprint (rule, file and line text), so they survive line moves."""
from __future__ import annotations

import datetime as dt
import difflib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .report import printable
from .store import (
    MAX_JSON_FILE_BYTES,
    loads_json,
    read_confined_bytes,
    read_json,
    verify_confined_path,
    write_atomic_confined,
    write_json,
)

FILE = Path(".vibeaudit") / "feedback.json"
MAX_FEEDBACK_ENTRIES = 10_000
VERDICTS = ("false-positive", "confirmed", "accepted")  # accepted: a known risk, hidden until "expires"
DEMOTE_MIN_VERDICTS = 3
DEMOTE_FP_RATE = 0.30
ACCEPT_DAYS = 90  # an accepted risk with no "expires" is hidden for this long after it was recorded

_HELPER_SKIP = {
    "app", "async", "await", "bool", "catch", "class", "const", "ctx", "def", "delete", "dict", "elif", "else",
    "err", "error", "except", "export", "false", "filter", "finally", "for", "from", "func", "function", "get",
    "group", "handler", "import", "int", "json", "len", "let", "list", "log", "map", "match", "mount", "new",
    "next", "none", "null", "params", "patch", "post", "print", "public", "put", "query", "req", "request",
    "res", "response", "return", "route", "router", "select", "self", "send", "set", "status", "str", "super",
    "switch", "this", "throw", "true", "try", "update", "use", "var", "void", "while", "with", "yield",
}
_HELPER_HINT = re.compile(r"(?i)(?:auth|user|session|token|jwt|verify|check|require|ensure|guard|protect|perm|role|admin|login|tenant|api_?key)")


def _ensure_confined_feedback(root: Path) -> None:
    verify_confined_path(Path(root), FILE, must_be_file=False)


def _save_confined_feedback(root: Path, entries: List[Dict]) -> None:
    root_p = Path(root)
    _ensure_confined_feedback(root_p)
    (root_p / ".vibeaudit").mkdir(parents=True, exist_ok=True)
    _ensure_confined_feedback(root_p)
    data = json.dumps({"version": 1, "entries": entries[-MAX_FEEDBACK_ENTRIES:]}, indent=2).encode("utf-8")
    ok, reason = write_atomic_confined(root_p, FILE, data)
    if not ok:
        raise PermissionError(f"cannot write feedback file safely ({reason})")


def load(root: Path) -> List[Dict]:
    try:
        raw = read_confined_bytes(Path(root), FILE, MAX_JSON_FILE_BYTES)
        data = loads_json(raw.decode("utf-8"))
    except (OSError, PermissionError, ValueError):
        return []
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return []
    out = [e for e in entries if isinstance(e, dict) and isinstance(e.get("fingerprint"), str)
           and e.get("verdict") in VERDICTS]
    return out[:MAX_FEEDBACK_ENTRIES]


def false_positives(root: Path) -> Set[str]:
    """Fingerprints to hide: findings marked false positive, and accepted risks whose expiry date has not passed."""
    today = dt.date.today().isoformat()
    return {e["fingerprint"] for e in load(root) if e["verdict"] == "false-positive"
            or (e["verdict"] == "accepted" and str(e.get("expires") or _default_expiry(e)) >= today)}


def _default_expiry(entry: Dict) -> str:
    try:
        return (dt.date.fromisoformat(str(entry.get("date"))) + dt.timedelta(days=ACCEPT_DAYS)).isoformat()
    except ValueError:
        return ""  # no valid date either: the acceptance has no time limit to honour, so it is not applied


def reviewer() -> str:
    """Who recorded a verdict (git user.name, else the OS user), so suppressions can be traced in review."""
    import getpass
    import subprocess

    from .store import run_git

    try:
        name = run_git(["config", "--global", "--get", "user.name"], timeout=5, text=True, allow_global_config=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        name = ""
    try:
        return name or getpass.getuser()
    except Exception:  # getuser raises when no user name is configured at all
        return "unknown"


def triage(root: Path, finding: Any, verdict: str, note: str = "", expires: Optional[str] = None) -> Dict:
    """Record a verdict for a finding object (Studio); verdict "reopen" removes the entry so the finding shows again.
    `finding` may be None for "reopen", which only needs its fingerprint."""
    if verdict not in VERDICTS + ("reopen",):
        raise ValueError(f"unknown verdict {verdict!r}")
    if expires is not None:
        dt.date.fromisoformat(expires)  # ValueError on a bad date
    fp = finding if isinstance(finding, str) else finding.fingerprint
    entries = [e for e in load(root) if e["fingerprint"] != fp]
    entry: Dict[str, Any] = {"fingerprint": fp, "verdict": verdict}
    if verdict != "reopen":
        entry.update({"rule": finding.rule_id, "file": finding.file, "line": finding.line, "note": printable(note)[:500],
                      "date": dt.date.today().isoformat(), "message": finding.message, "by": reviewer()})
        if verdict == "accepted" and expires:
            entry["expires"] = expires
        entries.append(entry)
        if verdict == "false-positive":
            remember(finding.rule_id, getattr(finding, "snippet", ""), Path(root).resolve().name, note)
    _save_confined_feedback(root, entries)
    return entry


def relative_path(root: Path, file: str) -> str:
    """A path as reports show it (relative to the project, forward slashes), from whatever an editor or a
    shell gives: absolute paths, backslashes, a leading ./"""
    candidate = Path(file)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(Path(root).resolve()).as_posix()
        except ValueError:
            pass  # outside the project: keep it as given, so the lookup reports "no finding"
    out = file.replace("\\", "/")
    while out.startswith("./"):
        out = out[2:]
    return out


def record(root: Path, rule: str, file: str, line: int, verdict: str, note: str = "",
           config: Optional[str] = None) -> Optional[Dict]:
    """Find the current finding `rule` at `file:line` and record a verdict for it. None if there is no such
    finding. Built-in rules and loaded plugin rules can be marked; third-party tools are not run."""
    from .config import project_options
    from .scanner import scan

    # The project's settings apply, so only findings the scan really reports can be marked. Dependency
    # findings (DEP001, DEP003, DEP004) need the registry and OSV, so those use the network (and its cache)
    # unless the configuration says offline. feedback=False so that a verdict can be changed later.
    opts = project_options(str(root), config, external="none", feedback=False)
    opts.offline = opts.offline or not rule.upper().startswith("DEP")
    res = scan(str(root), opts)
    file = relative_path(root, file)
    match =next((f for f in res.findings if f.rule_id == rule.upper() and f.file == file and f.line == line), None)
    if match is None:
        return None
    entry = {"fingerprint": match.fingerprint, "rule": match.rule_id, "file": match.file, "line": match.line,
             "verdict": verdict, "note": printable(note)[:500], "date": dt.date.today().isoformat(), "message": match.message,
             "by": reviewer()}
    entries = [e for e in load(root) if e["fingerprint"] != match.fingerprint] + [entry]
    _save_confined_feedback(root, entries)
    if verdict == "false-positive":
        remember(match.rule_id, match.snippet, Path(root).resolve().name, note)
    return entry


def summary(root: Path) -> Dict[str, Dict[str, int]]:
    """Per rule: how many findings were marked false positive and how many confirmed."""
    out: Dict[str, Dict[str, int]] = {}
    for e in load(root):
        counts = out.setdefault(str(e.get("rule", "?")), {v: 0 for v in VERDICTS})
        counts[e["verdict"]] += 1
    return dict(sorted(out.items()))


def noisy_rules(root: Path, min_verdicts: int = DEMOTE_MIN_VERDICTS, threshold: float = DEMOTE_FP_RATE) -> Dict[str, Tuple[int, int, float]]:
    """Rules whose false-positive share exceeds `threshold` across at least `min_verdicts` reviewed findings."""
    out: Dict[str, Tuple[int, int, float]] = {}
    for rule, counts in summary(root).items():
        fp = counts.get("false-positive", 0)
        total = fp + counts.get("confirmed", 0)
        if total >= min_verdicts and total > 0 and (fp / total) > threshold:
            out[rule] = (fp, total, fp / total)
    return out


def _safe_ident(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", raw).strip("_").lower() or "case"


def _clean_comment(raw: str) -> str:
    cleaned = re.sub(r"[\r\n\x00\u2028\u2029]+", " ", raw)
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned.replace('"', "'")[:300]


def export_tests(root: Path) -> str:
    """Render `.vibeaudit/feedback.json` verdicts as a standalone ASCII pytest regression file."""
    entries = load(root)
    if not entries:
        return ""
    lines = [
        '"""Generated by `vibeaudit feedback export` from .vibeaudit/feedback.json."""',
        "from __future__ import annotations",
        "",
        "from pathlib import Path",
        "",
        "from vibeaudit.config import project_options",
        "from vibeaudit.scanner import scan",
        "",
        "ROOT = Path(__file__).resolve().parent",
        "",
    ]
    used_names: Set[str] = set()
    for i, e in enumerate(entries, 1):
        rule = str(e.get("rule", "RULE")).upper()
        file_rel = str(e.get("file", ""))
        line = int(e.get("line") or 0)
        verdict = str(e.get("verdict", ""))
        fp = str(e.get("fingerprint", ""))
        base = f"test_{_safe_ident(rule)}_{_safe_ident(file_rel)}_{line}"
        fn_name = base if base not in used_names else f"{base}_{i}"
        used_names.add(fn_name)
        lines.append(f"def {fn_name}():")
        note = _clean_comment(str(e.get("note", "")))
        if note:
            lines.append(f'    # {_clean_comment(verdict)}: {note}')
        if verdict == "confirmed":
            lines.append('    opts = project_options(str(ROOT), offline=True, external="none", feedback=False, include_preview=True)')
            lines.append("    res = scan(str(ROOT), opts)")
            lines.append("    hits = [(f.rule_id, f.file) for f in res.findings]")
            lines.append(f'    assert ({rule!r}, {file_rel!r}) in hits')
        else:
            lines.append("    # Keeps this false positive suppressed via .vibeaudit/feedback.json until the rule handles the pattern.")
            lines.append('    opts = project_options(str(ROOT), offline=True, external="none", feedback=True, include_preview=True)')
            lines.append("    res = scan(str(ROOT), opts)")
            lines.append(f'    assert {fp!r} not in {{f.fingerprint for f in res.findings}}')
        lines.append("")
    return "\n".join(lines).encode("ascii", "replace").decode("ascii")


def suggest_auth_helpers(root: Path, config: Optional[str] = None) -> Dict[str, Any]:
    """Infer candidate `auth-helpers` from auth findings marked false-positive and propose a `.vibeaudit.toml` diff."""
    from .config import project_options
    from .scanner import scan

    entries = [e for e in load(root) if e.get("verdict") == "false-positive"
               and str(e.get("rule", "")).upper() in ("AUTH001", "AUTH002", "AUTH003", "AUTH004", "AUTH017")]
    if not entries:
        return {"candidates": [], "diff": ""}

    opts = project_options(str(root), config, offline=True, external="none", feedback=False)
    res = scan(str(root), opts)
    existing = set(opts.auth_helpers)
    routes_by_file: Dict[str, list] = {}
    for r in res.routes:
        routes_by_file.setdefault(r.file, []).append(r)

    counts: Dict[str, int] = {}
    locs: Dict[str, List[str]] = {}
    for e in entries:
        rel, ln = str(e.get("file", "")), int(e.get("line") or 0)
        candidates_in_file = routes_by_file.get(rel, [])
        route = next((r for r in candidates_in_file if r.line == ln), None)
        if route is None and candidates_in_file:
            route = min(candidates_in_file, key=lambda r: abs(r.line - ln))
        if route is None:
            continue
        names = set(re.findall(r"(?:@|\b)([A-Za-z_][A-Za-z0-9_]{2,50})\s*\(", route.body))
        for nm in names:
            if nm.lower() in _HELPER_SKIP or nm in existing or not _HELPER_HINT.search(nm):
                continue
            counts[nm] = counts.get(nm, 0) + 1
            locs.setdefault(nm, [])
            tag = f"{rel}:{route.line}"
            if tag not in locs[nm]:
                locs[nm].append(tag)

    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    if not ranked:
        return {"candidates": [], "diff": ""}

    new_names = [nm for nm, _c in ranked]
    merged = list(opts.auth_helpers) + [nm for nm in new_names if nm not in existing]
    try:
        before = read_confined_bytes(Path(root), Path(".vibeaudit.toml"), 1 * 1024 * 1024).decode("utf-8")
    except (OSError, PermissionError, ValueError):
        before = ""
    line_val = "auth-helpers = [" + ", ".join(json.dumps(x) for x in merged) + "]"
    if re.search(r"(?m)^[ \t]*auth-helpers\s*=", before):
        after = re.sub(r"(?m)^[ \t]*auth-helpers\s*=[^\n]*", line_val, before, count=1)
    else:
        after = (before.rstrip("\n") + "\n" if before else "") + line_val + "\n"
    diff = "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True),
        fromfile="a/.vibeaudit.toml", tofile="b/.vibeaudit.toml",
    ))
    return {
        "candidates": [{"name": nm, "count": cnt, "locations": locs[nm]} for nm, cnt in ranked],
        "diff": diff,
    }


# ---------------------------------------------------------------- memory across repositories
# A false-positive verdict also teaches a user-level memory: the rule and the shape of the code line (string
# and number literals blanked). A later scan of any repository marks a finding of the same shape as low
# confidence and says where and why it was dismissed. It is not hidden there: another project may differ.
MEMORY_LIMIT = 2000


def memory_path() -> Path:
    import os

    return Path(os.environ.get("VIBEAUDIT_MEMORY") or (Path.home() / ".vibeaudit" / "memory.json"))


MEMORY_DAYS = 365  # a verdict older than this is not applied: the code and the rule have both moved on


def _shape(line: str) -> str:
    # a backslash only matches the escape branch, so the branches never overlap (no backtracking blow-up)
    s = re.sub(r"(['\"`])(?:\\.|(?!\1)[^\\])*\1", "S", line.strip()[:400])
    s = re.sub(r"\b\d+(?:\.\d+)?\b", "0", s)
    return re.sub(r"\s+", " ", s)[:200]


def remember(rule: str, line: str, repo: str, note: str = "") -> None:
    shape = _shape(line or "")
    if not shape:
        return
    data = read_json(memory_path())
    entries = data.get("entries", []) if isinstance(data, dict) else []
    entries = [e for e in entries if isinstance(e, dict) and not (e.get("rule") == rule and e.get("shape") == shape)]
    entries.append({"rule": rule, "shape": shape, "repo": repo, "note": note[:200], "date": dt.date.today().isoformat()})
    write_json(memory_path(), {"version": 1, "entries": entries[-MEMORY_LIMIT:]})


def recall_all() -> Dict[Tuple[str, str], Dict]:
    data = read_json(memory_path())
    entries = data.get("entries", []) if isinstance(data, dict) else []
    return {(e["rule"], e["shape"]): e for e in entries if isinstance(e, dict) and "rule" in e and "shape" in e}


def apply_memory(findings: List[Any], repo: str) -> int:
    """Mark findings that match a false positive remembered from another repository; returns how many.

    Memory never hides a finding: it lowers confidence and says where the verdict came from. Critical findings keep
    their confidence (a look-alike line in another repository is not proof), verdicts older than MEMORY_DAYS are
    ignored, and VIBEAUDIT_MEMORY=off turns cross-repository memory off."""
    import os

    if os.environ.get("VIBEAUDIT_MEMORY", "").lower() in ("off", "0", "false", "none"):
        return 0
    cutoff = (dt.date.today() - dt.timedelta(days=MEMORY_DAYS)).isoformat()
    memory = {k: e for k, e in recall_all().items() if str(e.get("date", "")) >= cutoff}
    if not memory:
        return 0
    n = 0
    for f in findings:
        hit = memory.get((f.rule_id, _shape(getattr(f, "snippet", "") or "")))
        if hit and hit.get("repo") != repo:
            if (getattr(f, "severity", "") or "") != "critical":
                f.confidence = "low"
            why = f": {hit['note']}" if hit.get("note") else ""
            f.memory = (f"You marked a finding like this a false positive in {hit['repo']} on {hit['date']}{why}. "
                        f"Check it still applies here; delete the entry from {memory_path()} to forget it")
            n += 1
    return n
