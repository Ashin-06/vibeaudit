"""`vibeaudit policy check`: does a scan meet the rules a team wrote down?

    # .vibeaudit-policy.toml
    allowed_severities = ["low", "info"]     # any gating finding of another severity breaks the policy
    required_rules = ["BE001", "auth"]       # rules or whole categories that must have been switched on
    min_coverage = 95                        # percent of files vibeaudit could read and analyze

All three keys are optional, at least one is needed, and an unknown key is an error.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import ConfigError
from .model import SEVERITIES
from .rules import CATEGORIES, RULES
from .store import loads_toml, read_bounded_bytes

FILE = ".vibeaudit-policy.toml"
KEYS = ("allowed_severities", "required_rules", "min_coverage")


def load(path: Path, required: bool = True) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        if required:
            raise ConfigError(f"policy file not found: {path}")
        return None
    try:
        data = loads_toml(read_bounded_bytes(path, 1 * 1024 * 1024).decode("utf-8"))
    except (OSError, ValueError) as e:
        raise ConfigError(f"{path}: cannot read TOML: {e}") from None
    unknown = sorted(set(data) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown key {', '.join(unknown)} (known: {', '.join(KEYS)})")
    if not data:
        raise ConfigError(f"{path}: the policy is empty (set at least one of {', '.join(KEYS)})")
    for key, known, what in (("allowed_severities", SEVERITIES, "severities"), ("required_rules", [*RULES, *CATEGORIES], "rules or categories")):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{path}: `{key}` must be a list of strings")
        bad = [v for v in value if v not in known]
        if bad:
            raise ConfigError(f"{path}: `{key}` names unknown {what}: {', '.join(bad)}")
    least = data.get("min_coverage", 0)
    if isinstance(least, bool) or not isinstance(least, (int, float)) or not math.isfinite(float(least)) or not 0 <= float(least) <= 100:
        raise ConfigError(f"{path}: `min_coverage` must be a number from 0 to 100")
    return data


def coverage_percent(cov: Dict[str, Any]) -> float:
    """Files that were read and understood, in percent of the files found. A scan that stopped early covers nothing."""
    if not isinstance(cov, dict) or cov.get("scan_timed_out"):
        return 0.0
    try:
        total = int(cov.get("files_discovered") or 0)
        unknown = cov.get("unknown_surface")
        unseen = int(unknown.get("count") or 0) if isinstance(unknown, dict) else 0
    except (TypeError, ValueError):
        return 0.0
    if total <= 0:
        return 0.0
    pct = round(100.0 * (total - max(0, unseen)) / total, 2)
    return max(0.0, min(100.0, pct))


def check(policy: Dict[str, Any], report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """What in a JSON report breaks the policy: `{"policy", "message", ...}` each; empty when it passes."""
    out: List[Dict[str, Any]] = []
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else None
    if meta is None or not isinstance(report.get("findings"), list):
        raise ValueError("not a vibeaudit JSON report (no `meta` or `findings`)")
    if "allowed_severities" in policy:
        for f in report["findings"]:
            if not isinstance(f, dict):
                continue
            if f.get("gates") is not False and f.get("severity") not in policy["allowed_severities"]:
                out.append({"policy": "allowed_severities", "rule_id": f.get("rule_id"), "file": f.get("file"), "line": f.get("line"),
                            "message": f"{f.get('severity')} finding {f.get('rule_id')} at {f.get('file')}:{f.get('line')}"})
    raw_dis = meta.get("disabled")
    raw_feed = meta.get("threat_feed")
    raw_feed_dis = raw_feed.get("disabled_rules") if isinstance(raw_feed, dict) else None
    off = set(raw_dis if isinstance(raw_dis, list) else ()) | set(raw_feed_dis if isinstance(raw_feed_dis, list) else ())
    for name in policy.get("required_rules", []):
        members = [name] if name in RULES else [r.id for r in RULES.values() if r.category == name]
        silent = [r for r in members if r in off or RULES[r].category in off]
        if silent:
            out.append({"policy": "required_rules", "message": f"required {'rule' if name in RULES else 'category'} {name} was switched off"
                        + (f" ({', '.join(silent)})" if silent != [name] else "")})
    if "min_coverage" in policy:
        cov = report.get("coverage")
        got = coverage_percent(cov if isinstance(cov, dict) else {})
        if got < policy["min_coverage"]:
            out.append({"policy": "min_coverage", "message": f"coverage is {got:g}%, the policy needs {policy['min_coverage']:g}%"})
    return out
