"""`vibeaudit test-rule` (does one rule fire on sample code?) and `vibeaudit validate` (are the configuration, the
plugins and the rule metadata sound?)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import config, plugins
from .model import SEVERITIES
from .rules import CATEGORIES, RULES
from .store import verify_confined_path


def run_rule(rule: str, sample: str) -> Dict[str, Any]:
    """Scan `sample` (a file or a folder) and report only what `rule` found. The sample's own configuration, baseline
    and feedback are ignored; inline `vibeaudit: ignore` comments are not, and are named when they hide the rule."""
    from .scanner import Options, scan

    res = scan(sample, Options(offline=True, external="none", cache=False, feedback=False, no_config=True, min_severity="info"))
    found = [f for f in res.findings if f.rule_id == rule]
    ignored = [s for s in res.meta.get("suppressions", []) if s["rule_id"] == rule]
    unread = (res.meta["coverage"].get("unknown_surface") or {}).get("files") or []
    notes = [f"an inline ignore comment hides it at {s['file']}:{s['line']}" for s in ignored]
    notes += [f"{u['file']} was not analyzed ({u['reason']})" for u in unread]
    notes += list(res.meta.get("internal_errors", []))  # a plugin rule that crashed is not a rule that stayed silent
    if not found and rule in res.meta["threat_feed"]["disabled_rules"]:
        notes.append("the threat feed's kill switch turned this rule off")
    one = Path(sample)
    if not found and one.is_file() and re.search(r"(?i)test|spec|example", one.name):
        notes.append("most rules skip test and example files: rename the sample")
    return {"rule_id": rule, "title": RULES[rule].title, "sample": sample, "fires": bool(found), "findings": [
        {"file": f.file, "line": f.line, "severity": f.severity, "message": f.message, "confidences": f.confidences} for f in found],
        "errors": len(res.meta.get("internal_errors", [])), "notes": notes}


def check_rules(ids: Sequence[str]) -> Tuple[List[str], List[str]]:
    """(errors, warnings) in the metadata of these rules."""
    errors, warnings = [], []
    for rid in ids:
        r = RULES[rid]
        if not plugins.ID_RE.match(rid) or r.id != rid:
            errors.append(f"rule {rid}: the id must be 2-16 upper-case letters, digits or underscores")
        for name in ("title", "why", "fix"):
            if not str(getattr(r, name) or "").strip():
                errors.append(f"rule {rid}: no {name}")
        if r.severity not in SEVERITIES:
            errors.append(f"rule {rid}: severity {r.severity!r} is not one of {', '.join(SEVERITIES)}")
        if r.category not in CATEGORIES:
            errors.append(f"rule {rid}: unknown category {r.category!r}")
        for name, shape, example in (("cwe", r"CWE-\d+", "CWE-89"), ("owasp", r"(?:A|LLM)\d{2}:\d{4}", "A03:2021")):
            value = getattr(r, name)
            if value and not re.fullmatch(shape, value):
                errors.append(f"rule {rid}: {name} {value!r} does not look like {example}")
        if rid in plugins.REGISTRY:
            if r.why == r.title:
                warnings.append(f"rule {rid}: no `why`, so reports repeat the title")
            if r.fix == "See the rule's documentation.":
                warnings.append(f"rule {rid}: no `fix`, so reports cannot say what to do")
    return errors, warnings


def validate(root: Path, explicit: Optional[str], plugin_specs: Sequence[str], policy_file: Optional[str]) -> Dict[str, Any]:
    """Check everything a scan of `root` would load, without scanning it."""
    from . import policy
    from .scanner import read_baseline

    errors: List[str] = []
    warnings: List[str] = []
    checked: List[str] = []
    loaded_before = set(plugins.REGISTRY)
    for spec in plugin_specs:
        seen = set(plugins.REGISTRY)
        try:
            plugins.load(spec)
        except Exception as e:  # noqa: BLE001 - whatever the plugin raises is the finding
            errors.append(f"plugin {spec}: {type(e).__name__}: {e}")
            continue
        added = sorted(set(plugins.REGISTRY) - seen)
        checked.append(f"plugin {spec}: {', '.join(added) or 'no new rule'}")
        if not added:
            warnings.append(f"plugin {spec}: it registers no new rule")
    try:
        cfg, path = config.load(root, explicit)
        checked.append(f"config {path}" if path else "config: none, defaults apply")
        off = [x.strip() for d in cfg.get("disable", []) for x in d.split(",") if x.strip()]
        for name in off:
            if name not in RULES and name not in CATEGORIES and ":" not in name:
                errors.append(f"{path}: `disable` names an unknown rule or category: {name}")
        if cfg.get("baseline") and path:
            base_dir = Path(path).parent
            rel_base = Path(str(cfg["baseline"]))
            try:
                verify_confined_path(base_dir, rel_base, must_be_file=True)
            except FileNotFoundError:
                errors.append(f"{path}: the baseline {base_dir / rel_base} is missing or not a JSON report")
            except (PermissionError, OSError):
                errors.append(f"{path}: the baseline {rel_base} is a symlink or outside the project directory")
            else:
                base = base_dir / rel_base
                if read_baseline(str(base)) is None:
                    errors.append(f"{path}: the baseline {base} is missing or not a JSON report")
    except config.ConfigError as e:
        errors.append(str(e))
    try:
        rules = policy.load(Path(policy_file) if policy_file else root / policy.FILE, required=bool(policy_file))
        if rules is not None:
            checked.append(f"policy {policy_file or root / policy.FILE}")
    except config.ConfigError as e:
        errors.append(str(e))
    bad, meh = check_rules(sorted(RULES))
    checked.append(f"{len(RULES)} rules ({len(set(plugins.REGISTRY) - loaded_before)} from these plugins)")
    return {"ok": not errors and not bad, "checked": checked, "errors": errors + bad, "warnings": warnings + meh}
