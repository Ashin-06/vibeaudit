"""Monorepo mode (`vibeaudit scan --monorepo`): every package is scanned as a project of its own.

In a normal scan the whole repository is one project: a rate limiter, CSRF middleware or a dependency
declared in one package counts for every other package too. In monorepo mode each folder with its own
manifest (package.json, pyproject.toml, requirements*.txt, setup.py, setup.cfg, Pipfile) is scanned
separately, against its own manifest and with only its own code as evidence. Files outside every package
(root scripts, CI workflows, infrastructure) form one more unit. Folders under tests or examples are not
packages: they stay test code of the unit around them.

Three rules are about the repository rather than a package (CI configuration, the example env file and a
workspace lockfile live at the root): they come from one scan of the whole repository, which makes this mode
cost about two normal scans. Findings and routes get their package's path back, fingerprints are computed on the full path (so baselines
and feedback written by a normal scan still match), and the baseline, feedback and --diff/--staged filters
apply once to the merged result. The report lists every package with its own score.
"""
from __future__ import annotations

import dataclasses
import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import attackgraph, correlate
from .coverage import headline
from .files import EXAMPLE_PATH_RE, TEST_PATH_RE, Project, read_ignore_file
from .model import SEVERITY_RANK, Finding
from .report import Result

MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile")
# Rules about the repository rather than a package: CI configuration and the example env file live at the root,
# and a workspace lockfile at the root locks every package. They come from one scan of the whole repository.
REPOSITORY_RULES = frozenset({"QA002", "DATA007", "DEP005"})


def _manifest(name: str) -> bool:
    return name in MANIFESTS or (name.startswith("requirements") and name.endswith((".txt", ".in")))


def package_dirs(project: Project) -> List[str]:
    """Folders (relative to the root, never the root itself) that have their own manifest."""
    dirs = set()
    for f in project.files:
        if "/" not in f.rel:
            continue
        folder, name = f.rel.rsplit("/", 1)
        if _manifest(name) and not TEST_PATH_RE.search(folder + "/x") and not EXAMPLE_PATH_RE.search(folder + "/x"):
            dirs.add(folder)
    return sorted(dirs)


def unit_of(rel: str, units: List[str]) -> str:
    """The deepest package containing `rel` ("" for files outside every package)."""
    best = ""
    for u in units:
        if u and rel.startswith(u + "/") and len(u) > len(best):
            best = u
    return best


def scan(root: str, opts) -> Result:
    from . import scanner

    start = time.time()
    base = Path(root).resolve()
    top = Project(base, opts.excludes, opts.max_file_bytes, ignore_file=not opts.no_config)
    pkgs = package_dirs(top)
    if not pkgs:
        res = scanner.scan(root, opts)
        res.meta["notes"] = list(res.meta.get("notes", [])) + ["Monorepo mode: no package folders found; scanned as one project."]
        res.meta["packages"] = []
        return res
    outer = list(opts.excludes) + ([] if opts.no_config else read_ignore_file(base / ".vibeauditignore", base))
    # each unit alone: the filters that need the whole repository's paths run once, after merging
    sub = dataclasses.replace(opts, baseline=None, changes=None, feedback=False, llm=None, llm_review=False)
    whole = scanner.scan(root, sub)
    findings: List[Finding] = [f for f in whole.findings if f.rule_id in REPOSITORY_RULES]
    routes = []
    metas: Dict[str, dict] = {}
    for unit in [""] + pkgs:
        if unit:
            nested = [p[len(unit) + 1:] for p in pkgs if p.startswith(unit + "/")]
            project = Project(base / unit, nested, opts.max_file_bytes, outer=(unit + "/", outer), ignore_file=not opts.no_config)
        else:
            project = Project(base, list(opts.excludes) + pkgs, opts.max_file_bytes, ignore_file=not opts.no_config)
        if not project.files:
            continue
        res = scanner.scan(str(project.root), sub, project)
        prefix = unit + "/" if unit else ""
        for f in res.findings:
            f.file = prefix + f.file
            if f.evidence is not None:
                f.evidence = _prefix_evidence(f.evidence, prefix)
        for r in res.routes:
            r.file = prefix + r.file
        findings += [f for f in res.findings if f.rule_id not in REPOSITORY_RULES]
        routes += res.routes
        metas[unit] = res.meta
    _fingerprint(findings)
    notes: List[str] = []
    hidden = 0
    baseline_score: Optional[int] = None
    if opts.baseline:
        got = scanner.read_baseline(opts.baseline)
        if got is None:
            opts.log(f"could not read baseline {opts.baseline}")
        else:
            findings = [f for f in findings if f.fingerprint not in got[0]]
            baseline_score = got[1]
    if opts.changes is not None:
        from .gitdiff import keep

        findings = [f for f in findings if keep(opts.changes, f.file, f.line)]
    if opts.feedback:
        from .feedback import false_positives

        reviewed = false_positives(base)
        before = len(findings)
        findings = [f for f in findings if f.fingerprint not in reviewed]
        hidden = before - len(findings)
        if hidden:
            notes.append(f"{hidden} findings marked as false positives in .vibeaudit/feedback.json are hidden.")
    if opts.llm:
        notes.append("LLM triage and review are not run in monorepo mode.")
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.file, f.line, f.rule_id))
    units = list(metas)
    packages = []
    attack_paths: List[dict] = []
    suppressions: List[dict] = []
    expired_suppressions: List[dict] = []
    ext_configs: Dict[str, List[str]] = {}
    languages: Dict[str, str] = {}
    for unit, m in metas.items():
        prefix = unit + "/" if unit else ""
        pkg_label = unit or "."
        mine = [f for f in findings if unit_of(f.file, units) == unit]
        my_routes = [r for r in routes if unit_of(r.file, units) == unit]
        part = Result(str(base / unit), mine, {"files_scanned": m.get("files_scanned", 0),
                                               "score_model": opts.score_model,
                                               "include_preview": opts.include_preview,
                                               "gate_severe_preview": opts.gate_severe_preview})
        packages.append({"path": pkg_label, "files_scanned": m.get("files_scanned", 0), "findings": len(mine),
                         "score": part.score, "grade": part.grade, "stack": m.get("stack", [])})
        notes += [f"{pkg_label}: {n}" for n in m.get("notes", [])]
        for path in correlate.attack_paths(mine, my_routes):
            attack_paths.append({**path, "package": pkg_label})
        suppressions += _prefix_records(m.get("suppressions") or [], prefix)
        expired_suppressions += _prefix_records(m.get("expired_suppressions") or [], prefix)
        for lang, status in (m.get("languages") or {}).items():
            languages.setdefault(lang, status)
        for tool, paths in (m.get("external_configs_detected") or {}).items():
            ext_configs.setdefault(tool, []).extend(prefix + p for p in paths)
    attack_graph = attackgraph.build(findings, routes)
    for p in attack_graph.get("paths") or []:
        steps = p.get("steps") or []
        if steps and steps[0].get("file"):
            p["package"] = unit_of(steps[0]["file"], units) or "."
    for a in attack_graph.get("associations") or []:
        if a.get("file"):
            a["package"] = unit_of(a["file"], units) or "."
    first = _first_meta(metas)
    meta = dict(first)
    for drop in ("single_file", "suppressions", "expired_suppressions", "external_configs_detected"):
        meta.pop(drop, None)
    meta.update({
        "files_scanned": sum(m.get("files_scanned", 0) for m in metas.values()),
        "score_model": opts.score_model,
        "duration_seconds": round(time.time() - start, 2),
        "stack": sorted({s for m in metas.values() for s in m.get("stack", [])}),
        "languages": languages,
        "routes_found": len(routes), "git": top.is_git, "notes": notes, "feedback_hidden": hidden,
        "skipped": [s for m in metas.values() for s in m.get("skipped", [])],
        "internal_errors": [s for m in metas.values() for s in m.get("internal_errors", [])],
        "external_tools": sorted({t for m in metas.values() for t in m.get("external_tools", [])}),
        "attack_paths": attack_paths,
        "attack_graph": attack_graph,
        "ai_risk_profile": correlate.ai_risk_profile(findings),
        "monorepo": True, "packages": packages, "coverage": _coverage(whole.meta["coverage"], metas),
    })
    if suppressions:
        meta["suppressions"] = suppressions
    if expired_suppressions:
        meta["expired_suppressions"] = expired_suppressions
    if ext_configs:
        meta["external_configs_detected"] = {t: sorted(set(ps)) for t, ps in sorted(ext_configs.items())}
    if opts.changes is not None:
        meta["changed_files"] = len(opts.changes)
    res = Result(str(base), findings, meta, routes)
    meta["verification"] = {
        "coverage_status": meta["coverage"]["overall_status"],
        "gating_findings": len(res.gating),
        "non_gating_findings": len(res.findings) - len(res.gating),
        "suppressed_findings": len(suppressions),
        "expired_suppressions": len(expired_suppressions),
        "analyzers_active": sorted({a for m in metas.values()
                                    for a in (m.get("verification") or {}).get("analyzers_active", [])}),
    }
    if baseline_score is not None:
        meta["baseline_score"] = baseline_score
        if res.score is not None:
            meta["score_delta"] = res.score - baseline_score
    return res


def _first_meta(metas: Dict[str, dict]) -> dict:
    if metas:
        return next(iter(metas.values()))
    return {
        "score_model": "diminishing-v2",
        "stack": [],
        "languages": {},
        "parser_modes": {},
        "external_tools": [],
        "offline": False,
        "notes": [],
        "routes_found": 0,
        "git": False,
        "skipped": [],
        "internal_errors": [],
        "include_preview": False,
        "no_config": False,
        "gate_severe_preview": True,
        "disabled": [],
        "config_disabled": [],
    }


def _prefix_evidence(ev: Any, prefix: str) -> Any:
    """Return a copy of `ev` with every relative `file` field prefixed by `prefix`."""
    if not prefix or ev is None:
        return ev
    if isinstance(ev, list):
        return [_prefix_evidence(item, prefix) for item in ev]
    if isinstance(ev, dict):
        out: Dict[str, Any] = {}
        for k, v in ev.items():
            if k == "file" and isinstance(v, str) and v and not v.startswith((prefix, "/", "<")):
                out[k] = prefix + v
            else:
                out[k] = _prefix_evidence(v, prefix)
        return out
    return ev


def _prefix_records(records: List[dict], prefix: str) -> List[dict]:
    out: List[dict] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        item = dict(rec)
        if prefix and isinstance(item.get("file"), str) and item["file"] and not item["file"].startswith(prefix):
            item["file"] = prefix + item["file"]
        out.append(item)
    return out


def _coverage(whole: dict, metas: Dict[str, dict]) -> dict:
    """The coverage of the whole repository (its own scan read every file), incomplete too when the scan of any
    single package was."""
    cov = dict(whole, summary=dict(whole["summary"]))
    reasons = list(cov["incomplete_reasons"])
    for unit, m in metas.items():
        reasons += [f"{unit or '.'}: {r}" for r in m["coverage"]["incomplete_reasons"]
                    if not whole["incomplete_reasons"]]
    if reasons:
        cov.update(overall_status="partial", incomplete_reasons=reasons)
        cov["summary"]["complete"] = False
        cov["summary"]["headline"] = headline(cov["summary"])
    return cov


def _fingerprint(findings: List[Finding]) -> None:
    """Fingerprints on the repository-relative path, numbered like scanner.finalize() for identical lines."""
    seen: Dict[str, int] = {}
    for f in findings:
        f.fingerprint = ""
        fp = f.compute_fingerprint()
        n = seen.get(fp, 0)
        seen[fp] = n + 1
        if n:
            f.fingerprint = hashlib.sha256(f"{fp}#{n}".encode()).hexdigest()[:32]
