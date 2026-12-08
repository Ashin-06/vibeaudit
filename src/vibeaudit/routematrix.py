"""The route authorization matrix behind `vibeaudit routes` and the Studio routes view.

For every route found by the framework scanners: the auth guard, rate limit, input validation and owner check
visible in its code, and the anomalies, chiefly a guard that most routes of the same file have and this one lacks.
It reports what the code shows and finds nothing new: the detection rules (AUTH*, REL007, ...) still decide findings.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from . import heuristics as H
from .files import Project
from .model import Route
from .reviewgaps import GLOBAL_LIMIT, LIMIT_NAME, _limiters

CHECKS = ("auth", "rate_limit", "validation", "owner_check")
LABEL = {"auth": "an auth guard", "rate_limit": "a rate limit", "validation": "input validation",
         "owner_check": "an owner check"}
# the opening bracket is excluded inside too, so a run of `{{{{` fails at once instead of rescanning (linear)
PATH_PARAM = re.compile(r"\{[^{}/]+\}|<[^<>/]+>|:\w+|\[[^\[\]/]+\]")
# schema checks in the handler: zod/joi/yup parse, a pydantic or DRF model, express-validator, a typed FastAPI body
VALIDATION = re.compile(
    r"(?i)\.(?:safe)?parse(?:Async)?\s*\(|\.validate\w*\s*\(|\bvalidat\w*\s*\(|validationResult\s*\(|\bis_valid\s*\("
    r"|\b\w+Serializer\s*\(|\b\w+Form\s*\(\s*(?:request|data)|\bmodel_validate\w*\s*\(|parse_obj\s*\(|\bSchema\s*\("
    r"|\b(?:body|check|param|query)\s*\(\s*['\"]\w+['\"]\s*\)\s*\.\s*(?:is|not|trim|escape|optional)"
    r"|\bzValidator\s*\(|\bcelebrate\s*\(|\bBody\s*\(|\bForm\s*\(\s*\.\.\.")
# a FastAPI/Flask handler parameter typed with a model class: `def create(item: ItemCreate)`
TYPED_BODY = re.compile(r"(?:def|async\s+def)\s+\w+\s*\([^)]*?\b\w+\s*:\s*(?!Request\b|Response\b|Session\b|AsyncSession\b"
                        r"|BackgroundTasks\b|UploadFile\b|WebSocket\b|HTTPConnection\b|Depends\b|Optional\b|List\b|Dict\b)"
                        r"[A-Z]\w*\s*[,)=]", re.S)


def _route_limited(r: Route) -> bool:
    return bool(_limiters(r.body)) or bool(H.RATE_LIMIT_EVIDENCE.search(r.body))


def _limits(project: Optional[Project]) -> tuple:
    """(every route is limited, files whose router applies a limiter to all of its routes)."""
    if project is None:
        return False, set()
    code = [f for f in project.files if f.kind in ("py", "js") and not f.is_test and f.text]
    every = any(GLOBAL_LIMIT.search(f.text or "") for f in code)
    routers = {f.rel for f in code if re.search(r"(?:APIRouter|include_router|Blueprint)\s*\([^)]*dependencies\s*=\s*\[[^\]]*"
                                                + LIMIT_NAME, f.text or "", re.I)}
    return every, routers


def _without_params(handler: str, r: Route) -> str:
    """The handler without the route's own id parameters: `/users/<user_id>` reading `user_id` is not an owner check."""
    tokens = [m.group(0).strip("{}<>[]:.").split(":")[-1] for m in PATH_PARAM.finditer(r.path)] + list(r.params)
    names = {n for n in tokens if re.fullmatch(r"\w+", n)}
    return re.sub(r"\b(?:" + "|".join(map(re.escape, names)) + r")\b", "", handler) if names else handler


def row(r: Route, global_limit: bool = False, router_limited: bool = False, public_paths=()) -> Dict[str, Any]:
    d = r.to_dict()
    public = bool(H.PUBLIC_PATH.search(r.path) or H.WEBHOOK_PATH.search(r.path)
                  or any(r.path.startswith(p) for p in public_paths if p))
    handler = r.body.split("\n", 1)[-1] if "\n" in r.body else r.body
    takes_input = r.reads_body or any(m in ("POST", "PUT", "PATCH") for m in r.methods)
    has_id = bool(PATH_PARAM.search(r.path)) or bool(r.params)
    d.update({
        "public": public,
        "rate_limit": "route" if _route_limited(r) else "router" if router_limited else "app" if global_limit else "none",
        "validation": ("yes" if VALIDATION.search(r.body) or TYPED_BODY.search(r.body) else "no") if takes_input else "n/a",
        "owner_check": ("yes" if H.OWNERSHIP_EVIDENCE.search(_without_params(handler, r)) else "no")
        if has_id and not public else "n/a",
        "anomalies": [],
    })
    return d


def _has(d: Dict[str, Any], check: str) -> Optional[bool]:
    """True/False, or None when the check does not apply to this route."""
    if check == "auth":
        return None if d["public"] else bool(d["authenticated"])
    if check == "rate_limit":
        return d["rate_limit"] != "none"
    v = d[check]
    return None if v == "n/a" else v == "yes"


def anomalies(rows: List[Dict[str, Any]]) -> None:
    """Fill each row's `anomalies`: exposed writes or AI calls, and a guard most sibling routes (same file) have."""
    by_file: Dict[Any, List[Dict[str, Any]]] = {}
    for d in rows:
        by_file.setdefault(d["file"], []).append(d)
    for d in rows:
        out: List[str] = d["anomalies"]
        if not d["authenticated"] and not d["public"] and (d["writes_data"] or d["calls_llm"]):
            out.append("no auth guard on a route that " + ("calls a paid AI API" if d["calls_llm"] else "writes data"))
        siblings = [s for s in by_file[d["file"]] if s is not d]
        for check in CHECKS:
            if _has(d, check) is not False:
                continue
            applicable = [s for s in siblings if _has(s, check) is not None]
            have = sum(1 for s in applicable if _has(s, check))
            # siblings are the routes of one file, the usual router unit; mixed files can blur the majority
            if have >= 2 and have * 2 > len(applicable):
                out.append(f"no {LABEL[check].split(' ', 1)[1]}, but {have} of {len(applicable)} sibling routes in "
                           f"{d['file']} have {LABEL[check]}")


def build(routes: List[Route], project: Optional[Project] = None, public_paths=()) -> List[Dict[str, Any]]:
    every, routers = _limits(project)
    rows = [row(r, every, r.file in routers, public_paths) for r in sorted(routes, key=lambda r: (r.file, r.line))]
    anomalies(rows)
    return rows


def sarif(rows: List[Dict[str, Any]]) -> dict:
    """SARIF 2.1.0: one result per anomaly; the whole matrix rides along in the run's properties."""
    from . import __version__
    from .report import TOOL_URL

    results = [{
        "ruleId": "route-matrix", "level": "warning",
        "message": {"text": f"{'/'.join(d['methods'])} {d['path']}: {a}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": d["file"]}, "region": {"startLine": max(1, int(d["line"]))}}}],
    } for d in rows for a in d["anomalies"]]
    rule = {"id": "route-matrix", "name": "RouteMatrixAnomaly",
            "shortDescription": {"text": "A route lacks a guard its sibling routes have, or writes data without auth"}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "vibeaudit", "version": __version__, "informationUri": TOOL_URL, "rules": [rule]}},
        "results": results, "properties": {"routes": rows}}]}
