"""Custom rules: company or project checks written in a few lines of Python.

    from vibeaudit import route_rule

    @route_rule("ORG001", "Billing route without audit log", severity="high")
    def billing_audit(route):
        if route.path.startswith("/api/billing") and "audit_log(" not in route.body:
            return f"{route.path} changes billing without calling audit_log()."

Load them with `vibeaudit scan --plugin my_rules.py` (a file) or `--plugin my_company.rules` (a module), or
register them in-process before calling `vibeaudit.scan()`.

Plugins are Python code and run with your permissions, so they are loaded only when you name them on the
command line or import them yourself, never from the scanned repository's configuration.
"""
from __future__ import annotations

import importlib
import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from .files import Project, SourceFile, not_relative
from .model import SEVERITIES, Finding, Route
from .rules import CATEGORIES, RULES, Rule

ID_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}$")


@dataclass
class Context:
    project: Project
    routes: List[Route]

    @property
    def files(self) -> List[SourceFile]:
        return self.project.files

    def finding(self, file: str, line: int, message: str, severity: str = "") -> Finding:
        sf = self.project.get(file)
        return Finding("", file, line, message, severity, sf.line(line).strip() if sf and line else "")


CheckFn = Callable[[Context], Iterable]
REGISTRY: Dict[str, CheckFn] = {}


def _register(rule_id: str, title: str, category: str, severity: str, why: str, fix: str, cwe: str, owasp: str, fn: CheckFn) -> None:
    if not ID_RE.match(rule_id):
        raise ValueError(f"rule id {rule_id!r} must be 2-16 upper-case letters, digits or underscores")
    existing = RULES.get(rule_id)
    if existing is not None and rule_id not in REGISTRY:
        raise ValueError(f"rule id {rule_id} is a built-in rule")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    if category not in CATEGORIES:
        raise ValueError(f"category must be one of {', '.join(CATEGORIES)}")
    RULES[rule_id] = Rule(rule_id, title, category, severity, why or title, fix or "See the rule's documentation.", cwe, owasp)
    REGISTRY[rule_id] = fn


def rule(rule_id: str, title: str, *, category: str = "custom", severity: str = "medium", why: str = "", fix: str = "",
         cwe: str = "", owasp: str = "") -> Callable[[CheckFn], CheckFn]:
    """Register a project-wide check: fn(ctx) yields Findings, (file, line, message) tuples or dicts."""
    def deco(fn: CheckFn) -> CheckFn:
        _register(rule_id, title, category, severity, why, fix, cwe, owasp, fn)
        return fn
    return deco


def route_rule(rule_id: str, title: str, **kw) -> Callable[[Callable[[Route], Optional[str]]], Callable]:
    """Register a per-route check: fn(route) returns a message (a finding) or None."""
    def deco(fn: Callable[[Route], Optional[str]]) -> Callable:
        def check(ctx: Context):
            for r in ctx.routes:
                msg = fn(r)
                if msg:
                    yield (r.file, r.line, str(msg))
        rule(rule_id, title, **kw)(check)
        return fn
    return deco


def file_rule(rule_id: str, title: str, *, kinds: Iterable[str] = ("py", "js"), **kw) -> Callable:
    """Register a per-file check: fn(source_file) yields (line, message) pairs."""
    wanted = set(kinds)

    def deco(fn: Callable[[SourceFile], Iterable]) -> Callable:
        def check(ctx: Context):
            for sf in ctx.files:
                if sf.kind in wanted and sf.text is not None and not sf.is_test:
                    for line, msg in fn(sf) or ():
                        yield (sf.rel, int(line), str(msg))
        rule(rule_id, title, **kw)(check)
        return fn
    return deco


def unregister(rule_id: str) -> None:
    if rule_id in REGISTRY:
        REGISTRY.pop(rule_id)
        RULES.pop(rule_id, None)


def load(spec: str) -> None:
    """Import a plugin from a .py file path or a dotted module name; its decorators register the rules."""
    path = Path(spec)
    if spec.endswith(".py") or path.is_file():
        if not path.is_file():
            raise ImportError(f"plugin file not found: {spec}")
        name = "vibeaudit_plugin_" + re.sub(r"\W", "_", str(path.resolve()))
        module_spec = importlib.util.spec_from_file_location(name, path)
        if module_spec is None or module_spec.loader is None:
            raise ImportError(f"cannot load plugin: {spec}")
        module = importlib.util.module_from_spec(module_spec)
        sys.modules[name] = module
        try:
            module_spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    else:
        importlib.import_module(spec)


def _check(f: Finding) -> None:
    """Raise ValueError for a finding no report could show: a wrong type would stop the whole scan later on."""
    for name in ("file", "message", "snippet", "title", "category", "why", "fix", "cwe", "owasp", "asi", "fingerprint",
                 "context", "reachable", "dependency_reachability", "memory", "priority"):
        value = getattr(f, name)
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a string, got {type(value).__name__}")
        value.encode("utf-8", "surrogateescape")  # UnicodeEncodeError is a ValueError
    if not f.file or not_relative(f.file):
        raise ValueError(f"file must be a path relative to the project, got {f.file[:80]!r}")
    if isinstance(f.line, bool) or not isinstance(f.line, int) or f.line < 0:
        raise ValueError(f"line must be a number from 0, got {f.line!r:.80}")
    if f.severity not in ("", *SEVERITIES):
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}, got {f.severity!r:.80}")
    if f.confidence not in ("high", "medium", "low"):
        raise ValueError(f"confidence must be high, medium or low, got {f.confidence!r:.80}")
    if f.evidence is not None and not isinstance(f.evidence, dict):
        raise ValueError(f"evidence must be a dict, got {type(f.evidence).__name__}")


def _finding(ctx: Context, item: Any) -> Finding:
    if isinstance(item, Finding):
        return item
    if isinstance(item, dict):
        return ctx.finding(str(item.get("file", "")), int(item.get("line", 0)), str(item.get("message", "")),
                           str(item.get("severity", "")))
    file, line, message = item
    return ctx.finding(str(file), int(line), str(message))


def run(project: Project, routes: List[Route], emit: Callable[[Finding], None]) -> None:
    from .guard import GUARD

    ctx = Context(project, routes)
    for rule_id, fn in list(REGISTRY.items()):
        def one(rule_id: str = rule_id, fn: CheckFn = fn) -> None:
            try:
                for n, item in enumerate(fn(ctx) or (), 1):
                    try:
                        f = _finding(ctx, item)
                        _check(f)
                    except (TypeError, ValueError, OverflowError) as e:  # this one is dropped and reported, the rest stay
                        GUARD.internal_errors.append(f"<plugin>: custom rule {rule_id}: finding {n} is malformed: {str(e)[:200]}")
                        continue
                    f.rule_id = rule_id
                    f.source = "plugin"
                    emit(f)
            except SystemExit as e:  # a plugin must not end the scan with a passing exit code
                raise RuntimeError(f"the plugin called sys.exit({e.code!r})") from None
        GUARD.run("<plugin>", f"custom rule {rule_id}", one)
