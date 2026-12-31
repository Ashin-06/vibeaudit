"""Concurrency, TOCTOU, and immutable-ledger overwrite checks (all preview).

TRUST008: check-then-mutate race on shared security/budget state (tokens, spend, balance, leases, nonces)
          across an await boundary without asyncio.Lock, or without threading.Lock / atomic DB ops.
DATA028:  silent overwrite of an immutable ledger/factor/chunk record without duplicate-key rejection.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Set

from .files import Project, SourceFile, py_tree
from .guard import GUARD

Add = Callable[..., None]
FN = (ast.FunctionDef, ast.AsyncFunctionDef)

_RACE_STATE_RE = re.compile(
    r"(?i)^_?(?:tokens|finality_tokens|consumed|used_tokens|used_nonces|nonces|spend|spent|budget|balance|quota|credits|leases|lease_epoch|epoch|revoked)$"
)
_LOCK_RE = re.compile(r"(?i)(?:lock|mutex|select_for_update|BEGIN\s+IMMEDIATE|atomic_update|cas\b)")
_IMMUTABLE_STORE_RE = re.compile(
    r"(?i)^_?(?:factors|ledger|chunks|entries|records|proofs|receipts|evidence|commits)$"
)
_IMMUTABLE_KEY_RE = re.compile(
    r"(?i)^(?:\w*_)?(?:chunk_id|source_id|factor_id|ledger_id|entry_id|tx_id|record_id|proof_id)$"
)


def _self_attr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return node.attr
    return ""


def _read_race_attrs(node: ast.AST) -> Set[str]:
    attrs: Set[str] = set()
    for n in ast.walk(node):
        name = _self_attr_name(n)
        if name and _RACE_STATE_RE.match(name):
            attrs.add(name)
    return attrs


def _mutated_race_attrs(stmts: list) -> Set[str]:
    attrs: Set[str] = set()
    for st in stmts:
        for n in ast.walk(st):
            if isinstance(n, ast.AugAssign):
                name = _self_attr_name(n.target)
                if name and _RACE_STATE_RE.match(name):
                    attrs.add(name)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    base = t.value if isinstance(t, ast.Subscript) else t
                    name = _self_attr_name(base)
                    if name and _RACE_STATE_RE.match(name):
                        attrs.add(name)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                if n.func.attr in ("add", "pop", "append", "update", "discard", "remove", "setdefault"):
                    name = _self_attr_name(n.func.value)
                    if name and _RACE_STATE_RE.match(name):
                        attrs.add(name)
    return attrs


def _uses_lock(fn: ast.AST) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, (ast.With, ast.AsyncWith)):
            src = ast.unparse(n.items[0].context_expr) if n.items else ""
            if _LOCK_RE.search(src):
                return True
    return bool(_LOCK_RE.search(ast.unparse(fn)))


def _check_async_toctou(sf: SourceFile, fn: ast.AsyncFunctionDef, add: Add) -> None:
    if _uses_lock(fn):
        return
    body = fn.body
    for i, st in enumerate(body):
        if not isinstance(st, ast.If):
            continue
        checked = _read_race_attrs(st.test)
        if not checked:
            continue
        tail = list(st.body) + list(body[i + 1:])
        has_await = any(isinstance(n, ast.Await) for s in tail for n in ast.walk(s))
        if not has_await:
            continue
        mutated = _mutated_race_attrs(tail)
        overlap = sorted(checked & mutated)
        if overlap:
            add(sf, st.lineno, "TRUST008",
                f"`{fn.name}` checks `self.{overlap[0]}` before an `await` and mutates it afterward without holding "
                "an `asyncio.Lock`: concurrent requests can pass the check together (TOCTOU race).")
            return


def _check_sync_toctou(sf: SourceFile, fn: ast.FunctionDef, add: Add) -> None:
    if fn.name == "__init__" or _uses_lock(fn):
        return
    body = fn.body
    for i, st in enumerate(body):
        if not isinstance(st, ast.If):
            continue
        checked = _read_race_attrs(st.test)
        if not checked:
            continue
        mutated = _mutated_race_attrs(body[i + 1:]) | _mutated_race_attrs(st.body)
        overlap = sorted(checked & mutated)
        if overlap and re.search(r"(?i)(?:token|consume|redeem|spend|budget|credit|balance|quota|nonce|lease)", fn.name):
            add(sf, st.lineno, "TRUST008",
                f"`{fn.name}` performs check-then-mutate on shared `self.{overlap[0]}` without a lock or atomic update: "
                "concurrent workers or threads can double-consume tokens or exceed spend limits.")
            return


def _has_dup_guard(fn: ast.AST, store_attr: str, key_name: str) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            tsrc = ast.unparse(n.test)
            if key_name in tsrc and store_attr in tsrc and (" in " in tsrc or "not in" in tsrc):
                return True
            if "exists" in tsrc.lower() or "duplicate" in tsrc.lower():
                return True
    return False


def _check_ledger_overwrite(sf: SourceFile, fn: ast.AST, add: Add) -> None:
    if getattr(fn, "name", "") == "__init__":
        return
    for n in ast.walk(fn):
        if not isinstance(n, ast.Assign):
            continue
        for t in n.targets:
            if not isinstance(t, ast.Subscript):
                continue
            store_attr = _self_attr_name(t.value)
            if not store_attr or not _IMMUTABLE_STORE_RE.match(store_attr):
                continue
            if not isinstance(t.slice, ast.Name):
                continue
            key_name = t.slice.id
            if not _IMMUTABLE_KEY_RE.match(key_name):
                continue
            if not _has_dup_guard(fn, store_attr, key_name):
                add(sf, n.lineno, "DATA028",
                    f"`{getattr(fn, 'name', '')}` assigns `self.{store_attr}[{key_name}]` without checking whether "
                    f"`{key_name}` already exists: duplicate IDs silently overwrite prior ledger/factor records.")
                return


_RACE_HINT_RE = re.compile(
    r"(?i)self\.\s*_?(?:tokens|finality_tokens|consumed|used_tokens|used_nonces|nonces|spend|spent|budget|balance|quota|credits|leases|lease_epoch|epoch|revoked"
    r"|factors|ledger|chunks|entries|records|proofs|receipts|evidence|commits)\b"
)


def _scan_file(sf: SourceFile, add: Add) -> None:
    if not _RACE_HINT_RE.search(sf.text or ""):
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            _check_async_toctou(sf, node, add)
            _check_ledger_overwrite(sf, node, add)
        elif isinstance(node, ast.FunctionDef):
            _check_sync_toctou(sf, node, add)
            _check_ledger_overwrite(sf, node, add)


def run(project: Project, add: Add) -> None:
    for sf in project.of_kind("py"):
        if sf.text is None or sf.is_test or sf.is_example:
            continue
        GUARD.run(sf.rel, "concurrency and ledger checks", _scan_file, sf, add)
