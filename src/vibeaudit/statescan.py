"""State-machine, differential-guard, DAG-cycle, and recovery-snapshot analyzers (all preview).

REL030: loop collecting commit/apply/execute outcomes followed by an unconditional terminal success return.
REL031: sibling state-transition method omits validation/lease/ancestry guards enforced by primary path.
REL032: dependency graph / DAG builder with no cycle-detection logic.
REL033: recovery/rollback path leaves clean snapshot stale or emits pre-recovery alert telemetry.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Set, Tuple

from .files import Project, SourceFile, py_tree, source_segment
from .guard import GUARD

Add = Callable[..., None]
FN = (ast.FunctionDef, ast.AsyncFunctionDef)

_COMMIT_CALL_RE = re.compile(r"(?i)^_?(?:try_commit|commit|apply_tx|apply_stage|execute_stage|recover|finalize)$")
_TERMINAL_OK = frozenset({"COMMITTED", "APPROVED", "RECOVERED", "SUCCESS", "COMPLETE", "COMPLETED", "APPLIED"})
_GUARD_CALL_RE = re.compile(r"(?i)^_?(?:validate|verify|check_lease|check_ancestry|check_guard|authorize|ensure_valid|assert_valid)")
_PRIMARY_TX_RE = re.compile(r"(?i)^_?(?:commit|commit_stage|execute_stage|apply_stage|run_stage|promote)$")
_SIBLING_TX_RE = re.compile(r"(?i)^_?(?:commit_join_atomic|join_stages|atomic_join|batch_commit|bulk_commit|commit_all|fast_commit|promote_batch)$")
_EDGE_METHOD_RE = re.compile(r"(?i)^_?(?:add_edge|add_stage|add_dependency|add_node|register_stage|link_stages)$")
_EDGE_ATTR_RE = re.compile(r"(?i)^_?(?:deps|dependencies|parents|ancestors|edges|predecessors|dag|graph)$")
_CYCLE_CHECK_RE = re.compile(r"(?i)\b(?:TopologicalSorter|cycle|visiting|in_stack|is_directed_acyclic_graph|detect_cycle|check_cycle|has_cycle|toposort)\b")
_RECOVER_FN_RE = re.compile(r"(?i)^_?(?:recover|damped_recover|rollback|restore)(?:_\w+)?$")
_SNAPSHOT_ATTR_RE = re.compile(r"(?i)^_?(?:clean_snapshot|baseline_snapshot|last_good|good_snapshot|golden_snapshot)$")


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return ""


def _has_terminal_success(expr: ast.AST | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value.upper() in _TERMINAL_OK
    if isinstance(expr, ast.Attribute):
        return expr.attr.upper() in _TERMINAL_OK
    if isinstance(expr, ast.Dict):
        for k, v in zip(expr.keys, expr.values, strict=False):
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.lower() in ("status", "state", "result", "outcome"):
                if _has_terminal_success(v):
                    return True
    return False


def _loop_collects_commits(fn: ast.AST) -> Tuple[bool, Set[str]]:
    collected: Set[str] = set()
    has_commit_loop = False
    for st in ast.walk(fn):
        if not isinstance(st, (ast.For, ast.AsyncFor)):
            continue
        for node in ast.walk(ast.Module(body=st.body, type_ignores=[])):
            if isinstance(node, ast.Call) and _COMMIT_CALL_RE.match(_call_name(node)):
                has_commit_loop = True
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("append", "extend", "add"):
                if isinstance(node.func.value, ast.Name):
                    collected.add(node.func.value.id)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if any(isinstance(c, ast.Call) and _COMMIT_CALL_RE.match(_call_name(c)) for c in ast.walk(node.value)):
                    collected.add(node.targets[0].id)
    return has_commit_loop, collected


def _checks_outcomes(fn: ast.AST, collected: Set[str]) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("all", "any"):
            src = ast.unparse(node)
            if any(c in src for c in collected) or "committed" in src.lower() or "outcome" in src.lower() or "ok" in src.lower():
                return True
        if isinstance(node, ast.If):
            test_src = ast.unparse(node.test)
            if any(re.search(rf"\b{re.escape(c)}\b", test_src) for c in collected):
                if re.search(r"(?i)\b(?:not|fail|error|abort|false|committed|ok|status|success)\b", test_src):
                    return True
    return False


def _check_unverified_terminal_return(sf: SourceFile, fn: ast.AST, add: Add) -> None:
    if not isinstance(fn, FN):
        return
    has_loop, collected = _loop_collects_commits(fn)
    if not has_loop or not collected:
        return
    if _checks_outcomes(fn, collected):
        return
    for st in fn.body:
        if isinstance(st, ast.Return) and _has_terminal_success(st.value):
            add(sf, st.lineno, "REL030",
                f"`{fn.name}` collects commit/execution outcomes in a loop and unconditionally returns a terminal "
                "success state without verifying every participant succeeded.")
            return


def _method_guards(fn: ast.AST) -> Set[str]:
    guards: Set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            name = _call_name(n)
            if _GUARD_CALL_RE.match(name):
                guards.add(name.lower())
    return guards


def _method_mutated_attrs(fn: ast.AST) -> Set[str]:
    attrs: Set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute) and isinstance(t.value.value, ast.Name) and t.value.value.id == "self":
                    attrs.add(t.value.attr)
                elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                    attrs.add(t.attr)
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr in ("update", "append", "add", "setdefault") and isinstance(n.func.value, ast.Attribute):
                if isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == "self":
                    attrs.add(n.func.value.attr)
    return attrs


def _check_differential_guards(sf: SourceFile, cls_node: ast.ClassDef, add: Add) -> None:
    methods = [m for m in cls_node.body if isinstance(m, FN)]
    primaries = [m for m in methods if _PRIMARY_TX_RE.match(m.name)]
    siblings = [m for m in methods if _SIBLING_TX_RE.match(m.name)]
    if not primaries or not siblings:
        return
    for sib in siblings:
        sib_guards = _method_guards(sib)
        sib_calls = {_call_name(n) for n in ast.walk(sib) if isinstance(n, ast.Call)}
        sib_attrs = _method_mutated_attrs(sib)
        for pri in primaries:
            if pri.name in sib_calls:
                continue  # delegates to the guarded primary method
            pri_guards = _method_guards(pri)
            if not pri_guards:
                continue
            pri_attrs = _method_mutated_attrs(pri)
            if pri_attrs and sib_attrs and not (pri_attrs & sib_attrs):
                continue
            missing = sorted(pri_guards - sib_guards)
            if missing:
                add(sf, sib.lineno, "REL031",
                    f"`{cls_node.name}.{sib.name}` mutates the same state as `{pri.name}` without calling "
                    f"guard(s): {', '.join(missing[:3])} (differential transition validation bypass).")
                break


def _check_dag_cycle_validation(sf: SourceFile, cls_node: ast.ClassDef, add: Add) -> None:
    cls_src = source_segment(sf.text or "", cls_node) or ""
    if _CYCLE_CHECK_RE.search(sf.text or ""):
        return
    has_edge_attr = False
    for n in ast.walk(cls_node):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            t = n.targets[0] if isinstance(n, ast.Assign) and len(n.targets) == 1 else (n.target if isinstance(n, ast.AnnAssign) else None)
            if isinstance(t, ast.Attribute) and _EDGE_ATTR_RE.match(t.attr):
                has_edge_attr = True
                break
    if not has_edge_attr:
        return
    for m in cls_node.body:
        if isinstance(m, FN) and _EDGE_METHOD_RE.match(m.name):
            if not _CYCLE_CHECK_RE.search(cls_src):
                add(sf, m.lineno, "REL032",
                    f"`{cls_node.name}.{m.name}` records dependency edges without cycle detection: "
                    "cyclic ancestry can bypass DAG execution invariants or loop indefinitely.")
                return


def _check_stale_snapshot(sf: SourceFile, cls_node: ast.ClassDef, m: ast.FunctionDef | ast.AsyncFunctionDef, snap_attrs: Set[str], add: Add) -> bool:
    if not snap_attrs:
        return False
    written_snaps: Set[str] = set()
    for n in ast.walk(m):
        if not isinstance(n, ast.Assign):
            continue
        for t in n.targets:
            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" and t.attr in snap_attrs:
                written_snaps.add(t.attr)
    if not written_snaps:
        add(sf, m.lineno, "REL033",
            f"`{cls_node.name}.{m.name}` performs recovery without updating `{sorted(snap_attrs)[0]}`: "
            "subsequent rollbacks can restore a stale snapshot.")
        return True
    return False


def _check_pre_recovery_alert(sf: SourceFile, cls_node: ast.ClassDef, m: ast.FunctionDef | ast.AsyncFunctionDef, add: Add) -> bool:
    pre_alert = ""
    for idx, st in enumerate(m.body):
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            if "alert" in st.targets[0].id.lower():
                pre_alert = st.targets[0].id
        elif pre_alert and isinstance(st, ast.Return) and st.value is not None:
            ret_src = ast.unparse(st.value)
            if not re.search(rf"\b{re.escape(pre_alert)}\b", ret_src):
                continue
            prev_src = "\n".join(ast.unparse(x) for x in m.body[max(0, idx - 1):idx])
            if re.search(rf"\b{re.escape(pre_alert)}\s*=", prev_src):
                continue
            assigned_count = sum(
                1 for x in ast.walk(m)
                if isinstance(x, ast.Assign) and any(isinstance(t, ast.Name) and t.id == pre_alert for t in x.targets)
            )
            if assigned_count == 1:
                add(sf, st.lineno, "REL033",
                    f"`{cls_node.name}.{m.name}` returns pre-recovery `{pre_alert}` without updating it "
                    "to reflect the final recovery outcome.")
                return True
    return False


def _check_recovery_snapshot_and_telemetry(sf: SourceFile, cls_node: ast.ClassDef, add: Add) -> None:
    snap_attrs = {
        n.attr for n in ast.walk(cls_node)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self" and _SNAPSHOT_ATTR_RE.match(n.attr)
    }
    for m in cls_node.body:
        if not (isinstance(m, FN) and _RECOVER_FN_RE.match(m.name)):
            continue
        if _check_stale_snapshot(sf, cls_node, m, snap_attrs, add):
            return
        if _check_pre_recovery_alert(sf, cls_node, m, add):
            return


_STATE_HINT_RE = re.compile(
    r"(?i)(?:try_commit|commit|apply_tx|apply_stage|execute_stage|recover|finalize"
    r"|add_edge|add_stage|add_dependency|add_node|register_stage|link_stages"
    r"|rollback|restore|validate|verify|check_lease|check_ancestry|check_guard|authorize|ensure_valid|assert_valid)"
)


def _scan_file(sf: SourceFile, add: Add) -> None:
    if not _STATE_HINT_RE.search(sf.text or ""):
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if isinstance(node, FN):
            _check_unverified_terminal_return(sf, node, add)
        elif isinstance(node, ast.ClassDef):
            _check_differential_guards(sf, node, add)
            _check_dag_cycle_validation(sf, node, add)
            _check_recovery_snapshot_and_telemetry(sf, node, add)


def run(project: Project, add: Add) -> None:
    for sf in project.of_kind("py"):
        if sf.text is None or sf.is_test or sf.is_example:
            continue
        GUARD.run(sf.rel, "state machine checks", _scan_file, sf, add)
