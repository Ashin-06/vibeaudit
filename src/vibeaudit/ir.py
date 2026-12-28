"""Shared lightweight Python semantic IR: class/instance/annotation types, chained call resolution, and transitive effects."""
from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .files import Project, py_tree, walk

FN_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)

DB_WRITE_METHODS = frozenset({
    "add", "add_all", "bulk_create", "bulk_update", "commit", "create",
    "delete", "delete_many", "delete_one", "execute", "executemany",
    "executescript", "flush", "get_or_create", "insert", "insert_many",
    "insert_one", "merge", "replace_one", "save", "update", "update_many",
    "update_one", "update_or_create", "upsert",
})
SEC_WRITE_METHODS = re.compile(
    r"(?i)^_?(?:revoke|issue|mint|consume|redeem|enroll|approve|reject|sign|seal|"
    r"try_commit|commit|rollback|recover|damped_recover|squash|ingest|replay|"
    r"register|grant|deny|promote|set_policy|record|store|persist|append_entry|"
    r"add_stage|add_edge|add_dependency|create_pipeline|create_handoff|prepare|"
    r"acquire_lease|release_lease|renew_lease|update_epoch|bind_run)$"
)
NET_CALLS = frozenset({"get", "post", "put", "patch", "delete", "head", "request", "urlopen", "stream", "fetch"})
NET_ROOTS = frozenset({"requests", "httpx", "urllib", "urllib3", "aiohttp"})
FS_WRITE_CALLS = frozenset({
    "write_text", "write_bytes", "unlink", "remove", "rmdir", "rmtree",
    "rename", "replace", "mkdir", "makedirs", "copy", "copy2", "copyfile", "move",
})
MUTATING_FALLBACK = re.compile(
    r"(?i)^_?(?:create|write|delete|update|save|store|put|remove|revoke|commit|"
    r"sign|seal|issue|mint|consume|ingest|squash|replay|record|register|grant|"
    r"promote|recover|rollback|apply|prepare|persist|enroll|approve|set_)"
)
PURE_READ_NAMES = re.compile(
    r"(?i)^_?(?:get|list|find|search|query|fetch|read|verify|check|inspect|validate|count|load|status|health)$"
)
NON_STATE_ATTRS = frozenset({"logger", "log", "metrics", "stats", "counter", "telemetry"})


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return f"{_dotted(node.func)}()"
    return ""


def _last_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _annotation_class(node: Optional[ast.AST]) -> str:
    """Extract a concrete class name from a simple, Optional, Union, or dotted annotation."""
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        raw = node.value.strip().split("[", 1)[0].split(".", 1)[-1]
        return raw if raw.isidentifier() else ""
    if isinstance(node, ast.Subscript):
        base = _last_name(node.value)
        if base in ("Optional", "Union"):
            elts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            for el in elts:
                if not (isinstance(el, ast.Constant) and el.value is None):
                    return _annotation_class(el)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _annotation_class(node.left)
        if left and left != "None":
            return left
        return _annotation_class(node.right)
    return ""


def _attr_chain(node: ast.AST) -> List[str]:
    """Return ['self', 'runtime', 'submit_tool_call'] for a pure attribute chain, else []."""
    parts: List[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return parts
    return []


def _call_ctor_name(expr: Optional[ast.AST]) -> str:
    if isinstance(expr, ast.Call):
        return _last_name(expr.func)
    return ""


def _target_self_attr(target: ast.AST) -> str:
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
        return target.attr
    return ""


def _is_write_open(call: ast.Call) -> bool:
    if _last_name(call.func) != "open":
        return False
    mode_node: Optional[ast.AST] = call.args[1] if len(call.args) >= 2 else None
    if mode_node is None:
        mode_node = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in mode_node.value for ch in ("w", "a", "x", "+"))
    return False


def _is_net_call(call: ast.Call) -> bool:
    if _last_name(call.func) not in NET_CALLS:
        return False
    d = _dotted(call.func)
    root = d.split(".", 1)[0] if d else ""
    if root in NET_ROOTS:
        return True
    return d.endswith("urlopen")


def _is_fs_write_call(call: ast.Call) -> bool:
    name = _last_name(call.func)
    if name == "open":
        return _is_write_open(call)
    return name in FS_WRITE_CALLS


_MUTATING_SQL_RE = re.compile(r"(?i)\b(?:INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE|MERGE|UPSERT)\b")
_SELECT_SQL_RE = re.compile(r"(?i)\bSELECT\b")
_INTERPROC_DB_WRITE_METHODS = frozenset({
    "insert", "insert_many", "insert_one", "update", "update_many", "update_one",
    "update_or_create", "delete", "delete_many", "delete_one", "save", "create",
    "upsert", "persist", "bulk_create", "bulk_update", "replace_one",
})


def _sql_arg_text(call: ast.Call, fn_node: Optional[ast.AST]) -> str:
    if not call.args:
        return ""
    arg0 = call.args[0]
    parts = [ast.unparse(arg0)]
    if isinstance(arg0, ast.Name) and fn_node is not None:
        for st in ast.walk(fn_node):
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                tgts = st.targets if isinstance(st, ast.Assign) else [st.target]
                if any(isinstance(t, ast.Name) and t.id == arg0.id for t in tgts):
                    parts.append(ast.unparse(st.value))
    return " ".join(parts)


def _is_select_only_execute(call: ast.Call, fn_node: Optional[ast.AST]) -> bool:
    sql_txt = _sql_arg_text(call, fn_node)
    return bool(sql_txt and _SELECT_SQL_RE.search(sql_txt) and not _MUTATING_SQL_RE.search(sql_txt))


def _is_explicit_interproc_write(call: ast.Call, fn_node: Optional[ast.AST]) -> bool:
    name = _last_name(call.func)
    if name in _INTERPROC_DB_WRITE_METHODS:
        return True
    if name in ("execute", "executemany", "executescript"):
        sql_txt = _sql_arg_text(call, fn_node)
        return bool(sql_txt and _MUTATING_SQL_RE.search(sql_txt))
    return False


def _is_db_write_call(call: ast.Call, fn_node: Optional[ast.AST] = None) -> bool:
    name = _last_name(call.func)
    if name not in DB_WRITE_METHODS:
        return False
    if not isinstance(call.func, ast.Attribute):
        return False
    if name in ("execute", "executemany", "executescript") and _is_select_only_execute(call, fn_node):
        return False
    d = _dotted(call.func.value).lower()
    if any(tok in d for tok in ("session", "db", "conn", "cursor", "objects", "tx", "repo", "store", "collection")):
        return True
    return name in ("commit", "flush", "bulk_create", "bulk_update", "update_or_create", "get_or_create", "execute", "executemany")


def _is_self_mutation(node: ast.AST) -> bool:
    if isinstance(node, ast.Assign):
        return any(root_self_attr(t) for t in node.targets)
    if isinstance(node, ast.AugAssign):
        return root_self_attr(node.target)
    if isinstance(node, ast.Delete):
        return any(root_self_attr(t) for t in node.targets)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("append", "extend", "insert", "add", "update", "pop", "popitem", "clear", "discard", "remove", "setdefault"):
            return root_self_attr(node.func.value)
    return False


def root_self_attr(node: ast.AST) -> bool:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        if isinstance(cur, ast.Attribute) and isinstance(cur.value, ast.Name) and cur.value.id == "self":
            return cur.attr not in NON_STATE_ATTRS
        cur = cur.value
    return False


def _merge_effect(cur: str, new: str) -> str:
    rank = {"no": 0, "unknown": 1, "possible": 2, "yes": 3}
    return new if rank.get(new, 0) > rank.get(cur, 0) else cur


def _empty_effects() -> Dict[str, str]:
    return {
        "database_write": "no",
        "security_state_write": "no",
        "external_network": "no",
        "filesystem_write": "no",
    }


def _scan_direct_effects(fn_node: ast.AST) -> Tuple[Dict[str, str], List[ast.Call]]:
    eff = _empty_effects()
    calls: List[ast.Call] = []
    for n in ast.walk(fn_node):
        if isinstance(n, ast.Call):
            calls.append(n)
            cname = _last_name(n.func)
            if _is_db_write_call(n, fn_node):
                eff["database_write"] = _merge_effect(eff["database_write"], "yes")
            if SEC_WRITE_METHODS.match(cname):
                eff["security_state_write"] = _merge_effect(eff["security_state_write"], "yes")
            if _is_net_call(n):
                eff["external_network"] = _merge_effect(eff["external_network"], "yes")
            if _is_fs_write_call(n):
                eff["filesystem_write"] = _merge_effect(eff["filesystem_write"], "yes")
        if _is_self_mutation(n):
            eff["security_state_write"] = _merge_effect(eff["security_state_write"], "yes")
    return eff, calls


def _extract_param_types(fn_node: ast.AST) -> Dict[str, str]:
    out: Dict[str, str] = {}
    args = getattr(fn_node, "args", None)
    if args is None:
        return out
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        cls = _annotation_class(arg.annotation)
        if cls:
            out[arg.arg] = cls
    return out


class PyIR:
    """Project-wide Python semantic index built once per Project."""

    def __init__(self, project: Project) -> None:
        self.project = project
        self.trees: Dict[str, ast.Module] = {}
        self.defs: Dict[str, Dict[str, ast.AST]] = {}
        self.classes: Dict[Tuple[str, str], ast.ClassDef] = {}
        self.class_methods: Dict[Tuple[str, str], Dict[str, ast.AST]] = {}
        self.classes_by_name: Dict[str, List[Tuple[str, str]]] = {}
        self.func_owner: Dict[int, Tuple[str, str]] = {}
        self.imports: Dict[str, Dict[str, Tuple[str, Optional[str], int]]] = {}
        self.modules: Dict[str, str] = {}
        self.mod_candidates: Dict[str, List[str]] = {}
        self.self_attr_types: Dict[Tuple[str, str], Dict[str, str]] = {}
        self.mod_var_types: Dict[str, Dict[str, str]] = {}
        self.func_return_types: Dict[Tuple[str, str], str] = {}
        self.param_types: Dict[int, Dict[str, str]] = {}
        self._build()

    def _build(self) -> None:
        for sf in self.project.of_kind("py"):
            if sf.text is None or sf.is_test:
                continue
            try:
                tree = py_tree(sf)
            except (SyntaxError, ValueError, RecursionError):
                continue
            self.trees[sf.rel] = tree
            self._register_module(sf.rel)
            self._index_tree(sf.rel, tree)
        # Second pass: resolve factory-call assignments (`rt = build_runtime()`)
        for rel, tree in self.trees.items():
            self._resolve_module_factories(rel, tree)
            for (crel, cname), cls_node in list(self.classes.items()):
                if crel == rel:
                    self._resolve_init_types(rel, cname, cls_node)

    def _register_module(self, rel: str) -> None:
        parts = rel[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            mod_name = ".".join(parts[i:])
            if mod_name:
                self.modules.setdefault(mod_name, rel)
                cands = self.mod_candidates.setdefault(mod_name, [])
                if rel not in cands:
                    cands.append(rel)

    def _index_tree(self, rel: str, tree: ast.Module) -> None:
        defs: Dict[str, ast.AST] = {}
        imports: Dict[str, Tuple[str, Optional[str], int]] = {}
        var_types: Dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, FN_TYPES):
                defs[node.name] = node
                ret_cls = _annotation_class(node.returns)
                if ret_cls:
                    self.func_return_types[(rel, node.name)] = ret_cls
                self.param_types[id(node)] = _extract_param_types(node)
            elif isinstance(node, ast.ClassDef):
                self._index_class(rel, node)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        imports[alias.asname or alias.name] = (node.module or "", alias.name, node.level)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    key = alias.asname or alias.name.split(".", 1)[0]
                    imports[key] = (alias.name if alias.asname else alias.name.split(".", 1)[0], None, 0)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                cls = _annotation_class(node.annotation) or _call_ctor_name(node.value)
                if cls:
                    var_types[node.target.id] = cls
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                cls = _call_ctor_name(node.value)
                if cls:
                    var_types[node.targets[0].id] = cls
        for sub in walk(tree):
            if isinstance(sub, FN_TYPES) and id(sub) not in self.param_types:
                self.param_types[id(sub)] = _extract_param_types(sub)
        self.defs[rel] = defs
        self.imports[rel] = imports
        self.mod_var_types[rel] = var_types

    def _index_class(self, rel: str, cls_node: ast.ClassDef) -> None:
        key = (rel, cls_node.name)
        self.classes[key] = cls_node
        self.classes_by_name.setdefault(cls_node.name, []).append(key)
        methods: Dict[str, ast.AST] = {}
        attrs: Dict[str, str] = {}
        for item in cls_node.body:
            if isinstance(item, FN_TYPES):
                methods[item.name] = item
                self.func_owner[id(item)] = key
                self.param_types[id(item)] = _extract_param_types(item)
                ret_cls = _annotation_class(item.returns)
                if ret_cls:
                    self.func_return_types[(rel, f"{cls_node.name}.{item.name}")] = ret_cls
            elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                cls = _annotation_class(item.annotation) or _call_ctor_name(item.value)
                if cls:
                    attrs[item.target.id] = cls
        self.class_methods[key] = methods
        self.self_attr_types[key] = attrs

    def _resolve_module_factories(self, rel: str, tree: ast.Module) -> None:
        var_types = self.mod_var_types.setdefault(rel, {})
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if name in var_types or not isinstance(node.value, ast.Call):
                    continue
                ret = self._return_type_of_call(rel, node.value)
                if ret:
                    var_types[name] = ret

    def _resolve_init_types(self, rel: str, cname: str, cls_node: ast.ClassDef) -> None:
        attrs = self.self_attr_types.setdefault((rel, cname), {})
        init_fn = self.class_methods.get((rel, cname), {}).get("__init__")
        if init_fn is None:
            return
        ptypes = self.param_types.get(id(init_fn), {})
        for n in ast.walk(init_fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1:
                attr = _target_self_attr(n.targets[0])
                if not attr or attr in attrs:
                    continue
                t = self._expr_type(rel, n.value, ptypes)
                if t:
                    attrs[attr] = t
            elif isinstance(n, ast.AnnAssign):
                attr = _target_self_attr(n.target)
                if attr and attr not in attrs:
                    t = _annotation_class(n.annotation) or self._expr_type(rel, n.value, ptypes)
                    if t:
                        attrs[attr] = t

    def _expr_type(self, rel: str, expr: Optional[ast.AST], local_types: Dict[str, str]) -> str:
        if expr is None:
            return ""
        if isinstance(expr, ast.Name):
            return local_types.get(expr.id) or self.mod_var_types.get(rel, {}).get(expr.id, "")
        if isinstance(expr, ast.Call):
            return self._return_type_of_call(rel, expr)
        return ""

    def _return_type_of_call(self, rel: str, call: ast.Call) -> str:
        fname = _last_name(call.func)
        if not fname:
            return ""
        if (rel, fname) in self.classes:
            return fname
        if fname in self.func_return_types.get((rel, fname), ""):
            return self.func_return_types[(rel, fname)]
        if (rel, fname) in self.func_return_types:
            return self.func_return_types[(rel, fname)]
        imp = self.imports.get(rel, {}).get(fname)
        if imp is not None and imp[1] is not None:
            trel = self.module_file(rel, imp[0], imp[2])
            if trel:
                if (trel, imp[1]) in self.classes:
                    return imp[1]
                return self.func_return_types.get((trel, imp[1]), "")
        if fname in self.classes_by_name:
            return fname
        return ""

    def module_file(self, caller: str, module: str, level: int) -> Optional[str]:
        if level > 0:
            parts = caller.split("/")[:-1]
            if level - 1 > len(parts):
                return None
            base = parts[: len(parts) - (level - 1)]
            full = ".".join(base + ([module] if module else []))
            return self.modules.get(full)
        cands = self.mod_candidates.get(module, [])
        if len(cands) == 1:
            return cands[0]
        return self.modules.get(module)

    def resolve_class_key(self, caller: str, cls_name: str) -> Optional[Tuple[str, str]]:
        if not cls_name:
            return None
        if (caller, cls_name) in self.classes:
            return (caller, cls_name)
        imp = self.imports.get(caller, {}).get(cls_name)
        if imp is not None and imp[1] is not None:
            trel = self.module_file(caller, imp[0], imp[2])
            if trel and (trel, imp[1]) in self.classes:
                return (trel, imp[1])
        cands = self.classes_by_name.get(cls_name, [])
        if len(cands) == 1:
            return cands[0]
        return None

    def resolve_class_method(self, caller: str, cls_name: str, method: str) -> Optional[Tuple[str, ast.AST, bool]]:
        key = self.resolve_class_key(caller, cls_name)
        if key is None:
            return None
        fn = self.class_methods.get(key, {}).get(method)
        if fn is not None:
            return (key[0], fn, True)
        return None

    def resolve_receiver_type(
        self,
        caller: str,
        fn_node: Optional[ast.AST],
        parts: List[str],
        local_types: Optional[Dict[str, str]] = None,
    ) -> str:
        """Resolve type name of a receiver chain like ['self', 'runtime'] or ['ctx', 'coordinator']."""
        if not parts:
            return ""
        head = parts[0]
        cur_type = ""
        if head in ("self", "cls") and fn_node is not None:
            owner = self.func_owner.get(id(fn_node))
            cur_type = owner[1] if owner else ""
        else:
            if local_types and head in local_types:
                cur_type = local_types[head]
            elif fn_node is not None and head in self.param_types.get(id(fn_node), {}):
                cur_type = self.param_types[id(fn_node)][head]
            elif head in self.mod_var_types.get(caller, {}):
                cur_type = self.mod_var_types[caller][head]
            elif (caller, head) in self.classes:
                cur_type = head
            elif head in self.imports.get(caller, {}):
                cur_type = head
        for attr in parts[1:]:
            if not cur_type:
                return ""
            key = self.resolve_class_key(caller, cur_type)
            if key is None:
                return ""
            next_type = self.self_attr_types.get(key, {}).get(attr, "")
            if not next_type:
                return ""
            cur_type = next_type
        return cur_type

    def resolve_call(
        self,
        caller: str,
        fn_node: Optional[ast.AST],
        call: ast.Call,
        local_types: Optional[Dict[str, str]] = None,
    ) -> Optional[Tuple[str, ast.AST, bool]]:
        """Resolve direct, single-attr, or chained-attr call via PyIR."""
        if isinstance(call.func, ast.Name):
            name = call.func.id
            local_fn = self.defs.get(caller, {}).get(name)
            if local_fn is not None:
                return (caller, local_fn, False)
            imp = self.imports.get(caller, {}).get(name)
            if imp is not None and imp[1] is not None:
                trel = self.module_file(caller, imp[0], imp[2])
                if trel and imp[1] in self.defs.get(trel, {}):
                    return (trel, self.defs[trel][imp[1]], False)
            return None
        parts = _attr_chain(call.func)
        if len(parts) < 2:
            return None
        recv_parts, method = parts[:-1], parts[-1]
        cls_name = self.resolve_receiver_type(caller, fn_node, recv_parts, local_types)
        if cls_name:
            got = self.resolve_class_method(caller, cls_name, method)
            if got is not None:
                return got
        if len(recv_parts) == 1:
            imp = self.imports.get(caller, {}).get(recv_parts[0])
            if imp is not None and imp[0]:
                mod_name = imp[0] + (f".{imp[1]}" if imp[1] else "")
                trel = self.module_file(caller, mod_name, imp[2])
                if trel and method in self.defs.get(trel, {}):
                    return (trel, self.defs[trel][method], False)
        return None


def build_py_ir(project: Project) -> PyIR:
    cached = getattr(project, "_py_ir", None)
    if isinstance(cached, PyIR):
        return cached
    ir = PyIR(project)
    project._py_ir = ir  # type: ignore[attr-defined]
    return ir


def _local_var_types(ir: PyIR, rel: str, fn_node: ast.AST) -> Dict[str, str]:
    out = dict(ir.param_types.get(id(fn_node), {}))
    for n in ast.walk(fn_node):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            cls = _call_ctor_name(n.value) or ir._expr_type(rel, n.value, out)
            if cls:
                out[n.targets[0].id] = cls
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            cls = _annotation_class(n.annotation) or _call_ctor_name(n.value)
            if cls:
                out[n.target.id] = cls
    return out


def compute_route_effects(ir: PyIR, rel: str, fn_node: ast.AST, max_depth: int = 4) -> Tuple[bool, Dict[str, str]]:
    """Transitively summarize side effects of a Python route handler."""
    eff = _empty_effects()
    visited: Set[Tuple[str, int]] = set()
    frontier: List[Tuple[str, ast.AST, int]] = [(rel, fn_node, 0)]
    while frontier:
        cur_rel, cur_fn, depth = frontier.pop(0)
        key = (cur_rel, id(cur_fn))
        if key in visited:
            continue
        visited.add(key)
        local_eff, calls = _scan_direct_effects(cur_fn)
        for k, v in local_eff.items():
            eff[k] = _merge_effect(eff[k], v)
        if depth > 0 and any(_is_explicit_interproc_write(c, cur_fn) for c in calls):
            eff["interproc_db_write"] = "yes"
        if depth >= max_depth:
            continue
        ltypes = _local_var_types(ir, cur_rel, cur_fn)
        for call in calls:
            got = ir.resolve_call(cur_rel, cur_fn, call, ltypes)
            if got is not None:
                frontier.append((got[0], got[1], depth + 1))
            else:
                cname = _last_name(call.func)
                if isinstance(call.func, ast.Attribute) and MUTATING_FALLBACK.match(cname) and not PURE_READ_NAMES.match(cname):
                    eff["security_state_write"] = _merge_effect(eff["security_state_write"], "possible")
    writes_data = any(
        eff[k] == "yes" for k in ("database_write", "security_state_write", "filesystem_write")
    )
    return writes_data, eff


def get_project_call_stats(project: Any) -> Dict[str, int]:
    raw = getattr(project, "call_stats", None)
    if isinstance(raw, dict):
        return {
            "resolved": int(raw.get("resolved", 0) or 0),
            "unresolved": int(raw.get("unresolved", 0) or 0),
        }
    return {"resolved": 0, "unresolved": 0}
