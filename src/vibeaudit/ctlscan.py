"""Security controls that only look real, and security tests that only look like tests (all preview).

CTL001: a security check that always passes (`return True`, or an empty body in a check that should raise).
CTL002: a sanitizer or validator that returns its input unchanged.
CTL003: an authorization flag hard-coded to true, or an auth bypass switch turned on.
CTL004: a security check that can never run (after an unconditional return or raise, or under `if False`).
CTL005: auth middleware or a guard that is defined but never used anywhere.
TQ001: a test file that mocks authorization to always pass and never tests a denied caller.
TQ002: an auth or permission test file with no negative case.
TQ003: a security test that asserts only the status code.
TQ004: a denied-write test that never checks the data was left unchanged.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Iterator, List, Optional, Tuple

from .agentmap import _close
from .files import Project, SourceFile, py_tree, source_segment, walk
from .guard import GUARD

Add = Callable[..., None]

SEC_WORD = r"(?:auth|perm|access|admin|role|owner|allow|token|signature|csrf|tenant|login|credential|scope|acl|policy|grant)"
CHECK_NAME = re.compile(r"(?i)^_*(?:is|has|can|check|verify|validate|require|ensure|authori[sz]e|authenticate|assert)_?\w*%s\w*$"
                        r"|^_*(?:authori[sz]e|authenticate)\w*$" % SEC_WORD)
RAISE_STYLE = re.compile(r"(?i)^_*(?:check|verify|validate|require|ensure|authori[sz]e|authenticate|assert)")
SANITIZER = re.compile(r"(?i)^_*(?:sanitize|sanitise|escape|clean|purify|strip_?tags|filter_?input|validate_?input|scrub)\w*$")
FLAG = re.compile(r"(?i)^(?:is_?admin|is_?authori[sz]ed|authori[sz]ed|is_?authenticated|authenticated|has_?access"
                  r"|has_?permission|access_?granted|is_?allowed|allowed|skip_?auth\w*|bypass_?auth\w*|disable_?auth\w*"
                  r"|auth_?disabled|no_?auth)$")
ALWAYS_FLAG = re.compile(r"(?i)^(?:skip_?auth\w*|bypass_?auth\w*|disable_?auth\w*|auth_?disabled|no_?auth)$")
GUARD_NAME = re.compile(r"(?i)^(?:\w*(?:auth|login|jwt|token|permission|admin|role|session)\w*(?:middleware|required|guard)"
                        r"|require_?(?:auth|login|user|admin|role|permission|session)\w*"
                        r"|(?:ensure|is)_?(?:authenticated|logged_?in|admin)\w*|\w*Auth\w*Middleware)$")
SKIP_DECORATORS = {"abstractmethod", "overload", "property", "abc.abstractmethod", "typing.overload"}

JS_FUNC = re.compile(r"(?m)^[ \t]*(?:export\s+)?(?:async\s+)?function\s+([\w$]+)\s*\(([^()]*)\)\s*(?::[^{\n]{0,80})?\{"
                     r"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]{0,80})?=\s*(?:async\s*)?"
                     r"\(([^()]*)\)\s*(?::[^=\n]{0,80})?=>\s*")
JS_FLAG = re.compile(r"(?m)^[ \t]*(?:const|let|var)\s+([\w$]+)\s*=\s*true\s*;?[ \t]*$")
JS_IF_FALSE = re.compile(r"\bif\s*\(\s*(?:false|0)\s*\)\s*\{")

# ---------------------------------------------------------------- test quality
NEGATIVE = re.compile(r"(?i)\b40[13]\b|unauthori[sz]ed|forbidden|permission_?denied|access_?denied|not_?authori[sz]ed"
                      r"|pytest\.raises|assertRaises|toThrow|\.rejects\b|is\s+False|==\s*False|toBe\(\s*false\s*\)|toBeFalsy"
                      r"|assertFalse|status\.HTTP_40[13]")
SEC_TEST_FILE = re.compile(r"(?i)(?:^|[/_.-])(?:auth\w*|permissions?|authz|access|rbac|acl|login|security|tenant\w*"
                           r"|ownership|owner)(?:[/_.-]|$)")
SEC_TEST_NAME = re.compile(r"(?i)auth|permission|forbid|denied|deny|unauthori|admin|owner|tenant|access|login|csrf"
                           r"|rate_?limit|other_?user|not_?owner|cannot|can_?not")
AUTH_MOCK = re.compile(
    r"""(?i)(?:\bpatch(?:\.object)?\s*\(|mocker\.patch(?:\.object)?\s*\(|monkeypatch\.setattr\s*\()[^\n]{0,200}"""
    r"""(?:auth|permission|login_required|current_user|verify_token|is_admin|has_perm|authorize)[^\n]{0,200}"""
    r"""(?:return_value\s*=\s*True|lambda[^:\n]{0,40}:\s*True)"""
    r"""|dependency_overrides\s*\[\s*[\w.]*(?:auth|user|token|permission|admin|verify)\w*\s*\]\s*="""
    r"""|\b(?:jest|vi)\s*\.\s*mock\s*\(\s*['"][^'"]*(?:auth|permission|session|guard)[^'"]*['"]""")
STATUS = re.compile(r"(?i)status(?:_code)?\b|toHaveStatus|\.ok\b")
MUTATING = re.compile(r"\.\s*(?:post|put|patch|delete)\s*\(")
DENIED = re.compile(r"\b40[134]\b|HTTP_40[134]|Unauthori[sz]ed|Forbidden|NotFound")
JS_TEST = re.compile(r"""\b(?:it|test)\s*\(\s*(['"`])(.{1,200}?)\1\s*,""")


def run(project: Project, add: Add) -> None:
    code = [f for f in project.files if f.kind in ("py", "js") and f.text]
    prod = [f for f in code if not f.is_test]
    corpus = "\n".join(f.text or "" for f in prod)
    for sf in prod:
        if sf.kind == "py":
            GUARD.run(sf.rel, "hallucinated controls", _py_controls, sf, corpus, add)
        else:
            GUARD.run(sf.rel, "hallucinated controls", _js_controls, sf, corpus, add)
    for sf in code:
        if sf.is_test:
            GUARD.run(sf.rel, "security test quality", _test_quality, sf, add)


def _only_once(corpus: str, name: str) -> bool:
    return len(re.findall(r"(?<![\w$.])%s(?![\w$])" % re.escape(name), corpus)) <= 1


# ---------------------------------------------------------------- Python controls
def _body(fn: ast.AST) -> List[ast.stmt]:
    body = list(getattr(fn, "body", []))
    first = body[0] if body else None
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        body = body[1:]
    return body


def _deco_names(fn: ast.AST) -> List[str]:
    return [ast.unparse(d).split("(")[0] for d in getattr(fn, "decorator_list", [])]


def _is_true(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _calls_check(node: ast.AST) -> Optional[ast.Call]:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
            if CHECK_NAME.match(name) or SANITIZER.match(name):
                return n
    return None


_FALLBACK_FN_RE = re.compile(
    r"(?i)(?:auth|verify|check|execute|dispatch|commit|tool|invoke|validate|authorize|mcp|submit)"
)
_FALLBACK_GUARD_RE = re.compile(r"(?i)(?:executor|backend|runtime|client|handler|tool|server|verifier|registry)")
_SECURITY_ATTR_RE = re.compile(
    r"(?i)^_?(?:result_pool|trust_pool|partitioned_pool|policy_guard|revocation_store|revoked|denylist|allowlist|verifier|rate_limiter|trust_partitioned_pool|acl|guard)$"
)
_SECURITY_CLS_RE = re.compile(r"(?i)(?:Trust|Policy|Security|Auth|Partitioned|Revocation|Guard|Verifier)\w*(?:Pool|Guard|Verifier|Policy|Store|Checker)?$")
_EXEC_METHOD_RE = re.compile(
    r"(?i)^_?(?:submit_tool_call|execute_tool|run_tool|call_tool|commit|try_commit|dispatch|invoke|process_request|handle_request|execute)$"
)


def _is_fabricated_success(val: Optional[ast.AST]) -> bool:
    if isinstance(val, ast.Constant) and val.value is True:
        return True
    if isinstance(val, ast.Dict):
        for k, v in zip(val.keys, val.values, strict=False):
            if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
                continue
            lk = k.value.lower()
            if lk in ("ok", "success", "allowed", "executed", "verified") and isinstance(v, ast.Constant) and v.value is True:
                return True
            if lk == "status" and isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.lower() in ("ok", "success", "committed", "allowed", "executed"):
                return True
    return False


def _stmts_execute_or_raise(stmts: List[ast.stmt]) -> bool:
    for s in stmts:
        for n in ast.walk(s):
            if isinstance(n, ast.Raise):
                return True
            if isinstance(n, ast.Call):
                cname = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
                if re.search(r"(?i)^(?:execute|invoke|dispatch|run_tool|call_tool|verify|fallback_exec)", cname):
                    return True
    return False


def _check_fail_open_fallback(sf: SourceFile, fn: ast.AST, add: Add) -> None:
    if not _FALLBACK_FN_RE.search(getattr(fn, "name", "")):
        return
    for n in ast.walk(fn):
        if isinstance(n, ast.ExceptHandler):
            if _stmts_execute_or_raise(n.body):
                continue
            for st in ast.walk(ast.Module(body=n.body, type_ignores=[])):
                if isinstance(st, ast.Return) and _is_fabricated_success(st.value):
                    add(sf, st.lineno, "CTL006",
                        f"`{getattr(fn, 'name', '')}` catches an exception and returns a success indicator without raising or executing a fallback.")
                    return
        elif isinstance(n, ast.If) and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not):
            cond = ast.unparse(n.test.operand)
            if _FALLBACK_GUARD_RE.search(cond) and not _stmts_execute_or_raise(n.body):
                for st in ast.walk(ast.Module(body=n.body, type_ignores=[])):
                    if isinstance(st, ast.Return) and _is_fabricated_success(st.value):
                        add(sf, st.lineno, "CTL006",
                            f"`{getattr(fn, 'name', '')}` returns fabricated success when `{cond}` is missing (fail-open fallback).")
                        return


def _collect_security_attrs(init_fn: ast.AST) -> List[Tuple[str, int]]:
    sec_attrs: List[Tuple[str, int]] = []
    for n in ast.walk(init_fn):
        if not (isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Attribute)):
            continue
        t = n.targets[0]
        if not (isinstance(t.value, ast.Name) and t.value.id == "self"):
            continue
        ctor = ""
        if isinstance(n.value, ast.Call):
            if isinstance(n.value.func, ast.Name):
                ctor = n.value.func.id
            elif isinstance(n.value.func, ast.Attribute):
                ctor = n.value.func.attr
        if _SECURITY_ATTR_RE.match(t.attr) or (ctor and _SECURITY_CLS_RE.search(ctor)):
            sec_attrs.append((t.attr, n.lineno))
    return sec_attrs


def _attr_used_in_methods(attr: str, methods: List[ast.FunctionDef | ast.AsyncFunctionDef]) -> bool:
    for m in methods:
        for n in ast.walk(m):
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self" and n.attr == attr:
                return True
    return False


def _check_unused_security_control(sf: SourceFile, cls_node: ast.ClassDef, add: Add) -> None:
    init_fn = next((m for m in cls_node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name == "__init__"), None)
    if init_fn is None:
        return
    exec_methods = [m for m in cls_node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and _EXEC_METHOD_RE.match(m.name)]
    if not exec_methods:
        return
    for attr, lineno in _collect_security_attrs(init_fn):
        if not _attr_used_in_methods(attr, exec_methods):
            add(sf, lineno, "CTL007",
                f"`self.{attr}` is initialized in `{cls_node.name}.__init__` but never consulted in privileged execution method(s): "
                "the security control is declared but bypassed.")


_FLAG_HINT_RE = re.compile(
    r"(?i)\b(?:is_?admin|is_?authori[sz]ed|authori[sz]ed|is_?authenticated|authenticated|has_?access"
    r"|has_?permission|access_?granted|is_?allowed|allowed|skip_?auth\w*|bypass_?auth\w*|disable_?auth\w*"
    r"|auth_?disabled|no_?auth)\b"
)
_CTL_HINT_RE = re.compile(
    r"(?i)(?:is|has|can|check|verify|validate|require|ensure|authori[sz]e|authenticate|assert"
    r"|sanitize|sanitise|escape|clean|purify|strip_?tags|filter_?input|scrub"
    r"|middleware|required|guard|fallback|execute|dispatch|commit|tool|invoke|mcp|submit"
    r"|admin|access|permission|allowed|skip_?auth|bypass_?auth|disable_?auth|auth_?disabled|no_?auth)"
)


def _py_controls(sf: SourceFile, corpus: str, add: Add) -> None:
    text = sf.text or ""
    if not _CTL_HINT_RE.search(text):
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    has_flags = bool(_FLAG_HINT_RE.search(text))
    has_class = "class " in text
    has_if_const = "if False" in text or "if 0" in text or "if None" in text
    nodes = list(walk(tree))
    parents = {c: p for p in nodes for c in ast.iter_child_nodes(p)} if has_class or "middleware" in text.lower() or "guard" in text.lower() or "require" in text.lower() or "ensure" in text.lower() or "is_" in text.lower() else {}
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _py_function(sf, node, parents.get(node), corpus, add)
            _check_fail_open_fallback(sf, node, add)
        elif has_class and isinstance(node, ast.ClassDef):
            _check_unused_security_control(sf, node, add)
        elif has_if_const and isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and not node.test.value:
            call = _calls_check(ast.Module(body=node.body, type_ignores=[]))
            if call is not None:
                add(sf, call.lineno, "CTL004", f"`{ast.unparse(call.func)}(...)` sits under `if {node.test.value!r}:` and never runs.")
        if has_flags and isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            _py_flags(sf, node, add)


def _skip_py_class(parent: Optional[ast.AST]) -> bool:
    if not isinstance(parent, ast.ClassDef):
        return False
    from .pyscan import _ALLOW_ALL_CLASS

    if _ALLOW_ALL_CLASS.match(parent.name):
        return True
    return any(ast.unparse(b).split("[")[0] in ("Protocol", "ABC", "typing.Protocol") for b in parent.bases)


def _py_function(sf: SourceFile, fn, parent: Optional[ast.AST], corpus: str, add: Add) -> None:
    body = _body(fn)
    decos = set(_deco_names(fn))
    if decos & SKIP_DECORATORS or _skip_py_class(parent):
        return
    params = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
    raises = any(isinstance(n, ast.Raise) for n in ast.walk(fn))
    if CHECK_NAME.match(fn.name) and params and not raises:
        returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
        empty = all(isinstance(s, ast.Pass) or isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) for s in body)
        if returns and all(_is_true(r.value) for r in returns) and len(body) == 1:
            add(sf, fn.lineno, "CTL001", f"`{fn.name}` always returns True: every caller is allowed.")
        elif empty and RAISE_STYLE.match(fn.name):
            add(sf, fn.lineno, "CTL001", f"`{fn.name}` has an empty body: it never rejects a caller.")
    if SANITIZER.match(fn.name) and params and len(body) == 1 and isinstance(body[0], ast.Return) \
            and isinstance(body[0].value, ast.Name) and body[0].value.id == params[0]:
        add(sf, fn.lineno, "CTL002", f"`{fn.name}` returns `{params[0]}` unchanged: it sanitizes nothing.")
    for stmts in _blocks(fn):
        for i, s in enumerate(stmts[:-1]):
            if isinstance(s, (ast.Return, ast.Raise)):
                call = _calls_check(ast.Module(body=stmts[i + 1:], type_ignores=[]))
                if call is not None:
                    add(sf, call.lineno, "CTL004", f"`{ast.unparse(call.func)}(...)` comes after an unconditional "
                                                   f"`{'return' if isinstance(s, ast.Return) else 'raise'}` and never runs.")
                break
    if GUARD_NAME.match(fn.name) and isinstance(parent, ast.Module) and not fn.name.startswith("_") \
            and _only_once(corpus, fn.name) and "__all__" not in (sf.text or ""):
        add(sf, fn.lineno, "CTL005", f"`{fn.name}` is defined but never used: no route or app is protected by it.")


def _blocks(fn: ast.AST) -> Iterator[List[ast.stmt]]:
    for n in ast.walk(fn):
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(n, field, None)
            if isinstance(stmts, list) and stmts and isinstance(stmts[0], ast.stmt):
                if n is not fn and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                yield stmts


def _py_flags(sf: SourceFile, scope: ast.AST, add: Add) -> None:
    assigned: dict = {}
    own = list(_own(scope))
    for n in own:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                if isinstance(t, ast.Name) and FLAG.match(t.id):
                    assigned.setdefault(t.id, []).append(n)
    for name, nodes in assigned.items():
        if len(nodes) != 1 or not isinstance(nodes[0], (ast.Assign, ast.AnnAssign)) or not _is_true(nodes[0].value):
            continue
        used = any(isinstance(n, ast.If) and any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(n.test))
                   for n in own)
        if used or ALWAYS_FLAG.match(name):
            add(sf, nodes[0].lineno, "CTL003", f"`{name} = True` is hard-coded and never changes, so the check it "
                                               "feeds always passes.")


def _own(scope: ast.AST) -> Iterator[ast.AST]:
    """Nodes of `scope` outside nested functions and classes."""
    for c in ast.iter_child_nodes(scope):
        if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield c
        yield from _own(c)


# ---------------------------------------------------------------- JS controls
def _js_controls(sf: SourceFile, corpus: str, add: Add) -> None:
    text = sf.text or ""
    for m in JS_FUNC.finditer(text):
        name, params = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        params_l = [p.split(":")[0].split("=")[0].strip() for p in params.split(",") if p.strip()]
        start = m.end() - 1 if m.group(1) else m.end()
        while start < len(text) and text[start] in " \t\n":
            start += 1
        if start < len(text) and text[start] == "{":
            end = _close(text, start)
            if end < 0:
                continue
            body = re.sub(r"//[^\n]*|/\*.*?\*/", "", text[start + 1:end], flags=re.S).strip()
        else:
            body = "return " + text[start:text.find("\n", start) if "\n" in text[start:] else len(text)].strip().rstrip(";,")
        stmt = body.rstrip(";").strip()
        line = sf.line_at(m.start())
        if CHECK_NAME.match(name) and params_l and stmt == "return true":
            add(sf, line, "CTL001", f"`{name}` always returns true: every caller is allowed.")
        elif params_l[-1:] == ["next"] and re.fullmatch(r"(?:return\s+)?next\s*\(\s*\)", stmt) and (
                CHECK_NAME.match(name) or GUARD_NAME.match(name)):
            add(sf, line, "CTL001", f"`{name}` only calls next(): the middleware lets every request through.")
        if SANITIZER.match(name) and params_l and stmt == f"return {params_l[0]}":
            add(sf, line, "CTL002", f"`{name}` returns `{params_l[0]}` unchanged: it sanitizes nothing.")
        if GUARD_NAME.match(name) and _only_once(corpus, name):
            add(sf, line, "CTL005", f"`{name}` is defined but never used: no route or app is protected by it.")
    for m in JS_FLAG.finditer(text):
        name = m.group(1)
        if not FLAG.match(name) or re.search(r"(?<![\w$.])%s\s*=(?!=)" % re.escape(name), text[m.end():]):
            continue
        if ALWAYS_FLAG.match(name) or re.search(r"\bif\s*\([^)]*(?<![\w$.])%s\b" % re.escape(name), text):
            add(sf, sf.line_at(m.start()), "CTL003", f"`{name} = true` is hard-coded and never changes, so the check "
                                                     "it feeds always passes.")
    for m in JS_IF_FALSE.finditer(text):
        end = _close(text, m.end() - 1)
        block = text[m.end():end] if end > 0 else ""
        call = re.search(r"\b([\w$]+)\s*\(", block)
        if call and (CHECK_NAME.match(call.group(1)) or SANITIZER.match(call.group(1))):
            add(sf, sf.line_at(m.start()), "CTL004", f"`{call.group(1)}(...)` sits under `if (false)` and never runs.")


# ---------------------------------------------------------------- test quality
def _test_quality(sf: SourceFile, add: Add) -> None:
    text = sf.text or ""
    negative = bool(NEGATIVE.search(text))
    mock = AUTH_MOCK.search(text)
    if mock and not negative:
        add(sf, sf.line_at(mock.start()), "TQ001", "Authorization is mocked to always pass and no test in this file "
                                                   "checks that a caller without access is refused.")
    tests = list(_tests(sf))
    if tests and SEC_TEST_FILE.search(sf.rel) and not negative and not mock:
        add(sf, tests[0][1], "TQ002", "This auth or permission test file has no negative case: nothing checks "
                                      "that a caller without access is refused.")
    for name, line, body, asserts, calls in tests:
        if not asserts or not all(STATUS.search(a) for a in asserts):
            continue
        if MUTATING.search(body) and any(DENIED.search(a) for a in asserts):
            if calls <= 1:
                add(sf, line, "TQ004", f"`{name}` checks that the write is refused but never reads the data back, so a "
                                       "write that happens before the 403 passes the test.")
        elif SEC_TEST_NAME.search(name):
            add(sf, line, "TQ003", f"`{name}` asserts only the status code: it does not check what the caller "
                                   "received or which data changed.")


CLIENT_CALL = re.compile(r"\.\s*(?:get|post|put|patch|delete|head|options|fetch|request|query|filter|refresh_from_db|count"
                         r"|find\w*|select)\s*\(|\bfetch\s*\(")  # not supertest request(app)


def _tests(sf: SourceFile) -> Iterator[Tuple[str, int, str, List[str], int]]:
    """(name, line, body, assertion texts, number of client calls or reads) for every test."""
    text = sf.text or ""
    if sf.kind == "py":
        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError):
            return
        for fn in walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name.startswith("test"):
                body = source_segment(text, fn) or ""
                asserts = [ast.unparse(n) for n in ast.walk(fn) if isinstance(n, ast.Assert) or isinstance(n, ast.Call)
                           and isinstance(n.func, ast.Attribute) and n.func.attr.startswith("assert")]
                yield fn.name, fn.lineno, body, asserts, len(CLIENT_CALL.findall(body))
        return
    for m in JS_TEST.finditer(text):
        brace = text.find("{", m.end())
        end = _close(text, brace) if brace >= 0 else -1
        if end < 0:
            continue
        body = text[brace:end]
        asserts = [body[a.start():body.find(")", a.end()) + 40] for a in re.finditer(r"\bexpect\s*\(|\bassert\w*\s*\(", body)]
        yield m.group(2), sf.line_at(m.start()), body, asserts, len(CLIENT_CALL.findall(body))
