"""Cryptographic protocol context-binding and authority-provenance checks (all preview).

TRUST007:
  - Incomplete HMAC/signature field binding (downstream security fields omitted from signed payload).
  - Non-constant-time HMAC digest comparison (`==` instead of `hmac.compare_digest`).
  - Shared symmetric HMAC secret conflated with sender identity/role authority.
  - Missing replay/nonce or expiry check on custom HMAC verification paths.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, List, Set

from .files import Project, SourceFile, py_tree
from .guard import GUARD

Add = Callable[..., None]
FN = (ast.FunctionDef, ast.AsyncFunctionDef)

_SEC_FIELDS = frozenset({"role", "channel", "session_id", "nonce", "metadata", "sender", "sender_id", "caller_tier", "run_id", "expires_at", "exp", "policy_epoch"})
_VERIFY_NAME_RE = re.compile(r"(?i)^_?(?:verify|validate|check)_(?:sig|signature|hmac|mac|envelope|message|token|control)")
_SIGN_NAME_RE = re.compile(r"(?i)^_?(?:sign|seal|compute_hmac|make_signature|create_mac)")
_KEY_PER_PRINCIPAL_RE = re.compile(r"(?i)(?:key_by_sender|keys\[|principal_key|sender_key|get_key\(|key_store|ed25519|rsa|ecdsa|asymmetric|public_key)")
_REPLAY_EXP_RE = re.compile(r"(?i)(?:nonce|replay|seen_nonce|expires_at|exp\b|ttl|max_age|timestamp|time\.time)")


def _has_hmac(text: str) -> bool:
    return bool(re.search(r"\bhmac\.(?:new|digest|compare_digest)\b", text))


def _dict_fields_accessed(fn: ast.AST) -> Set[str]:
    fields: Set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
            fields.add(n.slice.value.lower())
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args:
            if isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                fields.add(n.args[0].value.lower())
        elif isinstance(n, ast.Attribute) and n.attr.lower() in _SEC_FIELDS:
            fields.add(n.attr.lower())
    return fields


def _local_assigned_src(fn: ast.AST, name: str) -> str:
    parts: List[str] = []
    for st in ast.walk(fn):
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
            tgts = st.targets if isinstance(st, ast.Assign) else [st.target]
            if any(isinstance(t, ast.Name) and t.id == name for t in tgts):
                parts.append(ast.unparse(st.value).lower())
    return " ".join(parts)


def _signed_payload_fields(fn: ast.AST) -> Set[str]:
    fields: Set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("new", "digest"):
            if isinstance(n.func.value, ast.Name) and n.func.value.id == "hmac":
                msg_arg = n.args[1] if len(n.args) >= 2 else next((k.value for k in n.keywords if k.arg == "msg"), None)
                if msg_arg is not None:
                    src = ast.unparse(msg_arg).lower()
                    if isinstance(msg_arg, ast.Name):
                        src += " " + _local_assigned_src(fn, msg_arg.id)
                    for f in _SEC_FIELDS:
                        if f in src:
                            fields.add(f)
                    if "content" in src:
                        fields.add("content")
                    if "json.dumps" in src and ("message" in src or "envelope" in src or "payload" in src):
                        return set(_SEC_FIELDS) | {"content"}
    return fields


def _check_digest_eq_compare(sf: SourceFile, fn: ast.AST, add: Add) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            txt = ast.unparse(n).lower()
            if any(tok in txt for tok in ("digest", "sig", "signature", "mac", "hmac")):
                if any(tok in txt for tok in ("expected", "computed", "actual", "got", "hexdigest")):
                    add(sf, n.lineno, "TRUST007",
                        "HMAC or signature digest is compared with `==`/`!=` instead of `hmac.compare_digest()`: "
                        "use constant-time comparison to avoid timing side channels.")
                    return True
    return False


def _check_standalone_sign_binding(sf: SourceFile, sfn: ast.AST, add: Add) -> bool:
    s_fields = _signed_payload_fields(sfn)
    args = getattr(sfn, "args", None)
    if args is None or not _has_hmac(ast.unparse(sfn)):
        return False
    param_sec = {a.arg.lower() for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)} & _SEC_FIELDS
    missing_p = sorted(param_sec - s_fields)
    if param_sec and missing_p:
        add(sf, sfn.lineno, "TRUST007",  # type: ignore[attr-defined]
            f"`{getattr(sfn, 'name', '')}` accepts security field(s) {', '.join(missing_p)} that are not "
            "bound into the HMAC signed payload: an attacker can tamper with or replay them across contexts.")
        return True
    return False


def _check_binding_mismatch(sf: SourceFile, sign_fns: List[ast.AST], verify_fns: List[ast.AST], add: Add) -> None:
    if not sign_fns:
        return
    signed_fields: Set[str] = set()
    for sfn in sign_fns:
        signed_fields |= _signed_payload_fields(sfn)
        if _check_standalone_sign_binding(sf, sfn, add):
            return
    if not verify_fns or not signed_fields:
        return
    for vfn in verify_fns:
        used_sec = _dict_fields_accessed(vfn) & _SEC_FIELDS
        missing = sorted(used_sec - signed_fields)
        if missing:
            add(sf, vfn.lineno, "TRUST007",  # type: ignore[attr-defined]
                f"`{getattr(vfn, 'name', '')}` trusts security field(s) {', '.join(missing)} that are not bound "
                "into the HMAC signed payload: an attacker can tamper with or replay them across contexts.")
            return


def _check_shared_hmac_authority(sf: SourceFile, fn: ast.AST, add: Add) -> None:
    src = ast.unparse(fn)
    if not _has_hmac(src):
        return
    if _KEY_PER_PRINCIPAL_RE.search(sf.text or ""):
        return
    if _VERIFY_NAME_RE.match(getattr(fn, "name", "")):
        if not _REPLAY_EXP_RE.search(src):
            add(sf, fn.lineno, "TRUST007",  # type: ignore[attr-defined]
                f"`{getattr(fn, 'name', '')}` verifies an HMAC message without nonce/replay or expiry validation.")
            return
        if re.search(r"(?i)\b(?:sender_id|role|caller_tier|authority|is_admin|trusted)\b", src):
            add(sf, fn.lineno, "TRUST007",  # type: ignore[attr-defined]
                f"`{getattr(fn, 'name', '')}` uses a single shared HMAC secret to accept sender identity or role authority: "
                "anyone holding the shared key can forge any principal's role. Use per-principal or asymmetric keys.")


def _scan_file(sf: SourceFile, add: Add) -> None:
    text = sf.text or ""
    if not _has_hmac(text):
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    # Skip vibeaudit's own internal cache integrity code (not user-facing auth/role protocol)
    if "CACHE_FORMAT" in text and "_cache_mac_key" in text:
        return
    sign_fns: List[ast.AST] = []
    verify_fns: List[ast.AST] = []
    for node in ast.walk(tree):
        if not isinstance(node, FN):
            continue
        _check_digest_eq_compare(sf, node, add)
        if _SIGN_NAME_RE.match(node.name):
            sign_fns.append(node)
        if _VERIFY_NAME_RE.match(node.name):
            verify_fns.append(node)
            _check_shared_hmac_authority(sf, node, add)
    _check_binding_mismatch(sf, sign_fns, verify_fns, add)


def run(project: Project, add: Add) -> None:
    for sf in project.of_kind("py"):
        if sf.text is None or sf.is_test or sf.is_example:
            continue
        GUARD.run(sf.rel, "crypto protocol checks", _scan_file, sf, add)
