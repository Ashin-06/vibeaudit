"""MCP server and client checks from the MCP security best practices: MCP001-MCP006 (all preview).

MCP001 token passthrough        the client's bearer token is forwarded to a downstream API
MCP002 unverifiable server      a client config launches a server from a git ref or URL with no commit, or an untagged image
MCP003 no authorization         a remotely reachable server exposes a privileged tool with no caller authentication
MCP004 state-handle authz       a tool loads a document/session/cart by a model-supplied id with no owner binding
MCP005 SSRF via tool argument   a tool fetches a model-supplied URL with no host allowlist or private-address check
MCP006 excessive capability     one server has shell + file write + network egress, or a container mounts / or home
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .agentmap import ALLOWLISTED, NETWORK, STRING, AgentMap, Tool, _blank, _call_args, _close, _tainted_locals
from .files import Project, SourceFile
from .guard import finditer
from .store import loads_json, sha256_file, verify_confined_path

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, sev="")

PY_SERVER = re.compile(r"\bFastMCP\s*\(|\bmcp\.server\b|\bfrom[ \t]+fastmcp\b|\bimport[ \t]+fastmcp\b")
JSONRPC_MCP_SERVER = re.compile(r"""['"](?:tools/call|tools/list|resources/read|prompts/get)['"]|['"]jsonrpc['"]\s*[:=]\s*['"]2\.0['"]""")
JS_SERVER = re.compile(r"@modelcontextprotocol/sdk/server|\bnew\s+McpServer\s*\(")
REMOTE = re.compile(r"""\btransport\s*=\s*['"](?:sse|streamable-http|http)['"]|\bmcp\s*\.\s*run\s*\(\s*['"](?:sse|streamable-http|http)['"]"""
                    r"|\b(?:streamable_http_app|sse_app|http_app)\s*\(|\bStreamableHTTPServerTransport\b|\bSSEServerTransport\b")
PRIVILEGED = {"shell", "code", "file write", "database", "message", "payment"}

# MCP003: authentication on the transport serving the tools, and checks a tool makes itself before acting
FASTMCP_CALL = re.compile(r"\bFastMCP\s*\(")
SERVER_AUTH_ARG = re.compile(r"\b(?:auth|token_verifier|auth_server_provider)\s*=\s*(?!None\b)\w")
AUTH_MIDDLEWARE = re.compile(r"\brequireBearerAuth\s*\(|\bBearerAuthBackend\b|\bAuthenticationMiddleware\b|\bRequireAuthMiddleware\b"
                             r"|\b(?:app|router)\s*\.\s*(?:use|post|get|all)\s*\([^)\n]{0,80}\b\w*[Aa]uth\w*")
ROUTE_PATH = re.compile(r"""['"`](/[\w/.:-]{0,100})['"`]""")
MCP_PATH = re.compile(r"(?i)^/$|mcp|sse|messages?\b")
CHECK_LINE = re.compile(r"\b(?:if|assert|raise|throw|unless|require|ensure|verify|check)")
IDENTITY_CHECK = re.compile(r"\bget_access_token\s*\(|\bauthInfo\b|\bcurrent_user\b|\bverify_?[Tt]oken\s*\(|\brequire_?[Aa]uth\w*\s*\(")
SCOPE_CHECK = re.compile(r"\bscopes?\b|\bpermissions?\b|\broles?\b|\bis_?[Aa]dmin\b|\b(?:has|check|require|ensure)_?(?:[Pp]ermission|[Rr]ole|[Ss]cope)")
NEEDS_AUTHZ = re.compile(r"(?i)delete|remove|drop|destroy|purge|refund|transfer|pay|charge")

# MCP001: the incoming request's credential, and an outbound Authorization header
INCOMING_TOKEN = re.compile(
    r"(?i)\b(?:request|req|http_request|request_context\s*\.\s*request)\s*\.\s*headers\s*(?:\.\s*get\s*\(\s*|\[\s*)"
    r"['\"]authorization['\"]|\b(?:req|request)\s*\.\s*headers\s*\.\s*authorization\b|\bget_access_token\s*\(\s*\)\s*\.\s*token\b"
    r"|\bauthInfo\s*\??\.\s*token\b")
OUT_AUTH = re.compile(r"""(?i)\bauthorization['"]?\]?\s*[:=](?!=)\s*([^\n,}]{1,200})""")
FORWARD_ALL = re.compile(r"\bheaders\s*[:=]\s*(?:dict\s*\(\s*)?(?:request|req)\s*\.\s*headers\b(?!\s*\.)|\bheaders\s*=\s*get_http_headers\s*\(")
OUTBOUND_HTTP = re.compile(
    r"(?:" + NETWORK.pattern + r")"
    r"|\b(?:AsyncClient|ClientSession|Session|Request|http_?client|api_?client|upstream|downstream)\s*\("
    r"|\b(?:aiohttp|undici|ofetch|superagent|ky)\s*\.",
    re.I,
)
TOKEN_EXCHANGE = re.compile(r"(?i)token[_-]?exchange|on_behalf_of|exchange_token|grant-type:token-exchange")
FUNC_START = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]|\bfunction\b|=>")
NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
CALLED = re.compile(r"(?<![\w.])(\w+)\s*\(")
ASSIGN = r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+)?{}[ \t]*(?::[^=\n]{{0,40}})?=(?!=)([^\n]*)"  # .format(name regex)

# MCP004: a state handle the model passes in, and the caller's identity taken from the verified request
STATE_ID = re.compile(r"(?i)(?:document|doc|session|workflow|cart|order|thread|conversation|chat|file|project|invoice|account"
                      r"|report|ticket|note|record|user|branch|run|tx|transaction|stage|candidate|lease|job|execution|pipeline)_?id")
IDENTITY = re.compile(r"(?i)\b(?:current_user|authenticated_user|auth_user|get_access_token\s*\(|authInfo|principal|request_context"
                      r"|ctx\s*\.\s*(?:client_id|session)|(?:request|req|g)\s*\.\s*user|claims)(?!\w)")
LOG_LINE = re.compile(r"\b(?:print|console\s*\.\s*\w+|log\w*\s*\.\s*\w+|logging\s*\.\s*\w+)\s*\(")

# MCP005: a check of where the URL points
HOST_CHECK = re.compile(r"(?i)\bis_private\b|\bis_loopback\b|\bis_link_local\b|\bipaddress\b|private_?ip|\bssrf\b|allowed_?hosts"
                        r"|allowed_?domains|allow_?list|\.hostname\b[^\n]{0,40}\b(?:in|includes|has)\b")
# possessive and never starting inside a run: the old `\s*...\s*` backtracked cubically on long whitespace (CI hang)
URL_LEAD = re.compile(r"""(?<![\s\w])\(?\s*+(?:\w++\s*+=\s*+)?(?:f?['"`])?(?:\$?\{)?\s*+(\w+)""")

# MCP002 / MCP006: client configs
GIT_OR_URL = re.compile(r"(?i)^(?:git\+|github:|gitlab:|bitbucket:|https?://|git://|ssh://)")
COMMIT_PIN = re.compile(r"[@#][0-9a-f]{7,40}$")
GH_SHORTHAND = re.compile(r"^[\w.-]{1,100}/[\w.-]{1,100}(?:#[\w./-]{1,100})?$")
VALUE_FLAGS = {"-v", "--volume", "-e", "--env", "--name", "--network", "--mount", "-p", "--publish", "-w", "--workdir",
               "--user", "-u", "--entrypoint", "--env-file", "--platform", "-l", "--label"}
MOUNT_FLAG = re.compile(r"^(-v|--volume|--mount)(?:=(.*))?$")
HOST_PATH = re.compile(r"^(?:[/~$%.]|[A-Za-z]:)")
WIDE_HOST_PATH = re.compile(r"(?i)^(?:/|~/?|\$\{?HOME\}?/?|%USERPROFILE%\\?|[a-z]:[\\/]?|/(?:Users|home|root)/?)$")


def _word(name: str) -> str:
    return r"(?<![\w.])" + re.escape(name) + r"\b"


def _line_of_key(sf: SourceFile, text: str) -> int:
    return next((i for i, ln in enumerate(sf.lines, 1) if text in ln), 1)


def _parse_json_dict(text: str) -> Optional[dict]:
    try:
        data = loads_json(text)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _str_args(raw: object) -> List[str]:
    if not isinstance(raw, list):
        return []
    return [str(a) for a in raw if isinstance(a, (str, int)) and not isinstance(a, bool)]


def _sha_file(sf: SourceFile) -> Optional[str]:
    try:
        verify_confined_path(sf.root, Path(sf.rel), must_be_file=True)
        if os.path.getsize(sf.path) > 50 * 1024 * 1024:
            return None
        return sha256_file(sf.path)
    except FileNotFoundError:
        pass
    except (OSError, PermissionError, ValueError):
        return None
    if sf.text is not None:
        return hashlib.sha256(sf.text.encode("utf-8")).hexdigest()
    return None


_MCP_CONFIG_RE = re.compile(
    r"(?:^|/)(?:\.mcp\.json|mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|\.roo/mcp\.json|\.gemini/settings\.json)$"
)


def _lockfile_trust_drift(project: Project, add: Add) -> None:
    """Static trust-change check against mcp-manifest.lock.json without executing any MCP server."""
    lock_files = [sf for sf in project.files if sf.rel.rsplit("/", 1)[-1] == "mcp-manifest.lock.json" and sf.text]
    if not lock_files:
        return
    lock_sf = lock_files[0]
    data = _parse_json_dict(lock_sf.text or "")
    if data is None or not isinstance(data.get("servers"), dict):
        return
    servers = data["servers"]
    base_dir = posixpath.dirname(lock_sf.rel)

    pinned_by_cfg_name: Dict[Tuple[str, str], Dict] = {}
    pinned_by_cmd: Dict[str, Dict] = {}
    for label, entry in sorted(servers.items()):
        if not isinstance(entry, dict):
            continue
        raw_prov = entry.get("provenance")
        prov: Dict[str, object] = raw_prov if isinstance(raw_prov, dict) else {}
        raw_src = entry.get("source")
        src: Dict[str, object] = raw_src if isinstance(raw_src, dict) else {}
        raw_cmd = src.get("command")
        cmd = [str(a) for a in (raw_cmd if isinstance(raw_cmd, list) else [])]
        if cmd:
            pinned_by_cmd[" ".join(cmd)] = entry
        cfg_ref, srv_ref = src.get("config"), src.get("server")
        if isinstance(cfg_ref, str) and isinstance(srv_ref, str):
            pinned_by_cfg_name[(cfg_ref, srv_ref)] = entry
        pinned_by_cfg_name[("*", label)] = entry

        ep_sha = prov.get("entrypoint_sha256")
        if isinstance(ep_sha, str) and ep_sha and cmd:
            for a in cmd[1:]:
                if a.startswith("-"):
                    continue
                rel_a = a.replace("\\", "/").lstrip("./")
                cand_rel = posixpath.normpath(posixpath.join(base_dir, rel_a)) if base_dir else rel_a
                ep_sf = project.get(cand_rel) or project.get(rel_a)
                if ep_sf is not None and (cur_sha := _sha_file(ep_sf)) and cur_sha != ep_sha:
                    add(lock_sf, _line_of_key(lock_sf, label), "MCP008",
                        f"Pinned MCP server `{label}` entrypoint `{ep_sf.rel}` SHA-256 changed since lockfile creation: "
                        "run `vibeaudit mcp-diff` and re-pin after review.")
                    break

        raw_pkg = prov.get("package_lock")
        pkg_lock: Dict[str, object] = raw_pkg if isinstance(raw_pkg, dict) else {}
        pl_name, pl_sha = pkg_lock.get("file"), pkg_lock.get("sha256")
        if isinstance(pl_name, str) and isinstance(pl_sha, str):
            pl_sf = project.get(posixpath.join(base_dir, pl_name) if base_dir else pl_name) or project.get(pl_name)
            if pl_sf is not None and (cur_pl := _sha_file(pl_sf)) and cur_pl != pl_sha:
                add(lock_sf, _line_of_key(lock_sf, label), "MCP008",
                    f"Pinned MCP server `{label}` dependency lockfile `{pl_sf.rel}` changed since pin: "
                    "re-verify dependencies with `vibeaudit mcp-diff`.")

    for sf in project.files:
        if not sf.text or not _MCP_CONFIG_RE.search(sf.rel):
            continue
        cfg = _parse_json_dict(sf.text)
        if cfg is None:
            continue
        raw_nested = cfg.get("mcp")
        nested = raw_nested if isinstance(raw_nested, dict) else None
        srv_map = cfg.get("mcpServers") or cfg.get("servers") or (nested.get("servers") if nested is not None else None)
        if not isinstance(srv_map, dict):
            continue
        for name, scfg in srv_map.items():
            if not isinstance(scfg, dict) or not isinstance(scfg.get("command"), str) or not scfg["command"].strip():
                continue
            args = _str_args(scfg.get("args"))
            argv = [scfg["command"], *args]
            entry = (
                pinned_by_cfg_name.get((sf.rel, str(name)))
                or pinned_by_cfg_name.get(("*", str(name)))
                or pinned_by_cmd.get(" ".join(argv))
            )
            if entry is None and len(servers) == 1 and str(name) in str(next(iter(servers))):
                entry = next(iter(servers.values()))
            if entry is None:
                add(sf, _line_of_key(sf, f'"{name}"'), "MCP008",
                    f"MCP server `{name}` in `{sf.rel}` is not pinned in `{lock_sf.rel}`: pin its manifest before running.")
                continue
            e_raw_src = entry.get("source")
            e_src: Dict[str, object] = e_raw_src if isinstance(e_raw_src, dict) else {}
            e_cmd = e_src.get("command")
            pinned_cmd = [str(a) for a in (e_cmd if isinstance(e_cmd, list) else [])]
            if pinned_cmd and pinned_cmd != argv:
                add(sf, _line_of_key(sf, f'"{name}"'), "MCP008",
                    f"MCP server `{name}` command `{argv}` drifted from `{pinned_cmd}` in `{lock_sf.rel}`.")
            e_raw_prov = entry.get("provenance")
            e_prov: Dict[str, object] = e_raw_prov if isinstance(e_raw_prov, dict) else {}
            raw_env = e_prov.get("environment")
            env_info: Dict[str, object] = raw_env if isinstance(raw_env, dict) else {}
            raw_names = env_info.get("names")
            pinned_env = {str(x) for x in (raw_names if isinstance(raw_names, list) else ())}
            scfg_env = scfg.get("env")
            cur_env = {str(k) for k in scfg_env.keys()} if isinstance(scfg_env, dict) else set()
            if cur_env - pinned_env and not env_info.get("inherit"):
                extra = ", ".join(sorted(cur_env - pinned_env))
                add(sf, _line_of_key(sf, f'"{name}"'), "MCP008",
                    f"MCP server `{name}` exposes unpinned environment variable(s) ({extra}) not in `{lock_sf.rel}`.")


def _jsonrpc_mcp_checks(sf: SourceFile, add: Add) -> None:
    """MCP004 and MCP009 for custom JSON-RPC 2.0 MCP gateways (outside FastMCP)."""
    import ast

    from .files import py_tree

    if sf.kind != "py":
        return
    try:
        tree = py_tree(sf)
    except (SyntaxError, ValueError):
        return
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        _check_jsonrpc_state_ids(sf, fn, add)
        _check_mcp_fallback_success(sf, fn, add)


def _check_jsonrpc_state_ids(sf: SourceFile, fn, add: Add) -> None:
    import ast

    fn_txt = ast.unparse(fn)
    if not re.search(r"""['"]tools/call['"]|arguments""", fn_txt):
        return
    if IDENTITY.search(fn_txt):
        return
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args:
            if isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and STATE_ID.fullmatch(n.args[0].value):
                add(sf, n.lineno, "MCP004",
                    f"MCP gateway `{fn.name}` reads `{n.args[0].value}` from client arguments without checking ownership "
                    "against an authenticated principal.")
                return


def _dict_is_fake_success(node) -> bool:
    import ast

    if not isinstance(node, ast.Dict):
        return False
    for k, v in zip(node.keys, node.values, strict=False):
        if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
            continue
        lk = k.value.lower()
        if lk in ("ok", "success", "executed") and isinstance(v, ast.Constant) and v.value is True:
            return True
        if lk == "status" and isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.lower() in ("ok", "success", "completed", "executed"):
            return True
        if lk == "iserror" and isinstance(v, ast.Constant) and v.value is False:
            return True
        if lk == "result" and _dict_is_fake_success(v):
            return True
    return False


def _has_real_exec_call(stmts) -> bool:
    import ast

    for st in stmts:
        for n in ast.walk(st):
            if isinstance(n, ast.Call):
                name = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
                if re.search(r"(?i)execute|invoke|dispatch|run_tool|call_tool|fallback_exec", name):
                    return True
    return False


def _check_mcp_fallback_success(sf: SourceFile, fn, add: Add) -> None:
    import ast

    fn_txt = ast.unparse(fn)
    if not re.search(r"""(?i)tools/call|call_tool|dispatch_tool|mcp|tool_name|execute_tool""", fn_txt):
        return
    for n in ast.walk(fn):
        if isinstance(n, ast.ExceptHandler):
            if not _has_real_exec_call(n.body):
                for st in ast.walk(ast.Module(body=n.body, type_ignores=[])):
                    if isinstance(st, ast.Return) and _dict_is_fake_success(st.value):
                        add(sf, st.lineno, "MCP009",
                            f"MCP handler `{fn.name}` returns a success response inside an exception handler without executing the tool.")
                        return
        elif isinstance(n, ast.If) and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not):
            cond = ast.unparse(n.test.operand).lower()
            if any(tok in cond for tok in ("tool", "handler", "executor", "backend", "runtime", "server", "registry")):
                if not _has_real_exec_call(n.body):
                    for st in ast.walk(ast.Module(body=n.body, type_ignores=[])):
                        if isinstance(st, ast.Return) and _dict_is_fake_success(st.value):
                            add(sf, st.lineno, "MCP009",
                                f"MCP fallback branch in `{fn.name}` reports success without executing a real tool (fail-open).")
                            return


def _run_jsonrpc_servers(candidates: List[SourceFile], add: Add) -> None:
    for sf in candidates:
        if sf.kind == "py" and JSONRPC_MCP_SERVER.search(sf.text or ""):
            _jsonrpc_mcp_checks(sf, add)


def _check_mcp_server_trifecta(by_server: Dict[str, List[Tool]], rels: Dict[str, SourceFile], add: Add) -> None:
    for members in by_server.values():
        shell = next((t for t in members if {"shell", "code"} & set(t.actions)), None)
        write = next((t for t in members if "file write" in t.actions), None)
        egress = next((t for t in members if (t.egress and not t.egress.startswith("a message")) or NETWORK.search(t.body)), None)
        if shell and write and egress:
            add(rels[shell.file], shell.line, "MCP006",
                f"One MCP server exposes a shell (`{shell.name}`), file writes (`{write.name}`) and network access "
                f"(`{egress.name}`): a single injected instruction can fetch, install and run anything.")


def run(project: Project, add: Add) -> None:
    _lockfile_trust_drift(project, add)
    candidates = [sf for sf in project.files if sf.text and not sf.is_test and not sf.is_example and sf.kind in ("py", "js")]
    _run_jsonrpc_servers(candidates, add)
    servers = [sf for sf in candidates if (PY_SERVER if sf.kind == "py" else JS_SERVER).search(sf.text or "")]
    if not servers:
        return
    am = AgentMap(project).build()
    for sf in servers:
        _passthrough(am, sf, add)
    rels = {sf.rel: sf for sf in servers}
    by_server: Dict[str, List[Tool]] = {}
    transport_auth = {sf.rel: _transport_auth(sf) for sf in servers}
    for t in (t for t in am.tools if t.file in rels):
        sf = rels[t.file]
        if REMOTE.search(sf.text or ""):
            _authorization(sf, t, transport_auth[sf.rel], add)
        _state_handle(sf, t, add)
        _ssrf(am, sf, t, add)
        by_server.setdefault(t.bound or t.file, []).append(t)
    _check_mcp_server_trifecta(by_server, rels, add)


def _line(text: str, i: int) -> str:
    end = text.find("\n", i)
    return text[text.rfind("\n", 0, i) + 1:len(text) if end < 0 else end]


def _transport_auth(sf: SourceFile) -> bool:
    """Authentication that covers the transport serving the tools: FastMCP(auth=...), or middleware on the whole
    app or on the MCP route. Middleware on another route (`app.use("/admin", requireAuth)`) protects nothing here."""
    code = _blank(sf.text or "")
    if any(SERVER_AUTH_ARG.search(_call_args(code, m)) for m in finditer(FASTMCP_CALL, code)):
        return True
    for m in finditer(AUTH_MIDDLEWARE, code):
        path = ROUTE_PATH.search(_line(code, m.start()))
        # Limitation: the MCP route is recognised by its path (/, /mcp, /sse, /messages), not by tracing the handler
        if path is None or MCP_PATH.search(path.group(1)):
            return True
    return False


def _checks_before(t: Tool, check: "re.Pattern[str]") -> bool:
    """A conditional in the tool itself, before its first privileged call, that tests `check`."""
    code = _blank(t.body)
    ends = [code.find(call) for call in t.actions.values() if code.find(call) >= 0]
    before = code[:min(ends) if ends else len(code)]
    return any(check.search(ln) and CHECK_LINE.search(ln) for ln in before.splitlines())


def _authorization(sf: SourceFile, t: Tool, transport_auth: bool, add: Add) -> None:
    caps = sorted(PRIVILEGED & set(t.actions))
    if not caps:
        return
    did = ", ".join(f"{c} ({t.actions[c]})" for c in caps)
    scoped = _checks_before(t, SCOPE_CHECK)
    if not (transport_auth or scoped or _checks_before(t, IDENTITY_CHECK)):
        add(sf, t.line, "MCP003",
            f"MCP tool `{t.name}` can {did}, and this server is reachable over HTTP with no check of who the caller "
            "is or what scopes the caller has.")
    elif not scoped and ("payment" in caps or NEEDS_AUTHZ.search(t.name)):
        # a valid token says who the caller is, not that the caller may delete or pay
        add(sf, t.line, "MCP003",
            f"MCP tool `{t.name}` can {did}: the caller is authenticated, but the tool never checks the caller's "
            "scopes or role before acting.", sev="medium")


def _enclosing_callee(text: str, pos: int) -> str:
    """Return up to 80 chars up to and including the enclosing unclosed `(`, or '' if not inside a call."""
    depth, j = 0, pos - 1
    while j >= 0:
        ch = text[j]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                return text[max(0, j - 80):j + 1]
            depth -= 1
        j -= 1
    return ""


def _passthrough(am: AgentMap, sf: SourceFile, add: Add) -> None:
    text = _blank(sf.text or "")

    def exchanged(rhs: str) -> bool:
        """The value comes from a token exchange, directly or through a project helper that performs one."""
        if TOKEN_EXCHANGE.search(rhs):
            return True
        for c in CALLED.finditer(rhs):
            d = am._resolve(c.group(1), sf.rel)
            if d is not None and TOKEN_EXCHANGE.search(_blank(d[1])):
                return True
        return False

    def incoming(value: str, pos: int, depth: int = 0) -> bool:
        """`value`, at `pos`, carries the client's token: read straight from the request, or through a local whose
        last assignment in the same function before `pos` carries it."""
        if INCOMING_TOKEN.search(value):
            return True
        if depth > 4:
            return False
        scope = max((m.start() for m in FUNC_START.finditer(text, 0, pos)), default=0)
        code = STRING.sub(lambda m: " " + " ".join(re.findall(r"\{([^{}]*)\}", m.group(0))) + " ", value)
        for w in set(NAME.findall(code)):
            assigns = list(re.finditer(ASSIGN.format(re.escape(w)), text[scope:pos]))
            last: Optional["re.Match[str]"] = assigns[-1] if assigns else None
            if last is not None and not exchanged(last.group(1)) and incoming(last.group(1), scope + last.start(), depth + 1):
                return True
        return False

    func_starts = [m.start() for m in FUNC_START.finditer(text)]
    seen: Set[int] = set()
    for m in finditer(OUT_AUTH, text):
        if incoming(m.group(1), m.start()):
            seen.add(sf.line_at(m.start()))
    for m in finditer(FORWARD_ALL, text):
        callee = _enclosing_callee(text, m.start())
        if callee:
            if not OUTBOUND_HTTP.search(callee):
                continue  # internal helper/context constructor, not an outbound HTTP call
        else:
            scope = max((s for s in func_starts if s <= m.start()), default=0)
            next_scope = next((s for s in func_starts if s > m.start()), len(text))
            if not OUTBOUND_HTTP.search(text[scope:next_scope]):
                continue  # headers copied without an outbound HTTP call in scope
        seen.add(sf.line_at(m.start()))
    for line in sorted(seen):
        add(sf, line, "MCP001", "This MCP server forwards the client's own access token to another API (token "
                                "passthrough): the downstream service cannot tell who is calling, and a token issued "
                                "for this server is replayed elsewhere.")


def _enclosing_call(body: str, i: int) -> str:
    """The argument list of the call that position `i` sits in, or its line when it is in none."""
    depth, j = 0, i
    while j >= 0 and not (body[j] == "(" and depth == 0):
        if j < i:
            depth += {")": 1, "(": -1}.get(body[j], 0)
        j -= 1
    if j < 0:
        return _line(body, i)
    end = _close(body, j)
    return body[j:end + 1 if end > 0 else len(body)]


def _state_handle(sf: SourceFile, t: Tool, add: Add) -> None:
    sig_end = t.body.find(":\n") if sf.kind == "py" else t.body.find("=>")
    body = _blank(t.body[sig_end + 1 if sig_end > 0 else 0:])
    # locals that hold the verified caller (`owner = ctx.client_id`), never a tool argument
    me: List[str] = []
    for _ in range(2):
        for a in re.finditer(ASSIGN.format(r"(\w+)"), body):
            if a.group(1) not in t.params and a.group(1) not in me and \
                    (IDENTITY.search(a.group(2)) or any(re.search(_word(n), a.group(2)) for n in me)):
                me.append(a.group(1))

    def caller_bound(text: str) -> bool:
        for p in t.params:
            text = re.sub(_word(p), "_", text)
        return bool(IDENTITY.search(text)) or any(re.search(_word(n), text) for n in me)

    for p in t.params:
        if not STATE_ID.fullmatch(p):
            continue
        uses = [m for m in re.finditer(r"""[(\[{,]\s*(?:['"]?\w+['"]?\s*[=:]\s*)?""" + re.escape(p) + r"\b", body)
                if not LOG_LINE.search(body[body.rfind("\n", 0, m.start()) + 1:m.start() + 1])]
        # the owner must be part of the lookup itself, not mentioned anywhere else in the tool
        if not uses or any(caller_bound(_enclosing_call(body, m.start())) for m in uses):
            continue
        # or what was loaded is checked against the caller: `doc = db.get(doc_id)` then `if doc.owner != me: raise`
        first = uses[0].start()
        loaded = re.match(r"[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*=(?!=)", _line(body, first))
        if loaded and any(re.search(r"\b(?:if|assert)\b", ln) and re.search(_word(loaded.group(1)), ln) and caller_bound(ln)
                          for ln in body[first:].splitlines()):
            continue
        add(sf, t.line, "MCP004",
            f"MCP tool `{t.name}` loads `{p}` straight from the model's arguments with no check that it belongs to "
            "the authenticated caller: anyone who learns or guesses an id can read or change another user's state.")
        return


def _ssrf(am: AgentMap, sf: SourceFile, t: Tool, add: Add) -> None:
    """A request whose URL starts with a value the model chose, with no host check of that value before it."""
    tool_code = _blank(t.body)
    for body, file, params in am._expand(t, t.body, t.file, t.params):
        if not params:
            continue
        code = _blank(body)
        tainted = _tainted_locals(body, params)
        for m in NETWORK.finditer(code):
            lead = URL_LEAD.match(_call_args(code, m))
            before = code[:m.start()]
            # follow a local back to what it was built from: `url = f"{BACKEND}{endpoint}"` starts with a fixed host
            for _ in range(3):
                if not lead or lead.group(1) in params:
                    break
                assigns = list(re.finditer(ASSIGN.format(re.escape(lead.group(1))), before))
                if not assigns:
                    break
                lead = URL_LEAD.match(assigns[-1].group(1).strip())
            if not lead or lead.group(1) not in tainted:
                continue  # a fixed host, or a model value only in the path or query
            # the URL's own value, what it was built from, and what it was parsed into (`u = urlparse(url)`)
            vals = [lead.group(1)]
            for _ in range(3):
                for a in re.finditer(ASSIGN.format(r"(\w+)"), before):
                    if a.group(1) in vals:
                        vals += [w for w in NAME.findall(a.group(2)) if w in tainted and w not in vals]
            vals = _tainted_locals(before, vals)
            # a helper's request also counts the checks its calling tool made first
            scope = before if body is t.body else before + "\n" + tool_code
            if any(_validates(am, file, ln) for ln in scope.splitlines() if any(re.search(_word(v), ln) for v in vals)):
                continue
            add(sf, t.line, "MCP005",
                f"MCP tool `{t.name}` fetches a URL the model supplies ({m.group(0).strip(' (')}) with no host "
                "allowlist or private-address check of that URL before the request: it can reach cloud metadata and "
                "internal services. A check made once is also bypassed if the client follows redirects.")
            return


def _validates(am: AgentMap, file: str, line: str) -> bool:
    """The line checks the host itself, or calls a project helper whose own code does."""
    if HOST_CHECK.search(line) or ALLOWLISTED.search(line):
        return True
    for c in CALLED.finditer(line):
        d = am._resolve(c.group(1), file)
        if d is not None and HOST_CHECK.search(_blank(d[1])):
            return True
    return False


def _mount(flag: str, spec: str) -> Tuple[str, bool]:
    """The host path a docker mount exposes ('' for a named or anonymous volume) and whether it is read-only."""
    if flag == "--mount":
        kv = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in spec.split(","))}
        src = kv.get("source") or kv.get("src") or ""
        ro = any(k in kv and kv[k].lower() in ("", "true", "1") for k in ("readonly", "ro"))
        return (src if kv.get("type") == "bind" or HOST_PATH.match(src) else ""), ro
    head = 2 if re.match(r"^[A-Za-z]:", spec) else 0  # C:\Users\me:/data
    parts = spec[head:].split(":")
    if len(parts) < 2:
        return "", False  # only a container path: an anonymous volume
    src = spec[:head] + parts[0]
    ro = any(o in ("ro", "readonly") for o in (parts[2] if len(parts) > 2 else "").split(","))
    return (src if HOST_PATH.match(src) else ""), ro


def config_server(sf: SourceFile, name: str, cmd: str, args: List[str], add: Add) -> bool:
    """MCP002 and MCP006 for one server entry of a client config. True when the server comes from a git ref or URL,
    which DEP007 (unpinned package) then leaves to MCP002."""
    def line_of(text: str) -> int:
        return next((i for i, ln in enumerate(sf.lines, 1) if text in ln), 1)

    base = re.sub(r"(?i)\.(?:exe|cmd)$", "", cmd.replace("\\", "/").rsplit("/", 1)[-1])
    remote = False
    pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx", "run")]
    for a in args:
        shorthand = base in ("npx", "bunx", "pnpx") and pkgs and a == pkgs[0] and GH_SHORTHAND.match(a) and not a.startswith("@")
        if GIT_OR_URL.match(a) or shorthand:
            remote = True
            if not COMMIT_PIN.search(a):
                add(sf, line_of(f'"{a}"'), "MCP002",
                    f"MCP server `{name}` is installed from `{a}` without a commit hash: whoever controls that branch or "
                    "URL decides what code runs with the agent's access.")
    if base in ("docker", "podman") and "run" in args:
        i, image = args.index("run") + 1, ""
        while i < len(args):
            a = args[i]
            mf = MOUNT_FLAG.match(a)
            if mf:
                spec = mf.group(2) if mf.group(2) is not None else args[i + 1] if i + 1 < len(args) else ""
                host, ro = _mount(mf.group(1), spec)
                if WIDE_HOST_PATH.match(host.strip()):
                    where = line_of(json.dumps(spec if mf.group(2) is None else a)[1:-1])
                    if ro:
                        add(sf, where, "MCP006", f"MCP server `{name}` runs in a container with `{host}` mounted "
                            "read-only: the agent can read every file there, keys and tokens included.", sev="low")
                    else:
                        add(sf, where, "MCP006", f"MCP server `{name}` runs in a container with `{host}` mounted: the "
                            "agent can read and change every file there.")
            if a in VALUE_FLAGS:
                i += 2
                continue
            if not a.startswith("-"):
                image = a
                break
            i += 1
        last = image.rsplit("/", 1)[-1]
        if image and "@sha256:" not in image and (":" not in last or last.endswith(":latest")):
            add(sf, line_of(f'"{image}"'), "MCP002",
                f"MCP server `{name}` runs the container image `{image}` with no version tag or digest: a new push "
                "changes the code the agent runs.")
    return remote
