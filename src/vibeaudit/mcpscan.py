"""MCP server and client checks from the MCP security best practices: MCP001-MCP006 (all preview).

MCP001 token passthrough        the client's bearer token is forwarded to a downstream API
MCP002 unverifiable server      a client config launches a server from a git ref or URL with no commit, or an untagged image
MCP003 no authorization         a remotely reachable server exposes a privileged tool with no caller authentication
MCP004 state-handle authz       a tool loads a document/session/cart by a model-supplied id with no owner binding
MCP005 SSRF via tool argument   a tool fetches a model-supplied URL with no host allowlist or private-address check
MCP006 excessive capability     one server has shell + file write + network egress, or a container mounts / or home
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Set

from .agentmap import NETWORK, AgentMap, Tool, _blank
from .files import Project, SourceFile
from .guard import finditer

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")

PY_SERVER = re.compile(r"\bFastMCP\s*\(|\bmcp\.server\b|\bfrom[ \t]+fastmcp\b|\bimport[ \t]+fastmcp\b")
JS_SERVER = re.compile(r"@modelcontextprotocol/sdk/server|\bnew\s+McpServer\s*\(")
REMOTE = re.compile(r"""\btransport\s*=\s*['"](?:sse|streamable-http|http)['"]|\bmcp\s*\.\s*run\s*\(\s*['"](?:sse|streamable-http|http)['"]"""
                    r"|\b(?:streamable_http_app|sse_app|http_app)\s*\(|\bStreamableHTTPServerTransport\b|\bSSEServerTransport\b")
SERVER_AUTH = re.compile(r"\bauth\s*=\s*(?!None\b)\w|\btoken_verifier\s*=|\bauth_server_provider\s*=|\bget_access_token\s*\("
                         r"|\bauthInfo\b|\brequireBearerAuth\s*\(|\bBearerAuthBackend\b|\bAuthenticationMiddleware\b"
                         r"|\bverify_?[Tt]oken\s*\(|\b(?:require|has|check)_?[Ss]copes?\s*\(|\bapp\s*\.\s*(?:use|post|all)\s*\("
                         r"[^)\n]{0,80}\b\w*[Aa]uth\w*")
PRIVILEGED = {"shell", "code", "file write", "database", "message", "payment"}

# MCP001: the incoming request's credential, and an outbound Authorization header
INCOMING_TOKEN = re.compile(
    r"(?i)\b(?:request|req|http_request|request_context\s*\.\s*request)\s*\.\s*headers\s*(?:\.\s*get\s*\(\s*|\[\s*)"
    r"['\"]authorization['\"]|\b(?:req|request)\s*\.\s*headers\s*\.\s*authorization\b|\bget_access_token\s*\(\s*\)\s*\.\s*token\b"
    r"|\bauthInfo\s*\??\.\s*token\b")
OUT_AUTH = re.compile(r"""(?i)\bauthorization['"]?\]?\s*[:=](?!=)\s*([^\n,}]{1,200})""")
FORWARD_ALL = re.compile(r"\bheaders\s*[:=]\s*(?:dict\s*\(\s*)?(?:request|req)\s*\.\s*headers\b(?!\s*\.)|\bheaders\s*=\s*get_http_headers\s*\(")
TOKEN_EXCHANGE = re.compile(r"(?i)token[_-]?exchange|on_behalf_of|exchange_token|grant-type:token-exchange")
ASSIGNED = re.compile(r"(?<![\w \t])[ \t]*(?:(?:const|let|var)[ \t]+)?(\w+)[ \t]*(?::[^=\n]{0,40})?=(?!=)")  # used with .match at a line start

# MCP004: a state handle the model passes in, and a sign the lookup is tied to the caller
STATE_ID = re.compile(r"(?i)(?:document|doc|session|workflow|cart|order|thread|conversation|chat|file|project|invoice|account"
                      r"|report|ticket|note|record|user)_?id")
OWNER_BOUND = re.compile(r"(?i)\b(?:owner\w*|user_?id|tenant\w*|principal|client_?id|current_user|get_access_token|authInfo"
                         r"|created_by|org_?id|subject|request_context|ctx\s*\.\s*(?:client_id|session))\b")
LOG_LINE = re.compile(r"\b(?:print|console\s*\.\s*\w+|log\w*\s*\.\s*\w+|logging\s*\.\s*\w+)\s*\(")

# MCP005: a check of where the URL points
HOST_CHECK = re.compile(r"(?i)\bis_private\b|\bis_loopback\b|\bis_link_local\b|\bipaddress\b|private_?ip|\bssrf\b|allowed_?hosts"
                        r"|allowed_?domains|allow_?list|\.hostname\b[^\n]{0,40}\b(?:in|includes|has)\b")

URL_PARAM = re.compile(r"(?i)ur[li]|link|href|host|domain|site|webhook")

# MCP002 / MCP006: client configs
GIT_OR_URL = re.compile(r"(?i)^(?:git\+|github:|gitlab:|bitbucket:|https?://|git://|ssh://)")
COMMIT_PIN = re.compile(r"[@#][0-9a-f]{7,40}$")
GH_SHORTHAND = re.compile(r"^[\w.-]{1,100}/[\w.-]{1,100}(?:#[\w./-]{1,100})?$")
VALUE_FLAGS = {"-v", "--volume", "-e", "--env", "--name", "--network", "--mount", "-p", "--publish", "-w", "--workdir",
               "--user", "-u", "--entrypoint", "--env-file", "--platform", "-l", "--label"}
WIDE_HOST_PATH = re.compile(r"(?i)^(?:/|~/?|\$\{?HOME\}?/?|%USERPROFILE%\\?|[a-z]:[\\/]?|/(?:Users|home|root)/?)$")


def run(project: Project, add: Add) -> None:
    servers = [sf for sf in project.files if sf.text and not sf.is_test and not sf.is_example and sf.kind in ("py", "js")
               and (PY_SERVER if sf.kind == "py" else JS_SERVER).search(sf.text)]
    if not servers:
        return
    for sf in servers:
        _passthrough(sf, add)
    rels = {sf.rel: sf for sf in servers}
    tools = [t for t in AgentMap(project).build().tools if t.file in rels]
    by_server: Dict[str, List[Tool]] = {}
    for t in tools:
        sf = rels[t.file]
        text = sf.text or ""
        if REMOTE.search(text) and not SERVER_AUTH.search(text) and not SERVER_AUTH.search(t.body):
            caps = sorted(PRIVILEGED & set(t.actions))
            if caps:
                add(sf, t.line, "MCP003",
                    f"MCP tool `{t.name}` can {', '.join(f'{c} ({t.actions[c]})' for c in caps)}, and this server is "
                    "reachable over HTTP with no check of who the caller is or what scopes the caller has.")
        _state_handle(sf, t, add)
        # an id put into a path on the server's own backend is not a URL the model chooses
        if t.egress and not t.egress_guarded and not t.egress.startswith("a message") and not HOST_CHECK.search(text) \
                and any(URL_PARAM.search(p) for p in t.params):
            add(sf, t.line, "MCP005",
                f"MCP tool `{t.name}` fetches a URL the model supplies ({t.egress}) with no host allowlist or "
                "private-address check: it can reach cloud metadata and internal services.")
        by_server.setdefault(t.bound or t.file, []).append(t)
    for members in by_server.values():
        shell = next((t for t in members if {"shell", "code"} & set(t.actions)), None)
        write = next((t for t in members if "file write" in t.actions), None)
        egress = next((t for t in members if (t.egress and not t.egress.startswith("a message")) or NETWORK.search(t.body)), None)
        if shell and write and egress:
            add(rels[shell.file], shell.line, "MCP006",
                f"One MCP server exposes a shell (`{shell.name}`), file writes (`{write.name}`) and network access "
                f"(`{egress.name}`): a single injected instruction can fetch, install and run anything.")


def _passthrough(sf: SourceFile, add: Add) -> None:
    text = _blank(sf.text or "")
    if TOKEN_EXCHANGE.search(text):
        return
    names: Set[str] = set()
    for m in finditer(INCOMING_TOKEN, text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        a = ASSIGNED.match(text, line_start, m.start())
        if a:
            names.add(a.group(1))
    seen: Set[int] = set()
    for m in finditer(OUT_AUTH, text):
        value = m.group(1)
        if INCOMING_TOKEN.search(value) or any(re.search(r"(?<![\w.])" + re.escape(n) + r"\b", value) for n in names):
            seen.add(sf.line_at(m.start()))
    for m in finditer(FORWARD_ALL, text):
        seen.add(sf.line_at(m.start()))
    for line in sorted(seen):
        add(sf, line, "MCP001", "This MCP server forwards the client's own access token to another API (token "
                                "passthrough): the downstream service cannot tell who is calling, and a token issued "
                                "for this server is replayed elsewhere.")


def _state_handle(sf: SourceFile, t: Tool, add: Add) -> None:
    sig_end = t.body.find(":\n") if sf.kind == "py" else t.body.find("=>")
    body = _blank(t.body[sig_end + 1 if sig_end > 0 else 0:])
    for p in t.params:
        if not STATE_ID.fullmatch(p):
            continue
        uses = [m for m in re.finditer(r"""[(\[{,]\s*(?:['"]?\w+['"]?\s*[=:]\s*)?""" + re.escape(p) + r"\b", body)
                if not LOG_LINE.search(body[body.rfind("\n", 0, m.start()) + 1:m.start() + 1])]
        if uses and not OWNER_BOUND.search(re.sub(r"\b" + re.escape(p) + r"\b", "_", body)):
            add(sf, t.line, "MCP004",
                f"MCP tool `{t.name}` loads `{p}` straight from the model's arguments with no check that it belongs to "
                "the authenticated caller: anyone who learns or guesses an id can read or change another user's state.")
            return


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
            if a in ("-v", "--volume", "--mount") and i + 1 < len(args):
                v = args[i + 1]
                host = re.sub(r"^.*?\bsource=([^,]*).*$", r"\1", v) if a == "--mount" else v.rsplit(":", 1)[0] if v.count(":") else v
                if v.count(":") > 1 and re.match(r"(?i)^[a-z]:", v):  # C:\:/host
                    host = v[:v.find(":", 2)]
                if WIDE_HOST_PATH.match(host.strip()):
                    add(sf, line_of(v), "MCP006",
                        f"MCP server `{name}` runs in a container with `{host}` mounted: the agent can read and change "
                        "every file there.")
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
