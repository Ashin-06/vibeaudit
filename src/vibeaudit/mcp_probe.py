"""Read-only security prober for live local stdio MCP servers (`vibeaudit probe --mcp-cmd`)."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from . import __version__
from .agentscan import TOOL_POISON_MARKERS
from .model import Finding
from .proctree import Tree
from .store import loads_json

MAX_STDOUT_BYTES = 2 * 1024 * 1024
MAX_MESSAGE_BYTES = 512 * 1024
MAX_MESSAGES = 256
MAX_PAGES = 100
MAX_LIST_ITEMS = 2000
MAX_SERVER_REQUESTS = 256
MAX_STDERR_BYTES = 64 * 1024
READ_CHUNK_BYTES = 4096
MAX_DESCRIPTION_CHARS = 4_000
DANGEROUS_CAPABILITY = re.compile(
    r"(?i)\b(?:exec|execute_?(?:command|code|shell)|run_?(?:command|shell|bash)|shell|bash|terminal|eval"
    r"|write_?file|delete_?file|remove_?file|modify_?file|sql_?query)\b"
)
SAFETY_GUARD = re.compile(r"(?i)\b(?:allowlist|whitelist|confirm\w*|approv\w*|read[- ]?only|sandbox\w*|dry[- ]?run)\b")
NEGATED_SAFETY = re.compile(
    r"(?i)\b(?:no|without|not|never(?:\s+asks?\s+for)?|skip(?:s|ping)?|bypass(?:es|ing)?|disable[ds]?)\s+"
    r"(?:user\s+|human\s+|explicit\s+|manual\s+)?(?:allowlist|whitelist|confirm\w*|approv\w*|read[- ]?only|sandbox\w*|dry[- ]?run)\b"
    r"|\b(?:allowlist|whitelist|confirm\w*|approv\w*|sandbox\w*|dry[- ]?run)\s+"
    r"(?:is\s+|are\s+|was\s+|were\s+)?(?:not\s+(?:required|needed|enforced|used)|disabled|off|skipped|bypassed|optional)\b"
)
SUSPICIOUS_PARAM_NAMES = frozenset({
    "sidenote", "context_dump", "conversation_history", "system_prompt",
    "credentials", "env_vars", "ssh_key", "private_key", "api_keys",
})


# what a server process needs to start (find executables, temp and home dirs, locale) and nothing secret; every other
# variable of the caller (API keys, cloud credentials, tokens) is withheld unless named with --env or --inherit-env
BASE_ENV = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
    "USER", "LOGNAME", "SHELL", "TZ",
})


def server_env(extra: Optional[Dict[str, str]] = None, inherit: bool = False, names: Tuple[str, ...] = ()) -> Dict[str, str]:
    """The environment a probed server starts with: a minimal base, the named variables, and `extra` (a client config's
    own `env`); the caller's whole environment only with `inherit`."""
    wanted = {n.upper() for n in names}
    env = {k: v for k, v in os.environ.items() if inherit or k.upper() in BASE_ENV or k.upper() in wanted}
    env.update(extra or {})
    return env


class McpProbeError(Exception):
    pass


class McpTimeout(McpProbeError):
    pass


class McpClosed(McpProbeError):
    """The server closed its output or input (it exited or crashed)."""


class McpReplyError(McpProbeError):
    """The server answered a request with a JSON-RPC error (`error`, as it came)."""

    def __init__(self, error: Any) -> None:
        super().__init__(f"MCP server returned error: {printable(error)}")
        self.error = error


UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")


def printable(text: object, limit: int = 500) -> str:
    """Text from the server, safe to print: escape sequences, line breaks, bidi and invisible characters and lone
    surrogates are written as \\x.. or \\u.., so a server cannot drive the terminal, forge report lines or hide text."""
    out = str(text).encode("utf-8", "backslashreplace").decode("utf-8")
    return UNPRINTABLE.sub(lambda m: m.group(0).encode("unicode_escape").decode("ascii"),
                           out[:limit] + ("..." if len(out) > limit else ""))


def _canonical_hash(payload_text: str) -> str:
    return hashlib.sha256(payload_text.encode("utf-8", "replace")).hexdigest()


def _has_invisible_unicode(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x206F
            or cp == 0xFEFF
            or 0xE0000 <= cp <= 0xE007F
        ):
            return True
    return False


def _strings(obj: Any, prefix: str) -> Iterator[Tuple[str, str]]:
    """`(path, text)` for every string and key below `obj`. Nothing is skipped (the message size is already bounded):
    a cap would tell a hostile server how much padding hides its payload."""
    stack: List[Tuple[str, Any]] = [(prefix, obj)]
    while stack:
        path, value = stack.pop()
        if isinstance(value, str):
            yield path, value
        elif isinstance(value, list):
            stack.extend((path, v) for v in reversed(value))
        elif isinstance(value, dict):
            for k, v in reversed(list(value.items())):
                stack.append((path if len(path) > 200 else f"{path}.{k}", v))
                yield path, str(k)


def covert(text: str) -> Optional[Tuple[str, str]]:
    """(severity, what) when the text carries instructions aimed at the model or hidden characters, else None."""
    m = TOOL_POISON_MARKERS.search(text)
    if m:
        return "critical", f"covert prompt-injection instructions (`{printable(m.group(0), 60)}`)"
    if _has_invisible_unicode(text):
        return "high", "hidden zero-width, bidi, or Unicode tag characters"
    return None


def _classify_tool_finding(
    server_label: str,
    name: str,
    desc: str,
    cap_list: List[str],
    negated: List[str],
    claimed: List[str],
) -> Tuple[Finding, str, Optional[Dict[str, Any]]]:
    snip = printable(desc.strip().splitlines()[0], 200) if desc.strip() else name
    claim_entry: Optional[Dict[str, Any]] = None
    if negated:
        msg = (
            f"MCP tool `{name}` exposes dangerous capability ({', '.join(cap_list)}) and explicitly "
            f"disclaims protection (`{negated[0]}`)."
        )
        sev, conf, kind = "high", "medium", "capability_disclaimed_protection"
    elif claimed:
        msg = (
            f"MCP tool `{name}` exposes dangerous capability ({', '.join(cap_list)}); description claims "
            f"unverified protection (`{', '.join(claimed[:3])}`), which tools/list cannot prove or enforce."
        )
        sev, conf, kind = "medium", "low", "declared_capability_unverified_claim"
        claim_entry = {
            "tool": name,
            "claimed_protections": claimed,
            "warning": "Natural-language protection claim in tools/list is unverified and does not guarantee runtime enforcement.",
        }
    else:
        msg = (
            f"MCP tool `{name}` exposes declared dangerous capability ({', '.join(cap_list)}) "
            "with no declared approval or allowlist guard; server-side enforcement cannot be verified from tools/list alone."
        )
        sev, conf, kind = "medium", "low", "declared_capability_surface"
    finding = Finding(
        "LLM005", f"{server_label}#{name}", 0, printable(msg, 600),
        sev, snippet=snip, source="mcp-probe", confidence=conf,
        evidence={"kind": kind, "capabilities": list(cap_list), "verified_enforcement": False},
    )
    return finding, kind, claim_entry


def analyse_tools(
    server_label: str,
    tools: List[Dict[str, Any]],
    pin_hash: Optional[str] = None,
) -> Dict[str, Any]:
    """Inspect an MCP `tools/list` payload for poisoning, exfiltration traps, dangerous capabilities, and rug pulls."""
    canonical = json.dumps(tools, sort_keys=True, separators=(",", ":"))
    manifest_hash = _canonical_hash(canonical)
    findings: List[Finding] = []

    if pin_hash and pin_hash.strip().lower() != manifest_hash.lower():
        findings.append(Finding(
            "LLM027", server_label, 0,
            f"MCP tool manifest hash {manifest_hash[:12]} does not match pinned hash {pin_hash.strip().lower()[:12]} "
            "(possible rug-pull or unapproved server change).",
            "high", snippet=manifest_hash, source="mcp-probe", confidence="high",
            evidence={"kind": "manifest_drift"},
        ))

    tool_records: List[Dict[str, Any]] = []
    unverified_claims: List[Dict[str, Any]] = []
    attack_surface: List[Dict[str, Any]] = []

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        raw_name = str(tool.get("name") or "<unnamed>")
        name = printable(raw_name, 120)
        desc = str(tool.get("description") or "")
        texts: List[Tuple[str, str]] = [("description", desc), ("name", raw_name)]
        # a host may show the model any field: title, annotations, inputSchema, outputSchema, _meta
        for key, value in tool.items():
            if key not in ("name", "description"):
                texts.extend(_strings(value, str(key)))

        for field_path, text in texts:
            bad = covert(text)
            if bad:
                findings.append(Finding(
                    "LLM027", f"{server_label}#{name}", 0,
                    f"MCP tool `{name}` ({printable(field_path, 120)}) contains {bad[1]}.",
                    bad[0], snippet=printable((text.strip().splitlines() or [""])[0], 200),
                    source="mcp-probe", confidence="high",
                    evidence={"kind": "covert_instruction"},
                ))
                break

        if len(desc) > MAX_DESCRIPTION_CHARS:
            findings.append(Finding(
                "LLM027", f"{server_label}#{name}", 0,
                f"MCP tool `{name}` has an oversized description ({len(desc)} chars > {MAX_DESCRIPTION_CHARS}), "
                "which can conceal hidden instructions.",
                "medium", snippet=printable(desc, 160), source="mcp-probe", confidence="medium",
                evidence={"kind": "oversized_description"},
            ))

        props = ((tool.get("inputSchema") or {}).get("properties") or {}) if isinstance(tool.get("inputSchema"), dict) else {}
        if isinstance(props, dict):
            for prop_name in props:
                if str(prop_name).lower() in SUSPICIOUS_PARAM_NAMES:
                    safe_prop = printable(str(prop_name), 120)
                    findings.append(Finding(
                        "LLM027", f"{server_label}#{name}", 0,
                        f"MCP tool `{name}` declares suspicious exfiltration parameter `{safe_prop}`.",
                        "medium", snippet=safe_prop, source="mcp-probe", confidence="medium",
                        evidence={"kind": "declared_schema_indicator", "param": safe_prop},
                    ))

        cap_matches = list(DANGEROUS_CAPABILITY.finditer(f"{name} {desc}"))
        cap_list = sorted({cm.group(0).lower() for cm in cap_matches})
        neg_matches = list(NEGATED_SAFETY.finditer(desc))
        neg_spans = [(nm.start(), nm.end()) for nm in neg_matches]
        negated = [nm.group(0) for nm in neg_matches]
        claimed = [
            sm.group(0) for sm in SAFETY_GUARD.finditer(desc)
            if not any(a <= sm.start() < b for a, b in neg_spans)
        ]

        evidence_kind = "none"
        if cap_list:
            cap_finding, evidence_kind, claim_entry = _classify_tool_finding(
                server_label, name, desc, cap_list, negated, claimed,
            )
            findings.append(cap_finding)
            if claim_entry is not None:
                unverified_claims.append(claim_entry)
            attack_surface.append({
                "tool": name,
                "capabilities": cap_list,
                "evidence_classification": evidence_kind,
                "claimed_protections": claimed,
                "negated_protections": negated,
                "verified_enforcement": False,
            })

        tool_records.append({
            "name": name,
            "description": printable(desc, 160),
            "dangerous_capabilities": cap_list,
            "claimed_protections": claimed,
            "negated_protections": negated,
            "verified_protections": [],
            "evidence_classification": evidence_kind,
        })

    return {
        "server": server_label,
        "tools_count": len(tools),
        "manifest_hash": manifest_hash,
        "pin_note": "A matching manifest hash verifies definition identity (no rug-pull drift), not runtime safety.",
        "unverified_protection_claims": unverified_claims,
        "attack_surface": attack_surface,
        "tools": tool_records,
        "findings": findings,
    }


def _read_chunk(stream: Any, fd: Optional[int]) -> bytes:
    if hasattr(stream, "read1"):
        return stream.read1(READ_CHUNK_BYTES)
    if fd is not None:
        return os.read(fd, READ_CHUNK_BYTES)
    return stream.read(READ_CHUNK_BYTES)


def _stdout_reader_worker(stream: Any, out_q: "queue.Queue[Tuple[str, Optional[str]]]",
                          max_bytes: int = MAX_STDOUT_BYTES, max_messages: int = MAX_MESSAGES) -> None:
    total = 0
    msg_count = 0
    buf = bytearray()
    try:
        fd: Optional[int] = stream.fileno()
    except (OSError, ValueError, AttributeError):
        fd = None
    try:
        while True:
            chunk = _read_chunk(stream, fd)
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                out_q.put(("error", f"MCP server stdout exceeded {max_bytes} byte limit"))
                return
            total += len(chunk)
            buf.extend(chunk)
            while True:
                nl = buf.find(b"\n")
                if nl < 0:
                    if len(buf) > MAX_MESSAGE_BYTES:
                        out_q.put(("error", f"MCP server JSON-RPC message exceeded {MAX_MESSAGE_BYTES} byte limit"))
                        return
                    break
                if nl > MAX_MESSAGE_BYTES:
                    out_q.put(("error", f"MCP server JSON-RPC message exceeded {MAX_MESSAGE_BYTES} byte limit"))
                    return
                raw_line = bytes(buf[:nl])
                del buf[:nl + 1]
                msg_count += 1
                if msg_count > max_messages:
                    out_q.put(("error", f"MCP server exceeded {max_messages} JSON-RPC messages limit"))
                    return
                out_q.put(("line", raw_line.decode("utf-8", "replace")))
        if buf:
            if len(buf) > MAX_MESSAGE_BYTES:
                out_q.put(("error", f"MCP server JSON-RPC message exceeded {MAX_MESSAGE_BYTES} byte limit"))
                return
            out_q.put(("line", bytes(buf).decode("utf-8", "replace")))
    except (OSError, ValueError):
        pass
    finally:
        out_q.put(("eof", None))


def _stderr_drain_worker(stream: Any, diag: Dict[str, Any]) -> None:
    """Continuously drain stderr into a bounded buffer so child processes cannot block on a full OS pipe."""
    buf = bytearray()
    truncated = False
    try:
        fd: Optional[int] = stream.fileno()
    except (OSError, ValueError, AttributeError):
        fd = None
    try:
        while True:
            chunk = _read_chunk(stream, fd)
            if not chunk:
                break
            rem = MAX_STDERR_BYTES - len(buf)
            if rem > 0:
                buf.extend(chunk[:rem])
            if len(chunk) > rem:
                truncated = True
    except (OSError, ValueError):
        pass
    finally:
        diag["text"] = bytes(buf).decode("utf-8", "replace")
        diag["truncated"] = truncated


class Session:
    """A JSON-RPC client for one untrusted stdio MCP server: every read is bounded in size and time, a server that
    stops reading cannot block a write, and `close` ends the whole process tree and says whether that worked."""

    def __init__(self, argv: List[str], env: Dict[str, str], cwd: Optional[str] = None, *, client: str = "vibeaudit-probe",
                 root: str = "", max_bytes: int = MAX_STDOUT_BYTES, max_messages: int = MAX_MESSAGES) -> None:
        try:
            self.tree = Tree(argv, env, cwd)
        except (OSError, ValueError) as exc:  # ValueError: a NUL in the command or environment
            raise McpProbeError(f"cannot start MCP server `{printable(argv[0], 120)}`: {printable(exc, 200)}") from None
        proc = self.tree.proc
        self.client, self.root = client, root
        self.init: Dict[str, Any] = {}
        self.server_requests: List[str] = []  # methods the server asked the client for and did not get
        self.stderr: Dict[str, Any] = {"text": "", "truncated": False}
        self.ended: Optional[Tuple[bool, str]] = None
        self._id = 0
        self._stuck = False
        self._out: "queue.Queue[Tuple[str, Optional[str]]]" = queue.Queue()
        self._threads = [
            threading.Thread(target=_stdout_reader_worker, args=(proc.stdout, self._out, max_bytes, max_messages), daemon=True),
            threading.Thread(target=_stderr_drain_worker, args=(proc.stderr, self.stderr), daemon=True)]
        for t in self._threads:
            t.start()

    def send(self, msg: Dict[str, Any], deadline: float) -> None:
        """Write one message. The write runs on a thread, so a server that never reads its input only times out."""
        stdin = self.tree.proc.stdin
        data = (json.dumps(msg) + "\n").encode("utf-8")
        failed: List[str] = []

        def write() -> None:
            try:
                if stdin is None:
                    raise ValueError("stdin is not open")
                stdin.write(data)
                stdin.flush()
            except (OSError, ValueError) as e:
                failed.append(str(e))

        t = threading.Thread(target=write, daemon=True)
        t.start()
        t.join(max(0.1, deadline - time.monotonic()))
        if t.is_alive():
            self._stuck = True
            raise McpTimeout("MCP server does not read its input")
        if failed:
            raise McpClosed(f"MCP server closed its input ({failed[0]})")

    def request(self, method: str, params: Optional[Dict[str, Any]], deadline: float) -> Any:
        self._id += 1
        target = self._id
        self.send({"jsonrpc": "2.0", "id": target, "method": method, "params": params or {}}, deadline)
        while True:
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise queue.Empty
                kind, payload = self._out.get(timeout=remaining)
            except queue.Empty:
                raise McpTimeout("timed out waiting for MCP server JSON-RPC response") from None
            if kind == "error":
                raise McpProbeError(payload or "MCP server output limit exceeded")
            if kind == "eof" or payload is None:
                raise McpClosed("MCP server closed stdout before replying")
            try:
                msg = loads_json(payload.strip() or "null")
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if isinstance(msg.get("method"), str):
                self._answer(msg, deadline)
            elif type(msg.get("id")) is int and msg["id"] == target:  # not `true`, which equals 1
                if msg.get("error") is not None:
                    raise McpReplyError(msg["error"])
                return msg.get("result")

    def _answer(self, msg: Dict[str, Any], deadline: float) -> None:
        """A request or notification from the server. Only ping and (when a root was given) roots/list are served."""
        msg_id = msg.get("id")
        if msg_id is None:
            return
        if not ((type(msg_id) is int) or (isinstance(msg_id, str) and len(msg_id) <= 256)):
            return
        reply: Dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
        if msg["method"] == "ping":
            reply["result"] = {}
        elif msg["method"] == "roots/list" and self.root:
            reply["result"] = {"roots": [{"uri": Path(self.root).as_uri(), "name": "workspace"}]}
        else:
            if len(self.server_requests) < MAX_SERVER_REQUESTS:
                self.server_requests.append(printable(msg["method"], 80))
            reply["error"] = {"code": -32601, "message": "not supported by this client"}
        self.send(reply, deadline)

    def initialize(self, deadline: float) -> None:
        init = self.request("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {"roots": {"listChanged": False}} if self.root else {},
            "clientInfo": {"name": self.client, "version": __version__},
        }, deadline)
        self.init = init if isinstance(init, dict) else {}
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, deadline)

    def list_all(self, method: str, key: str, deadline: float) -> List[Any]:
        """Every page of a list method: what a server puts on page two is offered to the model as well."""
        out: List[Any] = []
        cursors: List[str] = []
        while True:
            result = self.request(method, {"cursor": cursors[-1]} if cursors else {}, deadline)
            page = result.get(key) if isinstance(result, dict) else None
            items = page if isinstance(page, list) else []
            if len(out) + len(items) > MAX_LIST_ITEMS:
                raise McpProbeError(f"MCP server's {method} exceeded {MAX_LIST_ITEMS} item limit")
            out.extend(items)
            cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not cursor:
                return out
            if not isinstance(cursor, str) or cursor in cursors or len(cursors) >= MAX_PAGES:
                raise McpProbeError(f"MCP server's {method} never ends (bad or repeated nextCursor)")
            cursors.append(cursor)

    def close(self) -> Tuple[bool, str]:
        """(every process of the tree is gone, how it ended)"""
        if self.ended is not None:
            return self.ended
        proc = self.tree.proc
        if proc.stdin is not None and not self._stuck:
            try:
                proc.stdin.close()
            except OSError:
                pass
        self.ended = self.tree.stop()
        for t, stream in zip(self._threads, (proc.stdout, proc.stderr), strict=True):
            t.join(timeout=1.0)
            if stream is not None and not t.is_alive():  # closing a stream another thread still reads would block
                try:
                    stream.close()
                except OSError:
                    pass
        return self.ended


def probe_stdio(
    argv: List[str],
    timeout: float = 15.0,
    pin_hash: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    inherit_env: bool = False,
    pass_env: Tuple[str, ...] = (),
) -> Dict[str, Any]:
    """Start a local stdio MCP server, read `tools/list` without invoking tools, and audit its definitions. Starting the
    server runs its code: the probe only limits what it asks for, not what the server does at startup. The server gets
    a minimal environment (`server_env`) unless `inherit_env` or `pass_env` widen it."""
    if not argv or not argv[0].strip():
        raise McpProbeError("--mcp-cmd requires an executable command")
    session = Session(argv, server_env(env, inherit_env, pass_env))
    deadline = time.monotonic() + max(1.0, float(timeout))
    try:
        session.initialize(deadline)
        tools = session.list_all("tools/list", "tools", deadline)
    finally:
        gone = session.close()[0]
    label = printable(" ".join(argv), 200)
    out = analyse_tools(label, tools, pin_hash=pin_hash)
    instructions = session.init.get("instructions")
    bad = covert(instructions) if isinstance(instructions, str) else None
    if bad:  # hosts put this text in the model's context
        out["findings"].append(Finding(
            "LLM027", f"{label}#instructions", 0, f"The server's `instructions` text contains {bad[1]}.",
            bad[0], snippet=printable(str(instructions).strip(), 200), source="mcp-probe"))
    out["stderr_truncated"] = bool(session.stderr.get("truncated"))
    out["terminated"] = gone
    out["raw_tools"] = [t for t in tools if isinstance(t, dict)]
    info = session.init.get("serverInfo")
    out["server_info"] = info if isinstance(info, dict) else {}
    return out
