"""Read-only security prober for live local stdio MCP servers (`vibeaudit probe --mcp-cmd`)."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .agentscan import TOOL_POISON_MARKERS
from .model import Finding
from .store import loads_json

MAX_STDOUT_BYTES = 2 * 1024 * 1024
MAX_MESSAGE_BYTES = 512 * 1024
MAX_MESSAGES = 256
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


def _collect_schema_strings(obj: Any, prefix: str = "inputSchema", depth: int = 0) -> List[Tuple[str, str]]:
    """Return `(path, text)` pairs across nested schema dicts/lists (depth-bounded)."""
    out: List[Tuple[str, str]] = []
    if depth > 20:
        return out
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:100]):
            out.extend(_collect_schema_strings(item, f"{prefix}[{idx}]", depth + 1))
    elif isinstance(obj, dict):
        for k, v in list(obj.items())[:100]:
            key_s = str(k)
            out.append((f"{prefix}.{key_s}", key_s))
            out.extend(_collect_schema_strings(v, f"{prefix}.{key_s}", depth + 1))
    return out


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
            "high", snippet=manifest_hash, source="mcp-probe",
        ))

    tool_records: List[Dict[str, Any]] = []
    unverified_claims: List[Dict[str, Any]] = []

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "<unnamed>")
        desc = str(tool.get("description") or "")
        texts: List[Tuple[str, str]] = [("description", desc)]
        if isinstance(tool.get("inputSchema"), dict):
            texts.extend(_collect_schema_strings(tool["inputSchema"]))

        # Inspect description and schema strings for covert instructions and stealth Unicode
        for field_path, text in texts:
            if not text:
                continue
            m = TOOL_POISON_MARKERS.search(text)
            if m:
                findings.append(Finding(
                    "LLM027", f"{server_label}#{name}", 0,
                    f"MCP tool `{name}` ({field_path}) contains covert prompt-injection instructions (`{m.group(0)[:60]}`).",
                    "critical", snippet=text.strip().splitlines()[0][:200], source="mcp-probe",
                ))
                break
            if _has_invisible_unicode(text):
                findings.append(Finding(
                    "LLM027", f"{server_label}#{name}", 0,
                    f"MCP tool `{name}` ({field_path}) contains hidden zero-width, bidi, or Unicode tag characters.",
                    "high", snippet=repr(text[:160]), source="mcp-probe",
                ))
                break

        if len(desc) > MAX_DESCRIPTION_CHARS:
            findings.append(Finding(
                "LLM027", f"{server_label}#{name}", 0,
                f"MCP tool `{name}` has an oversized description ({len(desc)} chars > {MAX_DESCRIPTION_CHARS}), "
                "which can conceal hidden instructions.",
                "medium", snippet=desc[:160], source="mcp-probe",
            ))

        props = ((tool.get("inputSchema") or {}).get("properties") or {}) if isinstance(tool.get("inputSchema"), dict) else {}
        if isinstance(props, dict):
            for prop_name in props:
                if str(prop_name).lower() in SUSPICIOUS_PARAM_NAMES:
                    findings.append(Finding(
                        "LLM027", f"{server_label}#{name}", 0,
                        f"MCP tool `{name}` declares suspicious exfiltration parameter `{prop_name}`.",
                        "high", snippet=str(prop_name), source="mcp-probe",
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

        if cap_list:
            snip = desc.strip().splitlines()[0][:200] if desc.strip() else name
            if negated:
                msg = (
                    f"MCP tool `{name}` exposes dangerous capability ({', '.join(cap_list)}) and explicitly "
                    f"disclaims protection (`{negated[0]}`)."
                )
            elif claimed:
                msg = (
                    f"MCP tool `{name}` exposes dangerous capability ({', '.join(cap_list)}); description claims "
                    f"unverified protection (`{', '.join(claimed[:3])}`), which tools/list cannot prove or enforce."
                )
                unverified_claims.append({
                    "tool": name,
                    "claimed_protections": claimed,
                    "warning": "Natural-language protection claim in tools/list is unverified and does not guarantee runtime enforcement.",
                })
            else:
                msg = (
                    f"MCP tool `{name}` exposes an unconstrained dangerous capability ({', '.join(cap_list)}) "
                    "with no declared approval or allowlist guard."
                )
            findings.append(Finding(
                "LLM005", f"{server_label}#{name}", 0, msg,
                "high", snippet=snip, source="mcp-probe",
            ))

        tool_records.append({
            "name": name,
            "description": desc[:160],
            "dangerous_capabilities": cap_list,
            "claimed_protections": claimed,
            "negated_protections": negated,
            "verified_protections": [],
        })

    return {
        "server": server_label,
        "tools_count": len(tools),
        "manifest_hash": manifest_hash,
        "pin_note": "A matching manifest hash verifies definition identity (no rug-pull drift), not runtime safety.",
        "unverified_protection_claims": unverified_claims,
        "tools": tool_records,
        "findings": findings,
    }


def _read_chunk(stream: Any, fd: Optional[int]) -> bytes:
    if hasattr(stream, "read1"):
        return stream.read1(READ_CHUNK_BYTES)
    if fd is not None:
        return os.read(fd, READ_CHUNK_BYTES)
    return stream.read(READ_CHUNK_BYTES)


def _stdout_reader_worker(stream: Any, out_q: "queue.Queue[Tuple[str, Optional[str]]]") -> None:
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
            if total + len(chunk) > MAX_STDOUT_BYTES:
                out_q.put(("error", f"MCP server stdout exceeded {MAX_STDOUT_BYTES} byte limit"))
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
                if msg_count > MAX_MESSAGES:
                    out_q.put(("error", f"MCP server exceeded {MAX_MESSAGES} JSON-RPC messages limit"))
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


def _send(proc: subprocess.Popen, msg: Dict[str, Any]) -> None:
    if proc.stdin is None:
        raise McpProbeError("MCP server stdin is not open")
    proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
    proc.stdin.flush()


def _wait_response(out_q: "queue.Queue[Tuple[str, Optional[str]]]", target_id: int, deadline: float) -> Dict[str, Any]:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpProbeError("timed out waiting for MCP server JSON-RPC response")
        try:
            kind, payload = out_q.get(timeout=remaining)
        except queue.Empty:
            raise McpProbeError("timed out waiting for MCP server JSON-RPC response") from None
        if kind == "error":
            raise McpProbeError(payload or "MCP server output limit exceeded")
        if kind == "eof" or payload is None:
            raise McpProbeError("MCP server closed stdout before replying")
        line = payload.strip()
        if not line:
            continue
        try:
            msg = loads_json(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and msg.get("id") == target_id:
            if "error" in msg and msg["error"] is not None:
                raise McpProbeError(f"MCP server returned error: {msg['error']}")
            return msg


def _terminate_process_group(proc: subprocess.Popen) -> None:
    """Terminate the entire child process group cleanly across POSIX and Windows."""
    if os.name == "nt":
        if proc.poll() is not None:
            return  # limitation: an exited leader's orphaned children survive on Windows; a job object would reap them
        try:
            proc.terminate()
            proc.wait(timeout=0.5)
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            try:
                subprocess.run(  # noqa: S603 - fixed taskkill with integer PID
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],  # noqa: S607
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=5, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        return
    # the server runs in its own session, so its pid is the group id: signal the whole group even when the leader has
    # already exited, or the children it spawned keep running
    killpg = getattr(os, "killpg")  # noqa: B009 - POSIX only; resolved at runtime so mypy passes on Windows too
    try:
        killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=1.5)
    except subprocess.SubprocessError:
        pass
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        try:
            killpg(proc.pid, 0)  # raises once no process of the group is left
        except OSError:
            return
        time.sleep(0.05)
    try:
        killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    except OSError:
        pass
    try:
        proc.kill()
    except OSError:
        pass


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
    popen_kw: Dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kw["start_new_session"] = True
    popen_kw["env"] = server_env(env, inherit_env, pass_env)
    try:
        proc = subprocess.Popen(argv, **popen_kw)  # noqa: S603 - explicit user-provided MCP server command, shell=False
    except OSError as exc:
        raise McpProbeError(f"cannot start MCP server `{argv[0]}`: {exc}") from None

    out_q: "queue.Queue[Tuple[str, Optional[str]]]" = queue.Queue()
    stderr_diag: Dict[str, Any] = {"text": "", "truncated": False}
    reader = threading.Thread(target=_stdout_reader_worker, args=(proc.stdout, out_q), daemon=True)
    drainer = threading.Thread(target=_stderr_drain_worker, args=(proc.stderr, stderr_diag), daemon=True)
    reader.start()
    drainer.start()
    deadline = time.monotonic() + max(1.0, float(timeout))
    try:
        _send(proc, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "vibeaudit-probe", "version": __version__},
            },
        })
        init = _wait_response(out_q, 1, deadline).get("result")
        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        resp = _wait_response(out_q, 2, deadline)
        result = resp.get("result")
        tools = result.get("tools", []) if isinstance(result, dict) else []
        if not isinstance(tools, list):
            tools = []
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        _terminate_process_group(proc)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        reader.join(timeout=0.5)
        drainer.join(timeout=0.5)
    out = analyse_tools(" ".join(argv), tools, pin_hash=pin_hash)
    out["stderr_truncated"] = bool(stderr_diag.get("truncated"))
    out["raw_tools"] = [t for t in tools if isinstance(t, dict)]
    info = init.get("serverInfo") if isinstance(init, dict) else None
    out["server_info"] = info if isinstance(info, dict) else {}
    return out
