"""MCP manifest pinning (`vibeaudit mcp-pin`) and drift detection (`vibeaudit mcp-diff`).

Pinning starts each stdio server through the read-only probe (initialize + tools/list, no tool is ever called) and
records a SHA-256 of every complete tool definition, plus the server's name and version. A diff re-fetches and reports
added and removed tools, changed descriptions, schemas or other fields, capabilities a tool did not have when it was
approved (shell, file write, network, payment), and one tool name served by two servers of the same client config
(shadowing: the client cannot tell which one the model will call).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import mcp_probe

LOCK_NAME = "mcp-manifest.lock.json"
CAPABILITIES = {
    "shell": re.compile(r"(?i)(?<![a-z])(?:exec\w*|shell|bash|terminal|subprocess|run_?(?:command|cmd|code|script)|command|eval|powershell)(?![a-z])"),
    "file write": re.compile(r"(?i)(?<![a-z])(?:write|save|create|delete|remove|edit|move|overwrite|append|upload)_?(?:file|dir\w*|path)s?(?![a-z])"
                             r"|(?<![a-z])(?:fs_write|write_text|file_write)(?![a-z])"),
    "network": re.compile(r"(?i)(?<![a-z])(?:fetch|http\w*|url|uri|download|webhook|request|curl|wget|browse|scrape|send_?email)(?![a-z])"),
    "payment": re.compile(r"(?i)(?<![a-z])(?:pay\w*|charge|refund|transfer|invoice|checkout|purchase|wallet|stripe)(?![a-z])"),
}


class PinError(Exception):
    pass


def tool_hash(tool: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(tool, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def capabilities(tool: Dict[str, Any]) -> List[str]:
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    text = " ".join([str(tool.get("name") or ""), str(tool.get("description") or "")]
                    + [str(p) for p in (props if isinstance(props, dict) else {})])
    return sorted(c for c, rx in CAPABILITIES.items() if rx.search(text))


def config_servers(path: str) -> Dict[str, Tuple[List[str], Dict[str, str]]]:
    """The stdio servers of an MCP client config (`mcpServers`, VS Code's `servers`): name -> (argv, env)."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise PinError(f"cannot read MCP config {path}: {e}") from None
    nested = data.get("mcp") if isinstance(data, dict) else None
    servers = (data.get("mcpServers") or data.get("servers") or (nested.get("servers") if isinstance(nested, dict) else None)
               if isinstance(data, dict) else None)
    if not isinstance(servers, dict):
        raise PinError(f"{path} has no mcpServers or servers object")
    out = {}
    for name, cfg in servers.items():
        if isinstance(cfg, dict) and isinstance(cfg.get("command"), str) and cfg["command"].strip():
            args = [str(a) for a in cfg.get("args") or [] if isinstance(a, (str, int))]
            env = {str(k): str(v) for k, v in (cfg.get("env") or {}).items()} if isinstance(cfg.get("env"), dict) else {}
            out[str(name)] = ([cfg["command"], *args], env)
    return out


def _fetch(argv: List[str], env: Dict[str, str], timeout: float) -> Dict[str, Any]:
    try:
        return mcp_probe.probe_stdio(argv, timeout=timeout, env=env or None)
    except mcp_probe.McpProbeError as e:
        raise PinError(f"{' '.join(argv)}: {e}") from None


def _resolve(source: Dict[str, Any], base: str) -> Tuple[List[str], Dict[str, str]]:
    if "config" in source:
        path = os.path.join(base, source["config"])
        servers = config_servers(path)
        if source.get("server") not in servers:
            raise PinError(f"server `{source.get('server')}` is no longer a stdio server in {path}")
        return servers[source["server"]]
    return [str(a) for a in source.get("command") or []], {}


def pin(sources: Dict[str, Dict[str, Any]], base: str, timeout: float = 15.0) -> Dict[str, Any]:
    """Build a lockfile from `label -> source` (`{"command": argv}` or `{"config": path, "server": name}`). Config paths
    are relative to `base`, the lockfile's directory; env values are never written to the lockfile."""
    servers = {}
    for label, source in sources.items():
        info = _fetch(*_resolve(source, base), timeout)
        si = info.get("server_info") or {}
        servers[label] = {
            "source": source,
            "server": {"name": str(si.get("name") or ""), "version": str(si.get("version") or "")},
            "tools": {str(t.get("name")): {"sha256": tool_hash(t), "capabilities": capabilities(t), "definition": t}
                      for t in info["raw_tools"]},
        }
    return {"lockfile_version": 1, "generator": "vibeaudit mcp-pin", "servers": servers}


def shadowing(tools_by_server: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    owners: Dict[str, List[str]] = {}
    for server, names in tools_by_server.items():
        for n in names:
            owners.setdefault(n, []).append(server)
    return [{"tool": n, "servers": sorted(s)} for n, s in sorted(owners.items()) if len(s) > 1]


def compare(pinned: Dict[str, Any], tools: List[Dict[str, Any]], server_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The changes between one pinned server and its current tools/list."""
    changes: List[Dict[str, Any]] = []
    now = {str(t.get("name")): t for t in tools}
    old = pinned.get("tools") or {}
    ver = {"name": str(server_info.get("name") or ""), "version": str(server_info.get("version") or "")}
    if ver != pinned.get("server"):
        changes.append({"kind": "server", "detail": f"server {pinned.get('server')} is now {ver}"})
    for name in sorted(set(old) - set(now)):
        changes.append({"kind": "removed", "tool": name})
    for name in sorted(set(now) - set(old)):
        caps = capabilities(now[name])
        changes.append({"kind": "added", "tool": name, "capabilities": caps,
                        "dangerous": bool(caps)})
    for name in sorted(set(now) & set(old)):
        t, rec = now[name], old[name]
        if tool_hash(t) == rec.get("sha256"):
            continue
        before = rec.get("definition") or {}
        fields = sorted(k for k in set(t) | set(before) if t.get(k) != before.get(k))
        kind = "description" if fields == ["description"] else "schema" if fields == ["inputSchema"] else "definition"
        change: Dict[str, Any] = {"kind": kind, "tool": name, "fields": fields}
        new_caps = sorted(set(capabilities(t)) - set(rec.get("capabilities") or []))
        if new_caps:
            change["new_capabilities"], change["dangerous"] = new_caps, True
        changes.append(change)
    return changes


def diff(lock: Dict[str, Any], base: str, timeout: float = 15.0) -> Dict[str, Any]:
    servers = lock.get("servers") if isinstance(lock, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise PinError("lockfile has no servers")
    report: Dict[str, Any] = {"servers": {}, "shadowing": []}
    by_config: Dict[str, Dict[str, List[str]]] = {}
    for label, pinned in servers.items():
        source = pinned.get("source") or {}
        info = _fetch(*_resolve(source, base), timeout)
        report["servers"][label] = compare(pinned, info["raw_tools"], info.get("server_info") or {})
        if "config" in source:
            by_config.setdefault(source["config"], {})[label] = [str(t.get("name")) for t in info["raw_tools"]]
    for config, tools in by_config.items():
        report["shadowing"] += [dict(s, config=config) for s in shadowing(tools)]
    report["changed"] = any(report["servers"].values()) or bool(report["shadowing"])
    return report


def render(report: Dict[str, Any]) -> str:
    lines = []
    for label, changes in report["servers"].items():
        lines.append(f"{label}: {'no changes' if not changes else f'{len(changes)} change(s)'}")
        for c in changes:
            what = {"server": c.get("detail"), "removed": "tool removed", "added": "tool added",
                    "description": "description changed", "schema": "input schema changed",
                    "definition": f"definition changed ({', '.join(c.get('fields', []))})"}[c["kind"]]
            caps = c.get("new_capabilities") or (c.get("capabilities") if c["kind"] == "added" else None)
            danger = f" [DANGEROUS: {', '.join(caps)}]" if caps else ""
            lines.append(f"  {c.get('tool', '') + ': ' if c.get('tool') else ''}{what}{danger}")
    for s in report["shadowing"]:
        lines.append(f"shadowing in {s['config']}: tool `{s['tool']}` is served by {', '.join(s['servers'])}")
    return "\n".join(lines) + "\n"


def cli_pin(target: List[str], config: Optional[str], output: str, timeout: float) -> int:
    import shlex
    import sys

    base = os.path.dirname(os.path.abspath(output))
    sources: Dict[str, Dict[str, Any]]
    try:
        if config:
            available = config_servers(config)
            names = target or sorted(available)
            missing = [n for n in names if n not in available]
            if missing:
                raise PinError(f"no stdio server named {', '.join(missing)} in {config}")
            rel = os.path.relpath(os.path.abspath(config), base)
            sources = {n: {"config": rel, "server": n} for n in names}
        elif target:
            argv = target if len(target) > 1 else shlex.split(target[0], posix=(os.name != "nt"))
            if os.name == "nt":  # non-POSIX shlex keeps the quotes
                argv = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in argv]
            sources = {" ".join(argv): {"command": argv}}
        else:
            raise PinError("pass a server command, or --config FILE (optionally with server names)")
        lock = pin(sources, base, timeout)
    except PinError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    with open(output, "w", encoding="utf-8") as fh:
        json.dump(lock, fh, indent=2, sort_keys=True)
        fh.write("\n")
    for label, s in lock["servers"].items():
        print(f"pinned {label}: {len(s['tools'])} tools ({s['server']['name'] or 'unnamed'} {s['server']['version']})")
    if config:
        for s in shadowing({k: list(v["tools"]) for k, v in lock["servers"].items()}):
            print(f"warning: tool `{s['tool']}` is served by {', '.join(s['servers'])} (shadowing)")
    print(f"wrote {output}")
    return 0


def cli_diff(lockfile: str, fmt: str, timeout: float) -> int:
    import sys

    try:
        with open(lockfile, encoding="utf-8") as fh:
            lock = json.load(fh)
        report = diff(lock, os.path.dirname(os.path.abspath(lockfile)), timeout)
    except (OSError, ValueError) as e:
        print(f"vibeaudit: cannot read {lockfile}: {e}", file=sys.stderr)
        return 2
    except PinError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if fmt == "json" else render(report))
    return 1 if report["changed"] else 0
