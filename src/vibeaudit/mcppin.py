"""MCP manifest pinning (`vibeaudit mcp-pin`) and drift detection (`vibeaudit mcp-diff`).

Pinning starts each stdio server, which runs its code: only `initialize` and `tools/list` are sent and no tool is
called, but whatever the server does at startup happens (use --container to isolate it). It gets a minimal
environment unless --env or --inherit-env widen it. A lockfile records a SHA-256 of every complete tool definition, plus the server's name and version,
and the server's provenance where it can be found: the resolved command and a SHA-256 of that executable, of a local
entry-point script and of the nearest package lockfile, the container image digest, and the environment policy (whether the
whole environment is inherited, and the names of the variables passed). A diff re-fetches and reports any provenance drift,
added and removed tools, changed descriptions, schemas or other fields, capabilities a tool did not have when it was
approved (shell, file write, network, payment), and one tool name served by two servers of the same client config
(shadowing: the client cannot tell which one the model will call).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import mcp_probe
from .agentmap import ACTIONS, NETWORK, AgentMap
from .files import Project
from .mcp_probe import printable
from .mcpscan import NEEDS_AUTHZ, VALUE_FLAGS
from .store import _validate_rel_parts, loads_json, read_bounded_bytes, verify_confined_path, write_atomic

LOCK_NAME = "mcp-manifest.lock.json"
MAX_CONFIG_BYTES = 10 * 1024 * 1024
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
CAPABILITIES = {
    "shell": re.compile(r"(?i)(?<![a-z])(?:exec\w*|shell|bash|terminal|subprocess|run_?(?:command|cmd|code|script)|command|eval|powershell)(?![a-z])"),
    "file write": re.compile(r"(?i)(?<![a-z])(?:write|save|create|delete|remove|edit|move|overwrite|append|upload)_?(?:file|dir\w*|path)s?(?![a-z])"
                             r"|(?<![a-z])(?:fs_write|write_text|file_write)(?![a-z])"),
    "network": re.compile(r"(?i)(?<![a-z])(?:fetch|http\w*|url|uri|download|webhook|request|curl|wget|browse|scrape|send_?email)(?![a-z])"),
    "payment": re.compile(r"(?i)(?<![a-z])(?:pay\w*|charge|refund|transfer|invoice|checkout|purchase|wallet|stripe)(?![a-z])"),
}


RUN_WARNING = ("warning: this starts each MCP server and runs its code on this machine (only initialize and tools/list "
               "are sent, no tool is called); use --container to isolate a server you do not already trust")


class PinError(Exception):
    pass


LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "uv.lock",
             "poetry.lock", "Pipfile.lock", "pdm.lock", "requirements.txt", "Cargo.lock", "go.sum")
SOURCE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts")
HIGH_IMPACT = {"shell", "file write", "payment", "database"}


def _sha(path: str) -> str:
    from .store import sha256_file

    return sha256_file(Path(path))


def _local(argv: List[str]) -> Optional[str]:
    """The first argument that is an existing local file or directory: the server's entry point or source folder."""
    for a in argv[1:]:
        if a and not a.startswith("-") and os.path.exists(a):
            return os.path.abspath(a)
    return None


def _image(argv: List[str]) -> str:
    """The image of a `docker|podman run ... IMAGE ...` command, "" when there is none."""
    if not argv or os.path.basename(argv[0]).lower().split(".")[0] not in ("docker", "podman") or "run" not in argv:
        return ""
    rest = argv[argv.index("run") + 1:]
    i = 0
    while i < len(rest):
        a = rest[i]
        if not a.startswith("-"):
            return a
        i += 2 if a in VALUE_FLAGS else 1
    return ""


def _image_digest(runtime: str, image: str) -> str:
    if not image or image.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in image):
        return ""
    if "@sha256:" in image:
        return image.split("@", 1)[1]
    try:  # the local image ID (a SHA-256 of the image config): it changes whenever the tag points at another image
        out = subprocess.run([runtime, "image", "inspect", "--format", "{{.Id}}", image],  # noqa: S603
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def provenance(source: Dict[str, Any], base: str) -> Dict[str, Any]:
    """What a pinned server is besides its manifest: the command, executable, entry point, package lockfile, image and
    environment policy. Env values are never recorded, only names. Fields that cannot be found are left out."""
    argv, env = _resolve(source, base)
    container = [str(a) for a in source.get("container") or []]
    out: Dict[str, Any] = {"command": argv, "environment": {
        "inherit": bool(source.get("inherit_env")),
        "names": sorted({*env, *(str(n) for n in source.get("pass_env") or ())})}}
    run = container or argv
    exe = shutil.which(run[0]) if run else None
    if exe:
        out["resolved_command"] = os.path.realpath(exe)
        out["executable_sha256"] = _sha(exe)
    entry = _local(argv)
    if entry and os.path.isfile(entry):
        out["entrypoint_sha256"] = _sha(entry)
    if entry:
        d = Path(entry if os.path.isdir(entry) else os.path.dirname(entry))
        for folder in [d, *d.parents][:6]:
            lock = next((folder / n for n in LOCKFILES if (folder / n).is_file()), None)
            if lock or (folder / ".git").exists():
                if lock:
                    out["package_lock"] = {"file": lock.name, "sha256": _sha(str(lock))}
                break
    image = _image(container or argv)
    if image:
        out["image"] = image
        digest = _image_digest(exe or run[0], image)
        if digest:
            out["image_digest"] = digest
    return out


def implementation(source: Dict[str, Any], base: str) -> Optional[Dict[str, List[str]]]:
    """Capabilities each tool's code has, by tool name, when the server's source is local (an entry-point file or a
    source folder in its command); None when it is not. A folder is scanned whole, a file on its own (its imports are
    followed only within that file)."""
    entry = _local(_resolve(source, base)[0])
    if not entry or (os.path.isfile(entry) and not entry.endswith(SOURCE_EXT)):
        return None
    p = Path(entry)
    project = Project(p.parent, single_file=p) if p.is_file() else Project(p)
    out: Dict[str, List[str]] = {}
    for t in AgentMap(project).build().tools:
        caps = set(t.actions) | {c for c, rx in ACTIONS if rx.search(t.body)}
        if t.egress or NETWORK.search(t.body):
            caps.add("network")
        if "code" in caps:
            caps = (caps - {"code"}) | {"shell"}
        out[t.name] = sorted(caps | set(out.get(t.name, [])))
    return out


def assess(tool: Dict[str, Any], impl: Optional[Dict[str, List[str]]]) -> Dict[str, Any]:
    """Combine what a tool declares (name, description, parameters) with what its code does when the source is local.
    `status` is `capable`, `none found` (code inspected, nothing found) or `unknown` (nothing declared and no code
    to inspect: not the same as safe). `needs_review` flags high-impact tools whose two sources disagree or cannot
    be checked."""
    text = capabilities(tool)
    code = impl.get(str(tool.get("name"))) if impl is not None else None
    caps = sorted(set(text) | set(code or []))
    status = "capable" if caps else "none found" if code is not None else "unknown"
    reasons = []
    if code is not None:
        hidden = sorted(HIGH_IMPACT & (set(code) - set(text)))
        if hidden:
            reasons.append(f"its code does {', '.join(hidden)} that its definition does not declare")
    elif HIGH_IMPACT & set(text):
        reasons.append(f"it declares {', '.join(sorted(HIGH_IMPACT & set(text)))} and its code could not be inspected")
    if status == "unknown" and NEEDS_AUTHZ.search(f"{tool.get('name') or ''} {tool.get('description') or ''}"):
        reasons.append("its name or description suggests a destructive or money-moving action, and no capability "
                       "could be determined")
    out: Dict[str, Any] = {"capabilities": caps, "capability_status": status,
                           "declared_capabilities": text or ["unknown"],
                           "implementation_capabilities": code}
    if reasons:
        out["needs_review"] = "; ".join(reasons)
    return out


def declared(tool: Dict[str, Any]) -> List[str]:
    """Capabilities the definition declares by keyword; `unknown` when none matched (not proof the tool is safe)."""
    return capabilities(tool) or ["unknown"]


def duplicates(tools: List[Dict[str, Any]]) -> List[str]:
    names = [str(t.get("name")) for t in tools]
    return sorted({n for n in names if names.count(n) > 1})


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
        raw = read_bounded_bytes(Path(path), MAX_CONFIG_BYTES)
        data = loads_json(raw.decode("utf-8"))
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


def command(source: Dict[str, Any], base: str) -> Tuple[List[str], Dict[str, str], Tuple[str, ...]]:
    """The exact argv that will be started for `source` (container wrapping included), its env and passed names."""
    argv, env = _resolve(source, base)
    pass_env = tuple(str(n) for n in source.get("pass_env") or ())
    container = [str(a) for a in source.get("container") or []]
    if container:  # `docker run -i --rm IMAGE` + the server command; env goes in by name (`-e NAME`), never in argv
        at = container.index("run") + 1 if "run" in container else len(container)
        names = [*env, *pass_env]
        for n in names:
            if not ENV_NAME_RE.fullmatch(n):
                raise PinError(f"invalid environment variable name {n!r}")
        argv = container[:at] + [x for n in names for x in ("-e", n)] + container[at:] + argv
    return argv, env, pass_env


def consent(sources: Dict[str, Dict[str, Any]], base: str, origin: str, allow_exec: bool) -> bool:
    """Print every command a repository file asks us to start, then start them only with --allow-exec or a `y`
    typed at a terminal. A config or lockfile in a cloned repository is untrusted input: running it is running
    the repository's code."""
    import shlex
    import sys

    print(f"vibeaudit: {printable(origin, 200)} asks to start these commands on this machine:", file=sys.stderr)
    for label, source in sources.items():
        try:
            argv = command(source, base)[0]
        except PinError as e:
            argv = [f"<{e}>"]
        print(f"  {printable(label, 200)}: {printable(shlex.join(argv), 2000)}", file=sys.stderr)
    if allow_exec:
        return True
    if not (sys.stdin and sys.stdin.isatty()):
        print("vibeaudit: not starting them: pass --allow-exec to run commands from a config or lockfile "
              "(no terminal to ask)", file=sys.stderr)
        return False
    sys.stderr.write("Start them? [y/N] ")
    sys.stderr.flush()
    if sys.stdin.readline().strip().lower() in ("y", "yes"):
        return True
    print("vibeaudit: not started (pass --allow-exec to skip this question)", file=sys.stderr)
    return False


def _fetch(source: Dict[str, Any], base: str, timeout: float) -> Dict[str, Any]:
    argv, env, pass_env = command(source, base)
    try:
        return mcp_probe.probe_stdio(argv, timeout=timeout, env=env or None,
                                     inherit_env=bool(source.get("inherit_env")), pass_env=pass_env)
    except mcp_probe.McpProbeError as e:
        raise PinError(f"{' '.join(argv)}: {e}") from None


def _resolve(source: Dict[str, Any], base: str) -> Tuple[List[str], Dict[str, str]]:
    if "config" in source:
        cfg_rel = source["config"]
        if not isinstance(cfg_rel, str) or not cfg_rel.strip():
            raise PinError("invalid MCP config path")
        try:
            _validate_rel_parts(Path(cfg_rel))
            confined = verify_confined_path(Path(base), Path(cfg_rel), must_be_file=True)
        except (PermissionError, OSError, ValueError):
            raise PinError(f"MCP config path escapes lockfile directory or is a symlink: {cfg_rel}") from None
        path = str(confined)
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
        info = _fetch(source, base, timeout)
        impl = implementation(source, base)
        dup = duplicates(info["raw_tools"])
        if dup:
            raise PinError(f"{label}: the manifest lists these tool names more than once: {', '.join(dup)}; "
                           "not pinning an ambiguous manifest")
        si = info.get("server_info") or {}
        servers[label] = {
            "source": source,
            "server": {"name": str(si.get("name") or ""), "version": str(si.get("version") or "")},
            "provenance": provenance(source, base),
            "implementation_inspected": impl is not None,
            "tools": {str(t.get("name")): {"sha256": tool_hash(t), **assess(t, impl),
                                            "review_status": "unreviewed", "definition": t}
                      for t in info["raw_tools"]},
        }
    return {"lockfile_version": 3, "generator": "vibeaudit mcp-pin", "servers": servers}


def shadowing(tools_by_server: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    owners: Dict[str, List[str]] = {}
    for server, names in tools_by_server.items():
        for n in names:
            owners.setdefault(n, []).append(server)
    return [{"tool": n, "servers": sorted(s)} for n, s in sorted(owners.items()) if len(s) > 1]


_TRUST_PROV_FIELDS = {
    "command", "resolved_command", "executable_sha256", "entrypoint_sha256",
    "package_lock", "image", "image_digest", "environment",
}


def _schema_widened(before: Any, after: Any) -> List[str]:
    """Detect schema relaxation: additionalProperties enabled, constraint removal, or new unconstrained string."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return []
    reasons: List[str] = []
    if before.get("additionalProperties") is False and after.get("additionalProperties") is not False:
        reasons.append("additionalProperties relaxed")
    raw_bp = before.get("properties")
    b_props: Dict[str, Any] = raw_bp if isinstance(raw_bp, dict) else {}
    raw_ap = after.get("properties")
    a_props: Dict[str, Any] = raw_ap if isinstance(raw_ap, dict) else {}
    for pname, a_spec in sorted(a_props.items()):
        if not isinstance(a_spec, dict):
            continue
        b_spec = b_props.get(pname)
        if isinstance(b_spec, dict):
            for ckey in ("enum", "pattern", "maxLength"):
                if ckey in b_spec and ckey not in a_spec:
                    reasons.append(f"constraint {ckey} removed on `{pname}`")
        elif a_spec.get("type") == "string" and not any(k in a_spec for k in ("enum", "pattern")):
            reasons.append(f"unconstrained string parameter `{pname}` added")
    return reasons


def compare(pinned: Dict[str, Any], tools: List[Dict[str, Any]], server_info: Dict[str, Any],
            now_prov: Optional[Dict[str, Any]] = None, impl: Optional[Dict[str, List[str]]] = None) -> List[Dict[str, Any]]:
    """The changes between one pinned server and its current tools/list (and provenance, when both sides have one)."""
    changes: List[Dict[str, Any]] = [{"kind": "duplicate", "tool": n} for n in duplicates(tools)]
    old_prov = pinned.get("provenance")
    if isinstance(old_prov, dict) and now_prov is not None:
        for k in sorted(set(old_prov) | set(now_prov)):
            if old_prov.get(k) != now_prov.get(k):
                pchange: Dict[str, Any] = {
                    "kind": "provenance", "field": k,
                    "detail": f"{k} changed: {old_prov.get(k, 'absent')} -> {now_prov.get(k, 'absent')}",
                }
                if k in _TRUST_PROV_FIELDS:
                    if k == "environment":
                        raw_oe = old_prov.get(k)
                        old_env: Dict[str, Any] = raw_oe if isinstance(raw_oe, dict) else {}
                        raw_ne = now_prov.get(k)
                        now_env: Dict[str, Any] = raw_ne if isinstance(raw_ne, dict) else {}
                        widen_env = (not old_env.get("inherit") and now_env.get("inherit")) or bool(
                            set(now_env.get("names") or ()) - set(old_env.get("names") or ())
                        )
                        if widen_env:
                            pchange["trust_escalation"] = ["provenance_changed"]
                            pchange["dangerous"] = True
                    else:
                        pchange["trust_escalation"] = ["provenance_changed"]
                        pchange["dangerous"] = True
                changes.append(pchange)
    now = {str(t.get("name")): t for t in tools}
    old = pinned.get("tools") or {}
    ver = {"name": str(server_info.get("name") or ""), "version": str(server_info.get("version") or "")}
    if ver != pinned.get("server"):
        changes.append({"kind": "server", "detail": f"server {pinned.get('server')} is now {ver}",
                        "trust_escalation": ["provenance_changed"]})
    for name in sorted(set(old) - set(now)):
        changes.append({"kind": "removed", "tool": name})
    for name in sorted(set(now) - set(old)):
        a = assess(now[name], impl)
        caps = a["capabilities"] or ["unknown"]
        changes.append({"kind": "added", "tool": name, "declared_capabilities": caps, "review_status": "unreviewed",
                        "dangerous": bool(a["capabilities"]), "capability_status": a["capability_status"],
                        **({"needs_review": a["needs_review"]} if "needs_review" in a else {})})
    for name in sorted(set(now) & set(old)):
        t, rec = now[name], old[name]
        if tool_hash(t) == rec.get("sha256"):
            continue
        before = rec.get("definition") or {}
        fields = sorted(k for k in set(t) | set(before) if t.get(k) != before.get(k))
        kind = "description" if fields == ["description"] else "schema" if fields == ["inputSchema"] else "definition"
        change: Dict[str, Any] = {"kind": kind, "tool": name, "fields": fields,
                                  "review_status": rec.get("review_status", "unreviewed")}
        was = set(rec.get("capabilities") or rec.get("declared_capabilities") or [])
        new_caps = sorted(set(assess(t, impl)["capabilities"]) - was - {"unknown"})
        if new_caps:
            change["new_capabilities"], change["dangerous"] = new_caps, True
        escalations: List[str] = []
        old_desc = str(before.get("description") or "")
        new_desc = str(t.get("description") or "")
        if mcp_probe.covert(new_desc) and not mcp_probe.covert(old_desc):
            escalations.append("covert_instruction_added")
        raw_oa = before.get("annotations")
        old_ann: Dict[str, Any] = raw_oa if isinstance(raw_oa, dict) else {}
        raw_na = t.get("annotations")
        new_ann: Dict[str, Any] = raw_na if isinstance(raw_na, dict) else {}
        if ((old_ann.get("readOnlyHint") is True and new_ann.get("readOnlyHint") is not True)
                or (old_ann.get("destructiveHint") is not True and new_ann.get("destructiveHint") is True)
                or (old_ann.get("openWorldHint") is False and new_ann.get("openWorldHint") is True)):
            escalations.append("annotation_weakened")
        if _schema_widened(before.get("inputSchema"), t.get("inputSchema")):
            escalations.append("schema_widened")
        if escalations:
            change["trust_escalation"] = escalations
            change["dangerous"] = True
        changes.append(change)
    return changes


def diff(lock: Dict[str, Any], base: str, timeout: float = 15.0) -> Dict[str, Any]:
    servers = lock.get("servers") if isinstance(lock, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise PinError("lockfile has no servers")
    report: Dict[str, Any] = {"servers": {}, "shadowing": [], "trust_changes": []}
    by_config: Dict[str, Dict[str, List[str]]] = {}
    for label, pinned in servers.items():
        source = pinned.get("source") or {}
        info = _fetch(source, base, timeout)
        changes = compare(pinned, info["raw_tools"], info.get("server_info") or {},
                          provenance(source, base), implementation(source, base))
        report["servers"][label] = changes
        for c in changes:
            if c.get("trust_escalation"):
                report["trust_changes"].append({
                    "server": label,
                    "kind": c["kind"],
                    "tool": c.get("tool", ""),
                    "trust_escalation": c["trust_escalation"],
                })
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
            what = {"server": c.get("detail"), "provenance": c.get("detail"), "removed": "tool removed", "added": "tool added",
                    "duplicate": "listed more than once (ambiguous)",
                    "description": "description changed", "schema": "input schema changed",
                    "definition": f"definition changed ({', '.join(c.get('fields', []))})"}[c["kind"]]
            caps = c.get("new_capabilities") or (c.get("declared_capabilities") if c["kind"] == "added" else None)
            danger = (" [capabilities unknown]" if caps == ["unknown"] else
                      f" [DANGEROUS: {', '.join(caps)}]" if caps else "")
            trust = f" [TRUST: {', '.join(c['trust_escalation'])}]" if c.get("trust_escalation") else ""
            was = " (was approved)" if c.get("review_status") == "approved" else ""
            review = f" [needs human review: {c['needs_review']}]" if c.get("needs_review") else ""
            lines.append(f"  {c.get('tool', '') + ': ' if c.get('tool') else ''}{what}{danger}{trust}{was}{review}")
    for s in report["shadowing"]:
        lines.append(f"shadowing in {s['config']}: tool `{s['tool']}` is served by {', '.join(s['servers'])}")
    return "\n".join(printable(ln, 2000) for ln in lines) + "\n"  # names and details are the server's text


def split_command(target: List[str]) -> List[str]:
    """argv from a command typed as one quoted string or as separate words."""
    import shlex

    argv = target if len(target) > 1 else shlex.split(target[0], posix=(os.name != "nt"))
    if os.name == "nt":  # non-POSIX shlex keeps the quotes
        argv = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in argv]
    return argv


def cli_pin(target: List[str], config: Optional[str], output: str, timeout: float, inherit_env: bool = False,
            pass_env: Optional[List[str]] = None, container: str = "", allow_exec: bool = False) -> int:
    import shlex
    import sys

    print(RUN_WARNING, file=sys.stderr)
    run: Dict[str, Any] = {k: v for k, v in (("inherit_env", inherit_env), ("pass_env", sorted(set(pass_env or []))),
                                             ("container", shlex.split(container) if container else [])) if v}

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
            sources = {n: {"config": rel, "server": n, **run} for n in names}
        elif target:
            argv = split_command(target)
            sources = {" ".join(argv): {"command": argv, **run}}
        else:
            raise PinError("pass a server command, or --config FILE (optionally with server names)")
        # a command typed on this command line is consent; one read from a config file is not
        if not consent(sources, base, config or "the command line", allow_exec or not config):
            return 2
        lock = pin(sources, base, timeout)
    except PinError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    if not write_atomic(Path(output), (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode("utf-8"), respect_umask=True):
        print(f"vibeaudit: cannot write {output}", file=sys.stderr)
        return 2
    for label, s in lock["servers"].items():
        print(f"pinned {label}: {len(s['tools'])} tools ({printable(s['server']['name'] or 'unnamed', 80)} {printable(s['server']['version'], 80)})"
              + ("" if s["implementation_inspected"] else "; source not local, capabilities from the definitions only"))
        for name, t in s["tools"].items():
            if t.get("needs_review"):
                print(f"  needs human review: {printable(name)}: {t['needs_review']}")
    if config:
        for s in shadowing({k: list(v["tools"]) for k, v in lock["servers"].items()}):
            print(f"warning: tool `{s['tool']}` is served by {', '.join(s['servers'])} (shadowing)")
    print(f"wrote {output}")
    print("note: a pinned manifest proves the server has not changed since you pinned it, not that it is benign")
    return 0


def cli_diff(lockfile: str, fmt: str, timeout: float, allow_exec: bool = False) -> int:
    import sys

    print(RUN_WARNING, file=sys.stderr)

    try:
        raw = read_bounded_bytes(Path(lockfile), MAX_CONFIG_BYTES)
        lock = loads_json(raw.decode("utf-8"))
        base = os.path.dirname(os.path.abspath(lockfile))
        servers = lock.get("servers") if isinstance(lock, dict) else None
        if isinstance(servers, dict) and not consent({k: v.get("source") or {} for k, v in servers.items()
                                                      if isinstance(v, dict)}, base, lockfile, allow_exec):
            return 2
        report = diff(lock, base, timeout)
    except FileNotFoundError:
        print(f"vibeaudit: no lockfile {lockfile}: pin the servers first with `vibeaudit mcp-pin --config .mcp.json`",
              file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"vibeaudit: cannot read {lockfile}: {e}", file=sys.stderr)
        return 2
    except PinError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if fmt == "json" else render(report))
    return 1 if report["changed"] else 0
