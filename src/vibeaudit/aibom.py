"""AI Bill of Materials (AI-BOM) collector and CycloneDX 1.6 JSON renderer."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from . import feed
from .files import Project
from .guard import finditer
from .sbom import envelope, timestamp
from .store import loads_json

MODEL_ASSIGN = re.compile(
    r"""(?:\bmodel(?:_id|_name|Id|Name)?\b|["']model(?:_id|_name|Id|Name)?["'])\s*[:=]\s*["']([a-zA-Z0-9][a-zA-Z0-9.:/_-]{2,78})["']"""
)
MCP_FILES = (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json")
PROMPT_NAMES = ("CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md")
AI_STACK_NAMES = {"OpenAI SDK", "Anthropic SDK", "Google GenAI SDK", "LangChain", "LlamaIndex", "LiteLLM", "CrewAI", "Vercel AI SDK", "MCP"}


MODEL_ARTIFACT_EXTS = (".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".safetensors", ".gguf", ".onnx", ".h5", ".pb")
UNSAFE_ARTIFACT_EXTS = frozenset({".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib"})
TORCH_LOAD_RE = re.compile(r"\btorch\s*\.\s*load\s*\(([^)\n]{0,200})\)")
TRUST_REMOTE_CODE_RE = re.compile(r"\btrust_remote_code\s*=\s*True\b")
PICKLE_MODEL_RE = re.compile(r"(?i)\b(?:pickle|joblib)\s*\.\s*load\s*\([^)\n]{0,160}(?:model|weight|ckpt|checkpoint|pkl|joblib)")


def _pinned_mcp_names(project: Project) -> set[str]:
    pinned: set[str] = set()
    for sf in project.files:
        if sf.rel.rsplit("/", 1)[-1] == "mcp-manifest.lock.json" and sf.text:
            try:
                doc = loads_json(sf.text)
            except ValueError:
                continue
            servers = doc.get("servers") if isinstance(doc, dict) else None
            if isinstance(servers, dict):
                pinned.update(str(k) for k in servers.keys())
    return pinned


def _model_artifacts(project: Project) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    root = project.root
    for dirpath, dirnames, filenames in __import__("os").walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "venv", "__pycache__")]
        for fname in filenames:
            low = fname.lower()
            ext = next((e for e in MODEL_ARTIFACT_EXTS if low.endswith(e)), "")
            if not ext:
                continue
            from pathlib import Path as _Path

            rel = (_Path(dirpath) / fname).relative_to(root).as_posix()
            items.append({"file": rel, "format": ext, "unsafe_format": ext in UNSAFE_ARTIFACT_EXTS})
    return sorted(items, key=lambda x: x["file"])


def _unsafe_loaders_in_file(sf) -> List[Dict[str, Any]]:
    if sf.kind != "py" or not sf.text or sf.is_test:
        return []
    hits: List[Dict[str, Any]] = []
    for m in finditer(TORCH_LOAD_RE, sf.text):
        if "weights_only=True" not in m.group(1) and "weights_only = True" not in m.group(1):
            hits.append({"file": sf.rel, "line": sf.line_at(m.start()), "kind": "torch.load without weights_only=True"})
    for m in finditer(TRUST_REMOTE_CODE_RE, sf.text):
        hits.append({"file": sf.rel, "line": sf.line_at(m.start()), "kind": "trust_remote_code=True"})
    for m in finditer(PICKLE_MODEL_RE, sf.text):
        hits.append({"file": sf.rel, "line": sf.line_at(m.start()), "kind": "unsafe pickle/joblib model load"})
    return hits


def collect(project: Project, stack: List[str]) -> Dict[str, Any]:
    """Collect AI providers, models, model artifacts, unsafe loaders, MCP servers (with pin status), and prompt files."""
    retired = set(feed.sunsets().keys())
    try:
        from importlib import resources

        raw_ret = resources.files("vibeaudit").joinpath("data", "retired_models.txt").read_text(encoding="utf-8")
        for line in raw_ret.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                retired.add(line)
    except (OSError, ValueError):
        pass

    def is_retired(mid: str) -> bool:
        for pat in retired:
            if pat.endswith("*") and mid.startswith(pat[:-1]):
                return True
            if mid == pat:
                return True
        return False

    pinned_mcp = _pinned_mcp_names(project)
    models: Dict[str, Dict[str, Any]] = {}
    mcp_servers: Dict[str, Dict[str, Any]] = {}
    prompt_files: List[str] = []
    unsafe_loaders: List[Dict[str, Any]] = []

    for sf in project.files:
        if sf.text is None or sf.is_test:
            continue
        unsafe_loaders.extend(_unsafe_loaders_in_file(sf))
        base = sf.rel.rsplit("/", 1)[-1]
        if base in PROMPT_NAMES or sf.rel.endswith(".github/copilot-instructions.md"):
            prompt_files.append(sf.rel)
        if base in MCP_FILES or sf.rel.endswith((".cursor/mcp.json", ".vscode/mcp.json")):
            try:
                doc = loads_json(sf.text)
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                servers = doc.get("mcpServers") or doc.get("servers") or {}
                if isinstance(servers, dict):
                    for sname, cfg in servers.items():
                        cmd = cfg.get("command", "") if isinstance(cfg, dict) else ""
                        url = cfg.get("url", "") if isinstance(cfg, dict) else ""
                        mcp_servers.setdefault(str(sname), {
                            "name": str(sname),
                            "file": sf.rel,
                            "transport": "stdio" if cmd else "http",
                            "target": str(cmd or url)[:120],
                            "pinned": str(sname) in pinned_mcp,
                        })
        if sf.kind in ("py", "js", "yaml", "json", "toml") and "model" in sf.text:
            for m in finditer(MODEL_ASSIGN, sf.text):
                mid = m.group(1)
                if "/" in mid and mid.startswith(("http", "./", "../", "/")):
                    continue
                if mid.lower() in ("default", "auto", "none", "true", "false", "model", "gpt", "custom"):
                    continue
                entry = models.setdefault(mid, {"id": mid, "retired": is_retired(mid), "locations": []})
                loc = f"{sf.rel}:{sf.line_at(m.start())}"
                if loc not in entry["locations"] and len(entry["locations"]) < 10:
                    entry["locations"].append(loc)

    return {
        "providers": [s for s in stack if s in AI_STACK_NAMES],
        "models": sorted(models.values(), key=lambda x: x["id"]),
        "model_artifacts": _model_artifacts(project),
        "unsafe_model_loaders": unsafe_loaders,
        "mcp_servers": sorted(mcp_servers.values(), key=lambda x: x["name"]),
        "prompt_files": sorted(set(prompt_files)),
    }


def render(res) -> str:
    """Render a CycloneDX 1.6 JSON AI Bill of Materials for the audited project."""
    inv = res.meta.get("ai_inventory")
    if inv is None:
        inv = collect(Project(Path(res.root), ignore_file=not bool(res.meta.get("no_config"))), res.meta.get("stack") or [])
    components: List[Dict[str, Any]] = []
    for p in inv.get("providers", []):
        components.append({"type": "library", "name": p, "properties": [{"name": "vibeaudit:ai:kind", "value": "sdk"}]})
    for m in inv.get("models", []):
        props = [
            {"name": "vibeaudit:ai:retired", "value": "true" if m.get("retired") else "false"},
            {"name": "vibeaudit:ai:locations", "value": ", ".join(m.get("locations", []))},
        ]
        components.append({"type": "machine-learning-model", "name": m["id"], "properties": props})
    for art in inv.get("model_artifacts", []):
        components.append({
            "type": "machine-learning-model",
            "name": art["file"],
            "properties": [
                {"name": "vibeaudit:ai:kind", "value": "artifact"},
                {"name": "vibeaudit:ai:format", "value": art.get("format", "")},
                {"name": "vibeaudit:ai:unsafe-format", "value": "true" if art.get("unsafe_format") else "false"},
            ],
        })
    for ldr in inv.get("unsafe_model_loaders", []):
        components.append({
            "type": "data",
            "name": f"{ldr['file']}:{ldr['line']}",
            "properties": [
                {"name": "vibeaudit:ai:kind", "value": "unsafe-model-loader"},
                {"name": "vibeaudit:ai:detail", "value": ldr.get("kind", "")},
            ],
        })
    services = [{
        "name": s["name"],
        "properties": [
            {"name": "vibeaudit:mcp:file", "value": s.get("file", "")},
            {"name": "vibeaudit:mcp:transport", "value": s.get("transport", "")},
            {"name": "vibeaudit:mcp:pinned", "value": "true" if s.get("pinned") else "false"},
        ],
    } for s in inv.get("mcp_servers", [])]
    for pf in inv.get("prompt_files", []):
        components.append({"type": "data", "name": pf, "properties": [{"name": "vibeaudit:ai:kind", "value": "agent-instructions"}]})
    root = Path(res.root)
    return envelope(root.name or "project", timestamp(root), {"components": components, **({"services": services} if services else {})})
