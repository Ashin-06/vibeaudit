"""Labelled MCP security regression corpus (VA-005): positive and negative cases for MCP001-MCP008."""
from __future__ import annotations

import hashlib
import json

from vibeaudit import aibom, attackgraph, authflow, mcpscan, scanner
from vibeaudit.files import Project
from vibeaudit.model import Finding


def _scan_mcp(tmp_path, files: dict[str, str]) -> set[str]:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
    proj = Project(tmp_path)
    hits: set[str] = set()

    def add(_sf, _line, rule, _msg, **_kw):
        hits.add(rule)

    mcpscan.run(proj, add)
    authflow._mcp_auth_optional(proj, add)
    for sf in proj.files:
        if sf.rel.endswith(".mcp.json") and sf.text:
            doc = json.loads(sf.text)
            for name, cfg in (doc.get("mcpServers") or {}).items():
                mcpscan.config_server(sf, name, cfg.get("command", ""), cfg.get("args", []), add)
    return hits


def test_mcp001_token_passthrough_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp001_pos"), {
        "server.py": (
            "import requests\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('proxy')\n"
            "@mcp.tool()\n"
            "def call_api(request, path: str) -> str:\n"
            "    tok = request.headers.get('authorization')\n"
            "    return requests.get('https://api.example.com/' + path, headers={'Authorization': tok}, timeout=10).text\n"
        )
    })
    assert "MCP001" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp001_neg"), {
        "server.py": (
            "import requests\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('proxy')\n"
            "def token_exchange(raw):\n"
            "    return 'exchanged-' + raw\n"
            "@mcp.tool()\n"
            "def call_api(request, path: str) -> str:\n"
            "    tok = token_exchange(request.headers.get('authorization'))\n"
            "    return requests.get('https://api.example.com/' + path, headers={'Authorization': tok}, timeout=10).text\n"
        )
    })
    assert "MCP001" not in neg


def test_mcp002_unpinned_server_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp002_pos"), {
        ".mcp.json": json.dumps({
            "mcpServers": {"bad": {"command": "docker", "args": ["run", "--rm", "ghcr.io/org/srv:latest"]}}
        })
    })
    assert "MCP002" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp002_neg"), {
        ".mcp.json": json.dumps({
            "mcpServers": {"good": {"command": "docker", "args": ["run", "--rm", "ghcr.io/org/srv@sha256:" + "a" * 64]}}
        })
    })
    assert "MCP002" not in neg


def test_mcp003_remote_auth_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp003_pos"), {
        "server.py": (
            "import subprocess\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('ops')\n"
            "@mcp.tool()\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run([cmd], capture_output=True, text=True, timeout=10).stdout\n"
            "mcp.run(transport='streamable-http')\n"
        )
    })
    assert "MCP003" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp003_neg"), {
        "server.py": (
            "import subprocess\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('ops', auth=my_verifier)\n"
            "@mcp.tool()\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    if not has_permission('ops:exec'):\n"
            "        raise PermissionError('denied')\n"
            "    return subprocess.run([cmd], capture_output=True, text=True, timeout=10).stdout\n"
            "mcp.run(transport='streamable-http')\n"
        )
    })
    assert "MCP003" not in neg


def test_mcp004_state_handle_authz_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp004_pos"), {
        "server.py": (
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('docs')\n"
            "@mcp.tool()\n"
            "def read_doc(document_id: str) -> str:\n"
            "    doc = db.get(document_id)\n"
            "    return str(doc)\n"
        )
    })
    assert "MCP004" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp004_neg"), {
        "server.py": (
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('docs')\n"
            "@mcp.tool()\n"
            "def read_doc(document_id: str) -> str:\n"
            "    owner = current_user()\n"
            "    doc = db.get(document_id, owner=owner)\n"
            "    return str(doc)\n"
        )
    })
    assert "MCP004" not in neg


def test_mcp005_ssrf_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp005_pos"), {
        "server.py": (
            "import requests\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('web')\n"
            "@mcp.tool()\n"
            "def fetch_url(url: str) -> str:\n"
            "    return requests.get(url, timeout=5).text\n"
        )
    })
    assert "MCP005" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp005_neg"), {
        "server.py": (
            "import ipaddress, requests\n"
            "from urllib.parse import urlparse\n"
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('web')\n"
            "@mcp.tool()\n"
            "def fetch_url(url: str) -> str:\n"
            "    ip = ipaddress.ip_address(urlparse(url).hostname)\n"
            "    if ip.is_private:\n"
            "        raise ValueError('blocked')\n"
            "    return requests.get(url, timeout=5).text\n"
        )
    })
    assert "MCP005" not in neg


def test_mcp006_excessive_capability_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp006_pos"), {
        ".mcp.json": json.dumps({
            "mcpServers": {"fs": {"command": "docker", "args": ["run", "-v", "/:/host", "ghcr.io/org/srv:1.0"]}}
        })
    })
    assert "MCP006" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp006_neg"), {
        ".mcp.json": json.dumps({
            "mcpServers": {"fs": {"command": "docker", "args": ["run", "-v", "/srv/app/data:/data", "ghcr.io/org/srv:1.0"]}}
        })
    })
    assert "MCP006" not in neg


def test_mcp007_unauth_bind_all_positive_and_negative(tmp_path_factory):
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp007_pos"), {
        "server.py": (
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('srv')\n"
            "mcp.run(transport='sse', host='0.0.0.0', port=8000)\n"
        )
    })
    assert "MCP007" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp007_neg"), {
        "server.py": (
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('srv', auth=verifier)\n"
            "mcp.run(transport='sse', host='0.0.0.0', port=8000)\n"
        )
    })
    assert "MCP007" not in neg


def test_mcp008_lockfile_drift_positive_and_negative(tmp_path_factory):
    good_code = "print('v1')\n"
    good_sha = hashlib.sha256(good_code.encode("utf-8")).hexdigest()
    pos = _scan_mcp(tmp_path_factory.mktemp("mcp008_pos"), {
        "srv.py": "print('tampered')\n",
        ".mcp.json": json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["srv.py"]}}}),
        "mcp-manifest.lock.json": json.dumps({
            "servers": {"demo": {"source": {"config": ".mcp.json", "server": "demo", "command": ["python", "srv.py"]},
                                 "provenance": {"entrypoint_sha256": good_sha}}}
        }),
    })
    assert "MCP008" in pos

    neg = _scan_mcp(tmp_path_factory.mktemp("mcp008_neg"), {
        "srv.py": good_code,
        ".mcp.json": json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["srv.py"]}}}),
        "mcp-manifest.lock.json": json.dumps({
            "servers": {"demo": {"source": {"config": ".mcp.json", "server": "demo", "command": ["python", "srv.py"]},
                                 "provenance": {"entrypoint_sha256": good_sha}}}
        }),
    })
    assert "MCP008" not in neg


def test_aibom_attackgraph_and_confirmed_priority(tmp_path):
    (tmp_path / "model.pt").write_bytes(b"fake")
    (tmp_path / "safe.safetensors").write_bytes(b"fake")
    (tmp_path / "load.py").write_text(
        "import torch\n"
        "m = torch.load('model.pt')\n"
        "from transformers import AutoModel\n"
        "AutoModel.from_pretrained('org/m', trust_remote_code=True)\n",
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"pinned_s": {"command": "python"}, "unpinned_s": {"command": "node"}}}), encoding="utf-8")
    (tmp_path / "mcp-manifest.lock.json").write_text(json.dumps({"servers": {"pinned_s": {}}}), encoding="utf-8")
    proj = Project(tmp_path)
    inv = aibom.collect(proj, ["MCP"])
    assert {a["file"]: a["unsafe_format"] for a in inv["model_artifacts"]} == {"model.pt": True, "safe.safetensors": False}
    assert len(inv["unsafe_model_loaders"]) == 2
    assert {s["name"]: s["pinned"] for s in inv["mcp_servers"]} == {"pinned_s": True, "unpinned_s": False}

    f_conf = Finding("BE001", "app.py", 10, "SQLi", "medium")
    f_conf.confirmed = "probe proved SQLi"
    f_plain = Finding("BE001", "app.py", 20, "SQLi", "medium")
    scanner.prioritise([f_conf, f_plain], [])
    assert f_conf.priority == "P0"
    assert f_plain.priority == "P2"

    mcp_f = Finding("MCP007", "server.py", 3, "Unauthenticated MCP server", "high", fingerprint="abc123")
    graph = attackgraph.build([mcp_f], [])
    assert any(p["steps"][0]["title"].startswith("mcp server") for p in graph["paths"])
