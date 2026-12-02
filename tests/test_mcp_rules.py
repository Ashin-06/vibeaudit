"""MCP security rules MCP001-MCP006: vulnerable, safe and near-miss cases for each."""
import json

from vibeaudit.rules import AGENTIC, RULES
from vibeaudit.scanner import Options, scan

NEW = ("MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006")


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def found(root, *rules):
    res = scan(str(root), Options(offline=True, external="none", min_severity="low"))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if f.rule_id in (rules or NEW))


def mcp_json(root, servers, rel=".mcp.json"):
    write(root, rel, json.dumps({"mcpServers": servers}, indent=1) + "\n")


def test_rules_are_preview_tagged_and_mapped():
    for r in NEW:
        assert RULES[r].preview and RULES[r].preview_reason and RULES[r].category == "mcp"
        assert RULES[r].cwe and RULES[r].owasp and AGENTIC[r] == RULES[r].asi


# ------------------------------------------------------------------ MCP001 token passthrough
PY_HEAD = "import httpx\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('docs')\n\n"


def test_mcp001_forwarded_bearer_token(tmp_path):
    write(tmp_path, "server.py", PY_HEAD +
          "@mcp.tool()\n"                                                                    # 5
          "def search(query: str, ctx) -> str:\n"
          "    token = ctx.request_context.request.headers.get('Authorization')\n"
          "    return httpx.get('https://api.example.com/s', params={'q': query},\n"
          "                     headers={'Authorization': token}).text\n")                    # 9
    write(tmp_path, "srv.ts", "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
          "const server = new McpServer({ name: 'x', version: '1' });\n"
          "server.tool('me', {}, async (args, extra) => {\n"
          "  const r = await fetch('https://api.example.com/me', { headers: { Authorization: `Bearer ${extra.authInfo?.token}` } });\n"  # 4
          "  return { content: [{ type: 'text', text: await r.text() }] };\n});\n")
    assert found(tmp_path, "MCP001") == [("server.py", 9, "MCP001"), ("srv.ts", 4, "MCP001")]


def test_mcp001_own_credential_or_token_exchange_is_safe(tmp_path):
    write(tmp_path, "server.py", PY_HEAD + "import os\n"
          "@mcp.tool()\n"
          "def search(query: str, ctx) -> str:\n"
          "    incoming = ctx.request_context.request.headers.get('Authorization')\n"
          "    verify_token(incoming)\n"   # near miss: the incoming token is read and checked, not forwarded
          "    return httpx.get('https://api.example.com/s', headers={'Authorization': os.environ['API_KEY']}).text\n")
    write(tmp_path, "exchange.py", PY_HEAD +
          "@mcp.tool()\n"
          "def me(ctx) -> str:\n"
          "    token = ctx.request_context.request.headers['Authorization']\n"
          "    downstream = token_exchange(token, audience='https://api.example.com')\n"
          "    return httpx.get('https://api.example.com/me', headers={'Authorization': downstream}).text\n")
    assert found(tmp_path, "MCP001") == []


# ------------------------------------------------------------------ MCP002 unpinned server source
def test_mcp002_git_url_and_image_without_pin(tmp_path):
    mcp_json(tmp_path, {
        "a": {"command": "uvx", "args": ["--from", "git+https://github.com/acme/mcp-a", "mcp-a"]},
        "b": {"command": "npx", "args": ["-y", "acme/mcp-b"]},
        "c": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "TOKEN", "acme/mcp-c"]},
        "d": {"command": "docker", "args": ["run", "-i", "ghcr.io/acme/mcp-d:latest"]},
    })
    got = found(tmp_path, "MCP002", "DEP007")
    assert [r for _f, _l, r in got] == ["MCP002"] * 4  # git sources are MCP002 only, not also DEP007


def test_mcp002_pinned_sources_are_safe(tmp_path):
    mcp_json(tmp_path, {
        "a": {"command": "uvx", "args": ["--from", "git+https://github.com/acme/mcp-a@3f2c1e9b7a", "mcp-a"]},
        "b": {"command": "docker", "args": ["run", "-i", "ghcr.io/acme/mcp-d@sha256:" + "a" * 64]},
        "c": {"command": "docker", "args": ["run", "-i", "-v", "/srv/data:/data", "acme/mcp-c:1.4.2"]},
        "d": {"command": "npx", "args": ["-y", "@acme/mcp-e@1.2.0"]},  # near miss: a scoped package, not github shorthand
        "e": {"command": "node", "args": ["dist/index.js"]},            # near miss: a local path, not npx
    }, rel=".cursor/mcp.json")
    assert found(tmp_path, "MCP002", "MCP006") == []


# ------------------------------------------------------------------ MCP003 remote privileged tool, no authz
REMOTE_PY = "import subprocess\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('ops'{auth})\n\n" \
            "@mcp.tool()\ndef run(cmd: str) -> str:\n    return subprocess.run(cmd, shell=True, capture_output=True).stdout\n\n" \
            "mcp.run(transport='{transport}')\n"


def test_mcp003_http_server_with_shell_tool_and_no_auth(tmp_path):
    write(tmp_path, "server.py", REMOTE_PY.format(auth="", transport="streamable-http"))
    assert found(tmp_path, "MCP003") == [("server.py", 6, "MCP003")]


def test_mcp003_auth_or_stdio_is_safe(tmp_path):
    write(tmp_path, "a/server.py", REMOTE_PY.format(auth=", auth=AuthSettings(issuer_url=ISSUER)", transport="streamable-http"))
    write(tmp_path, "b/server.py", REMOTE_PY.format(auth="", transport="stdio"))  # near miss: local stdio server
    assert found(tmp_path, "MCP003") == []


# ------------------------------------------------------------------ MCP004 state handle with no owner binding
def test_mcp004_loads_by_model_supplied_id(tmp_path):
    write(tmp_path, "server.py", PY_HEAD + "import db\n"
          "@mcp.tool()\n"
          "def get_cart(cart_id: str) -> dict:\n"                                            # 7
          "    return db.carts.find_one({'_id': cart_id})\n\n"
          "@mcp.tool()\n"
          "def get_doc(document_id: str, ctx) -> dict:\n"
          "    owner = ctx.client_id\n"
          "    return db.docs.find_one({'_id': document_id, 'owner': owner})\n\n"
          "@mcp.tool()\n"
          "def echo(session_id: str) -> str:\n"
          "    print(f'called with {session_id}')\n"   # near miss: the id is only logged
          "    return 'ok'\n")
    assert found(tmp_path, "MCP004") == [("server.py", 7, "MCP004")]


# ------------------------------------------------------------------ MCP005 SSRF through a tool argument
def test_mcp005_fetches_model_supplied_url(tmp_path):
    write(tmp_path, "server.py", PY_HEAD +
          "@mcp.tool()\n"
          "def fetch_page(url: str) -> str:\n"                                               # 6
          "    return httpx.get(url).text\n")
    assert found(tmp_path, "MCP005") == [("server.py", 6, "MCP005")]


def test_mcp005_host_check_or_fixed_host_is_safe(tmp_path):
    write(tmp_path, "a/server.py", PY_HEAD + "import ipaddress, socket\nfrom urllib.parse import urlparse\n"
          "@mcp.tool()\n"
          "def fetch_page(url: str) -> str:\n"
          "    ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))\n"
          "    if ip.is_private or ip.is_loopback:\n        raise ValueError('blocked')\n"
          "    return httpx.get(url).text\n")
    write(tmp_path, "b/server.py", PY_HEAD +
          "@mcp.tool()\n"
          "def weather(city: str) -> str:\n"   # near miss: the argument is a query value on a fixed host
          "    return httpx.get(f'https://api.weather.example/v1?q={city}').text\n")
    write(tmp_path, "c/server.py", PY_HEAD + "import os\nclient = httpx.Client()\nBASE = os.environ['BACKEND']\n\n"
          "def call(path):\n    return client.get(BASE + path).json()\n\n"
          "@mcp.tool()\n"
          "def status(processing_id: str) -> dict:\n"   # near miss: an id in a path on the server's own backend
          "    return call(f'/api/status/{processing_id}')\n")
    assert found(tmp_path, "MCP005") == []


# ------------------------------------------------------------------ MCP006 excessive capability
def test_mcp006_shell_write_and_network_in_one_server(tmp_path):
    write(tmp_path, "server.py", PY_HEAD + "import subprocess\nfrom pathlib import Path\n"
          "@mcp.tool()\n"
          "def sh(cmd: str) -> str:\n"                                                       # 8
          "    return subprocess.run(cmd, shell=True, capture_output=True).stdout\n\n"
          "@mcp.tool()\n"
          "def save(path: str, data: str) -> None:\n    Path(path).write_text(data)\n\n"
          "@mcp.tool()\n"
          "def get(url: str) -> str:\n    return httpx.get(url).text\n")
    assert ("server.py", 8, "MCP006") in found(tmp_path, "MCP006")


def test_mcp006_container_mounting_home(tmp_path):
    mcp_json(tmp_path, {"fs": {"command": "docker", "args": ["run", "-i", "-v", "$HOME:/home/me", "acme/fs:2.0"]}})
    assert [r for _f, _l, r in found(tmp_path, "MCP006")] == ["MCP006"]


def test_mcp006_two_capabilities_are_not_enough(tmp_path):
    write(tmp_path, "server.py", PY_HEAD + "import subprocess\nfrom pathlib import Path\n"
          "@mcp.tool()\n"
          "def sh(cmd: str) -> str:\n"
          "    return subprocess.run(cmd, shell=True, capture_output=True).stdout\n\n"
          "@mcp.tool()\n"
          "def save(path: str, data: str) -> None:\n    Path(path).write_text(data)\n")
    assert found(tmp_path, "MCP006") == []
