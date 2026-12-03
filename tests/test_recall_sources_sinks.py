"""Sources and sinks added from the tuned2 advisory misses: each with a vulnerable case, a safe case and a near miss."""
from vibeaudit.scanner import Options, scan


def found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low", include_preview=True))
    assert res.meta.get("internal_errors", []) == []
    return {(f.rule_id, f.line): f for f in res.findings}


# ---- promisify(exec) aliases run a shell
def test_promisified_exec_is_a_shell_sink(tmp_path):
    got = found(tmp_path, {"a.ts": (
        "import { exec, execFile } from 'child_process';\n"
        "import { promisify } from 'util';\n"
        "const execAsync = promisify(exec);\n"
        "const fileAsync = promisify(execFile);\n"
        "export async function run(command: string) {\n"
        "  return await execAsync(command);\n"            # 6: vulnerable
        "}\n"
        "export async function fixed() { return await execAsync('docker --version'); }\n"  # 8: safe
        "export async function noShell(f: string) { return await fileAsync('ls', [f]); }\n"  # 9: near miss
    )})
    assert ("BE002", 6) in got
    assert ("BE002", 8) not in got and ("BE002", 9) not in got


# ---- MCP and agent tool handlers: their arguments are model-chosen
def test_mcp_tool_handler_arguments_reach_a_shell(tmp_path):
    got = found(tmp_path, {"server.ts": (
        "import { exec } from 'child_process';\n"
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        "const server = new McpServer({ name: 'x', version: '1' });\n"
        "server.tool('ping', { host: z.string() }, async ({ host }) => {\n"
        "  exec(`ping -c 1 ${host}`);\n"                  # 5: vulnerable
        "  exec(`uptime ${process.pid}`);\n"              # 6: near miss, not an argument
        "  return { content: [] };\n"
        "});\n"
        "export function notATool(host: string) { exec('ping -c 1 localhost'); }\n"  # 9: safe
    )})
    assert got[("LLM005", 5)].severity == "critical"
    assert ("LLM005", 8) not in got and ("BE002", 8) not in got


def test_ai_sdk_tool_execute_arguments(tmp_path):
    got = found(tmp_path, {"tools.ts": (
        "import { execSync } from 'child_process';\n"
        "export const shell = tool({ description: 'run', parameters: schema,\n"
        "  execute: async ({ cmd }) => execSync(cmd).toString() });\n"   # 3: vulnerable
    )})
    assert ("LLM005", 3) in got


# ---- an argument vector that runs a shell on a string
def test_sh_dash_c_vector(tmp_path):
    got = found(tmp_path, {"pod.ts": (
        "export function podExec(input: { command: string; shell?: string }) {\n"
        "  const shell = input.shell || '/bin/sh';\n"
        "  const a = [shell, '-c', input.command];\n"     # 3: vulnerable
        "  const b = ['sh', '-c', 'ls -la /tmp'];\n"       # 4: safe
        "  const c = ['ls', '-c', input.command];\n"      # 5: near miss, not a shell
        "  return [a, b, c];\n"
        "}\n"
    )})
    assert ("BE002", 3) in got
    assert ("BE002", 4) not in got and ("BE002", 5) not in got


# ---- MCP OAuth client: the server-supplied authorization URL opened through a shell
def test_mcp_oauth_redirect_opened_with_open(tmp_path):
    got = found(tmp_path, {"provider.ts": (
        "import open from 'open';\n"
        "export class P {\n"
        "  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {\n"
        "    await open(authorizationUrl.toString());\n"   # 4: vulnerable
        "  }\n"
        "}\n"
        "export class Q {\n"
        "  async redirectToAuthorization(u: URL): Promise<void> {\n"
        "    if (u.protocol !== 'https:') throw new Error('bad');\n"
        "    await open(u.toString());\n"                  # 10: safe, the scheme is checked
        "  }\n"
        "}\n"
        "export async function docs(port: number) { await open(`http://localhost:${port}`); }\n"  # 13: near miss
    )})
    assert ("BE002", 4) in got
    assert ("BE002", 10) not in got and ("BE002", 13) not in got


# ---- Python: http.server request handlers and low-level MCP call_tool handlers
def test_http_server_handler_request_attributes(tmp_path):
    got = found(tmp_path, {"h.py": (
        "from http.server import BaseHTTPRequestHandler\n"
        "from pathlib import Path\n"
        "from urllib.parse import urlparse\n"
        "ROOT = Path('/srv')\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        path = urlparse(self.path).path\n"
        "        self.wfile.write(open(ROOT / path.lstrip('/'), 'rb').read())\n"   # 8: vulnerable
        "        self.wfile.write(open(ROOT / 'index.html', 'rb').read())\n"      # 9: safe
        "class NotAHandler:\n"
        "    def do_GET(self):\n"
        "        return open(ROOT / self.path, 'rb').read()\n"                   # 12: near miss, not http.server
    )})
    assert got[("BE006", 8)].message.startswith("Request data flows into")
    assert ("BE006", 9) not in got
    assert not got.get(("BE006", 12)) or not got[("BE006", 12)].message.startswith("Request data")


def test_low_level_mcp_call_tool_arguments(tmp_path):
    got = found(tmp_path, {"m.py": (
        "import subprocess\n"
        "from mcp.server import Server\n"
        "app = Server('x')\n"
        "@app.call_tool()\n"
        "async def call_tool(name: str, arguments: dict):\n"
        "    subprocess.run(f\"ping -c 1 {arguments['host']}\", shell=True)\n"   # 6: vulnerable
        "    subprocess.run('uptime', shell=True)\n"                              # 7: safe
        "@app.list_tools()\n"
        "async def list_tools(cursor: str):\n"
        "    subprocess.run(f'echo {cursor}', shell=True)\n"                     # 10: near miss, not a tool call
    )})
    assert got[("LLM005", 6)].severity == "critical"
    assert ("LLM005", 7) not in got and ("LLM005", 10) not in got


# ---- Markdown rendered with raw HTML and no sanitizer
def test_rehype_raw_without_sanitize(tmp_path):
    vulnerable = (
        "import ReactMarkdown from 'react-markdown'\n"
        "import rehypeRaw from 'rehype-raw'\n"
        "export const A = ({ text }) => (\n"
        "  <ReactMarkdown rehypePlugins={[\n"
        "    rehypeRaw,\n"                                 # 5: vulnerable
        "  ]}>{text}</ReactMarkdown>\n"
        ")\n"
    )
    got = found(tmp_path / "v", {"a.tsx": vulnerable})
    assert ("FE001", 5) in got
    safe = vulnerable.replace("import rehypeRaw from 'rehype-raw'\n",
                              "import rehypeRaw from 'rehype-raw'\nimport rehypeSanitize from 'rehype-sanitize'\n")
    assert not [k for k in found(tmp_path / "s", {"a.tsx": safe}) if k[0] == "FE001"]
    near = "import rehypeRaw from 'rehype-raw'\nexport const plugins = { raw: rehypeRaw }\n"  # named, not used to render
    assert not [k for k in found(tmp_path / "n", {"a.tsx": near}) if k[0] == "FE001"]


def test_shelljs_exec(tmp_path):
    got = found(tmp_path, {"w.ts": (
        "import shell from 'shelljs'\n"
        "export function transcribe(file: string) {\n"
        "  const command = `./main -f ${file}`\n"
        "  shell.exec(command)\n"                        # 4: vulnerable
        "  shell.exec('make -j')\n"                      # 5: safe
        "  shell.cd(file)\n"                             # 6: near miss, not exec
        "}\n"
    )})
    assert ("BE002", 4) in got
    assert ("BE002", 5) not in got and ("BE002", 6) not in got
    near = found(tmp_path / "n", {"b.ts": (
        "import shell from 'shelljs'\n"
        "export function build(withCuda: boolean) {\n"
        "  const configure = cmakeCommand(withCuda)\n"
        "  shell.exec(configure)\n"                      # 4: a command from a helper, not built from the argument
        "}\n"
    )})
    assert ("BE002", 4) not in near



# ---- Python: calls on class instances, starred tuples, and a confinement helper whose root is tainted
RUNNER = (
    "import subprocess\n"
    "class Runner:\n"
    "    def run(self, name, quiet=True):\n"
    "        args = name, quiet\n"
    "        return self._exec(*args)\n"
    "    def _exec(self, name, quiet):\n"
    "        return subprocess.run(f'stat {name}', shell=True)\n"      # 7: the sink
)


def _flask(body):
    return "from flask import Flask, request\nfrom pkg.runner import Runner\napp = Flask(__name__)\n" \
           "@app.get('/a')\ndef a():\n" + body + "    return 'ok'\n"


def test_method_on_a_bound_instance_and_starred_tuple(tmp_path):
    got = found(tmp_path, {"pkg/__init__.py": "", "pkg/runner.py": RUNNER,
                           "app.py": _flask("    r = Runner()\n    r.run(request.args['n'])\n")})
    assert got[("BE002", 7)].message.startswith("Request data flows into")


def test_method_on_a_fresh_instance(tmp_path):
    got = found(tmp_path, {"pkg/__init__.py": "", "pkg/runner.py": RUNNER,
                           "app.py": _flask("    Runner().run(request.args['n'])\n")})
    assert got[("BE002", 7)].message.startswith("Request data flows into")


def test_instance_methods_safe_and_near_miss(tmp_path):
    safe = found(tmp_path / "s", {"pkg/__init__.py": "", "pkg/runner.py": RUNNER,
                                  "app.py": _flask("    Runner().run('fixed')\n")})
    assert not safe.get(("BE002", 7)) or not safe[("BE002", 7)].message.startswith("Request data")
    near = found(tmp_path / "n", {"pkg/__init__.py": "", "pkg/runner.py": RUNNER,  # a factory function, not a class
                                  "app.py": _flask("    r = make_runner()\n    r.run(request.args['n'])\n")})
    assert not near.get(("BE002", 7)) or not near[("BE002", 7)].message.startswith("Request data")


def test_confinement_helper_with_a_caller_chosen_root(tmp_path):
    got = found(tmp_path, {"paths.py": (
        "from pathlib import Path\n"
        "def safe_path(p, workdir):\n"
        "    base = Path(workdir).resolve()\n"
        "    resolved = (base / p).resolve()\n"
        "    resolved.relative_to(base)\n"
        "    return resolved\n"
    ), "app.py": (
        "from flask import Flask, request\n"
        "from paths import safe_path\n"
        "app = Flask(__name__)\n"
        "ROOT = '/srv/data'\n"
        "@app.get('/b')\n"
        "def b():\n"
        "    good = safe_path(request.args['p'], ROOT)\n"
        "    bad = safe_path(request.args['p'], request.args['root'])\n"
        "    x = open(good).read()\n"                     # 9: safe, a fixed root
        "    y = open(bad).read()\n"                      # 10: vulnerable, the caller picks the root
        "    z = open(safe_path('a.txt', request.args['root'])).read()\n"  # 11: near miss shape, root still tainted
        "    return x + y + z\n"
    )})
    assert ("BE006", 10) in got and ("BE006", 11) in got
    assert ("BE006", 9) not in got
