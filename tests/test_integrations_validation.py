"""Integration validation tests (VA-010): GitLab CI, CircleCI/GitHub templates, VS Code manifest, and LSP JSON-RPC."""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from vibeaudit import __version__, cli, init, lsp, store

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_gitlab_ci_template_and_report_artifacts(tmp_path):
    yaml = pytest.importorskip("yaml")
    gl_path = REPO_ROOT / "ci" / "gitlab-ci.yml"
    doc = yaml.safe_load(gl_path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert doc["variables"]["VIBEAUDIT_VERSION"] == f"v{__version__}"
    job = doc["vibeaudit"]
    assert job["stage"] == "test"
    assert "image" in job and "rules" in job and "script" in job
    reports = job["artifacts"]["reports"]
    assert reports["codequality"] == "gl-code-quality-report.json"
    assert reports["junit"] == "vibeaudit-junit.xml"

    # Generate the exact GitLab CI report artifacts on a vulnerable sample app.
    app = tmp_path / "app"
    app.mkdir()
    (app / "app.py").write_text("import os\ndef f(x):\n    os.system(x)\n", encoding="utf-8")
    cc_out = tmp_path / "gl-code-quality-report.json"
    junit_out = tmp_path / "vibeaudit-junit.xml"
    rc = cli.main([
        "scan", str(app), "--offline", "--external", "none", "--no-cache", "--fail-on", "none",
        "--report", f"codeclimate:{cc_out}",
        "--report", f"junit:{junit_out}",
        "-q",
    ])
    assert rc == 0
    cc = store.loads_json(cc_out.read_text(encoding="utf-8"))
    assert isinstance(cc, list)
    for item in cc:
        assert {"description", "check_name", "fingerprint", "severity", "location"} <= set(item)
    tree = ET.fromstring(junit_out.read_text(encoding="utf-8"))
    assert tree.tag in ("testsuites", "testsuite")


def test_init_templates_valid_and_pinned(tmp_path):
    yaml = pytest.importorskip("yaml")
    for ci_kind, rel in (
        ("github", ".github/workflows/vibeaudit.yml"),
        ("gitlab", ".gitlab-ci.yml"),
        ("circleci", ".circleci/config.yml"),
    ):
        proj = tmp_path / ci_kind
        proj.mkdir()
        (proj / "app.py").write_text("print('hi')\n", encoding="utf-8")
        res = init.run(proj, ci=ci_kind, hook=True, force=True)
        assert rel in res["created"]
        text = (proj / rel).read_text(encoding="utf-8")
        assert __version__ in text
        parsed = yaml.safe_load(text)
        assert isinstance(parsed, dict)


def test_vscode_manifest_security_and_syntax():
    pkg = json.loads((REPO_ROOT / "editors" / "vscode" / "package.json").read_text(encoding="utf-8"))
    assert pkg["capabilities"]["untrustedWorkspaces"]["supported"] is False
    props = pkg["contributes"]["configuration"]["properties"]
    assert props["vibeaudit.serverCommand"]["scope"] == "machine"
    assert props["vibeaudit.serverArgs"]["scope"] == "machine"
    node = shutil.which("node")
    if node:
        for script in ("extension.js", "server.js"):
            ext = REPO_ROOT / "editors" / "vscode" / script
            proc = subprocess.run([node, "--check", str(ext)], capture_output=True, text=True, timeout=15, check=False)
            assert proc.returncode == 0, proc.stderr


def test_vscode_server_resolution_fallbacks():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    server_js = str(REPO_ROOT / "editors" / "vscode" / "server.js")
    script = r"""
const assert = require("assert");
const srv = require(process.argv[1]);

(async () => {
  // 1. Custom serverCommand returns configured directly without probing.
  let probed = false;
  const custom = await srv.resolveServer(
    { rawCommand: "/opt/custom/vibeaudit", rawArgs: ["lsp", "--foo"] },
    { probe: async () => { probed = true; return false; } }
  );
  assert.deepStrictEqual(custom, { command: "/opt/custom/vibeaudit", args: ["lsp", "--foo"], source: "configured" });
  assert.strictEqual(probed, false);

  // 2. Default returns source "path" when vibeaudit --version succeeds.
  const onPath = await srv.resolveServer(
    {},
    {
      platform: "linux",
      homeDir: "/home/u",
      env: {},
      isFile: () => false,
      readdir: () => [],
      probe: async (cmd, args) => cmd === "vibeaudit" && args[0] === "--version",
    }
  );
  assert.deepStrictEqual(onPath, { command: "vibeaudit", args: ["lsp"], source: "path" });

  // 3a. Windows user scripts: picks Python312 over Python39.
  const winPy39 = "C:\\Users\\u\\AppData\\Local\\Programs\\Python\\Python39\\Scripts\\vibeaudit.exe";
  const winPy312 = "C:\\Users\\u\\AppData\\Local\\Programs\\Python\\Python312\\Scripts\\vibeaudit.exe";
  const winCalls = [];
  const winScript = await srv.resolveServer(
    {},
    {
      platform: "win32",
      homeDir: "C:\\Users\\u",
      env: { LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local", APPDATA: "C:\\Users\\u\\AppData\\Roaming" },
      readdir: (d) => (d.endsWith("Programs\\Python") ? ["Python39", "Python312", "Other"] : []),
      isFile: (p) => p === winPy39 || p === winPy312,
      probe: async (cmd) => { winCalls.push(cmd); return cmd === winPy312 || cmd === winPy39; },
    }
  );
  assert.deepStrictEqual(winScript, { command: winPy312, args: ["lsp"], source: "user-scripts" });
  assert.strictEqual(winCalls[0], "vibeaudit");
  assert.strictEqual(winCalls[1], winPy312);

  // 3b. POSIX user scripts: finds ~/.local/bin/vibeaudit.
  const posixBin = "/home/u/.local/bin/vibeaudit";
  const posixScript = await srv.resolveServer(
    {},
    {
      platform: "linux",
      homeDir: "/home/u",
      env: {},
      readdir: () => [],
      isFile: (p) => p === posixBin,
      probe: async (cmd) => cmd === posixBin,
    }
  );
  assert.deepStrictEqual(posixScript, { command: posixBin, args: ["lsp"], source: "user-scripts" });

  // 4a. Windows python fallback: python then py -3.
  const winPy = await srv.resolveServer(
    {},
    {
      platform: "win32",
      homeDir: "C:\\Users\\u",
      env: {},
      readdir: () => [],
      isFile: () => false,
      probe: async (cmd, args) => cmd === "python" && args.join(" ") === "-m vibeaudit --version",
    }
  );
  assert.deepStrictEqual(winPy, { command: "python", args: ["-m", "vibeaudit", "lsp"], source: "python-module" });

  const winPyLauncher = await srv.resolveServer(
    {},
    {
      platform: "win32",
      homeDir: "C:\\Users\\u",
      env: {},
      readdir: () => [],
      isFile: () => false,
      probe: async (cmd, args) => cmd === "py" && args.join(" ") === "-3 -m vibeaudit --version",
    }
  );
  assert.deepStrictEqual(winPyLauncher, { command: "py", args: ["-3", "-m", "vibeaudit", "lsp"], source: "python-module" });

  // 4b. POSIX python fallback: python3 -m vibeaudit lsp.
  const posixPy = await srv.resolveServer(
    {},
    {
      platform: "linux",
      homeDir: "/home/u",
      env: {},
      readdir: () => [],
      isFile: () => false,
      probe: async (cmd, args) => cmd === "python3" && args.join(" ") === "-m vibeaudit --version",
    }
  );
  assert.deepStrictEqual(posixPy, { command: "python3", args: ["-m", "vibeaudit", "lsp"], source: "python-module" });

  // 5. Nothing succeeds -> null.
  const missing = await srv.resolveServer(
    {},
    {
      platform: "linux",
      homeDir: "/home/u",
      env: {},
      readdir: () => [],
      isFile: () => false,
      probe: async () => false,
    }
  );
  assert.strictEqual(missing, null);

  // 6. DOCUMENT_SELECTOR has all 17 language IDs plus glob fallback.
  assert.strictEqual(srv.LANGUAGES.length, 17);
  for (const lang of srv.LANGUAGES) {
    assert.ok(srv.DOCUMENT_SELECTOR.some((s) => s.scheme === "file" && s.language === lang), `missing ${lang}`);
  }
  const glob = srv.DOCUMENT_SELECTOR.find((s) => s.scheme === "file" && typeof s.pattern === "string");
  assert.ok(glob, "missing glob selector");
  for (const ext of ["vue", "svelte", "kt", "kts", "ex", "exs"]) {
    assert.ok(glob.pattern.includes(ext), `glob missing ${ext}`);
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
"""
    proc = subprocess.run([node, "-e", script, server_js], capture_output=True, text=True, timeout=15, check=False)
    assert proc.returncode == 0, proc.stderr or proc.stdout


def _lsp_frames(buf: io.BytesIO) -> list[dict]:
    data = buf.getvalue()
    out: list[dict] = []
    pos = 0
    while pos < len(data):
        sep = data.find(b"\r\n\r\n", pos)
        if sep < 0:
            break
        header = data[pos:sep].decode("ascii")
        length = int(header.split("Content-Length:", 1)[1].splitlines()[0].strip())
        start = sep + 4
        out.append(json.loads(data[start:start + length].decode("utf-8")))
        pos = start + length
    return out


def test_lsp_end_to_end_initialize_diagnostics_code_action_shutdown(tmp_path):
    app = tmp_path / "client.py"
    code = "import requests\nresp = requests.get('https://example.com/data')\n"
    app.write_text(code, encoding="utf-8", newline="\n")
    uri = app.as_uri()
    out_buf = io.BytesIO()
    srv = lsp.Server(out_buf)

    srv.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"rootUri": tmp_path.as_uri()},
    })
    srv.handle({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": uri, "languageId": "python", "version": 1, "text": code}},
    })
    srv.scan()
    srv.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/codeAction",
        "params": {
            "textDocument": {"uri": uri},
            "range": {"start": {"line": 1, "character": 0}, "end": {"line": 1, "character": 20}},
            "context": {"diagnostics": []},
        },
    })
    srv.handle({"jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": None})

    frames = _lsp_frames(out_buf)
    by_id = {f["id"]: f for f in frames if "id" in f}
    assert "capabilities" in by_id[1]["result"]
    assert isinstance(by_id[2]["result"], list)
    assert by_id[3]["result"] is None
    diags = [f for f in frames if f.get("method") == "textDocument/publishDiagnostics"]
    assert any("REL001" in json.dumps(d) for d in diags)
