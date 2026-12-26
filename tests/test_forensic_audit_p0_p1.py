"""Forensic audit P0/P1 regression suite (VA-01 through VA-15 and MCP workspace-root trust)."""
from __future__ import annotations

import io
import json
import shlex
from pathlib import Path

from vibeaudit import authzmodel, jsscan, mcp_probe, mcp_server, probe, pyscan, scanner
from vibeaudit.files import Project
from vibeaudit.model import Finding, Route, make_evidence
from vibeaudit.verify import CONFIRMED, INCONCLUSIVE, REFUTED, Verifier


# --------------------------------------------------------------------- VA-01
def _py_rules(tmp_path: Path, code: str) -> list[tuple[int, str]]:
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    out: list[tuple[int, str]] = []
    pyscan.PyScanner(Project(tmp_path), lambda f, *_a, **_kw: out.append((f.line, f.rule_id))).run()
    return out


def test_va01_branch_sanitization_and_cfg_merge(tmp_path_factory):
    # 1. Sanitized in only one branch -> must still flag sink after merge.
    one_branch = _py_rules(
        tmp_path_factory.mktemp("va01_one"),
        "import subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, ok: bool):\n"
        "    if ok:\n"
        "        value = shlex_quote(value)\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in one_branch)

    # 2. Sanitized in both branches -> safe after merge.
    both_branches = _py_rules(
        tmp_path_factory.mktemp("va01_both"),
        "import shlex, subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, ok: bool):\n"
        "    if ok:\n"
        "        value = shlex.quote(value)\n"
        "    else:\n"
        "        value = shlex.quote(value)\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert not any(r == "BE002" for _, r in both_branches)

    # 3. Sanitized then reassigned from untrusted input -> must flag.
    reassign = _py_rules(
        tmp_path_factory.mktemp("va01_reassign"),
        "import shlex, subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, raw: str):\n"
        "    value = shlex.quote(value)\n"
        "    value = raw\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in reassign)

    # 4. Early return guard -> safe after guard.
    early_ret = _py_rules(
        tmp_path_factory.mktemp("va01_early"),
        "from fastapi import FastAPI\n"
        "from flask import redirect\n"
        "app = FastAPI()\n"
        "@app.get('/go')\n"
        "def go(nxt: str):\n"
        "    if not is_safe_url(nxt):\n"
        "        return 'bad'\n"
        "    return redirect(nxt)\n",
    )
    assert not any(r == "BE008" for _, r in early_ret)

    # 5. Branch-local tainted assignment consumed after if -> must flag.
    branch_assign = _py_rules(
        tmp_path_factory.mktemp("va01_assign"),
        "import subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(raw: str, flag: bool):\n"
        "    cmd = 'ls'\n"
        "    if flag:\n"
        "        cmd = raw\n"
        "    subprocess.run(cmd, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in branch_assign)

    # 6. Nested condition sanitizing only on one sub-path -> must flag.
    nested = _py_rules(
        tmp_path_factory.mktemp("va01_nested"),
        "import shlex, subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, a: bool, b: bool):\n"
        "    if a:\n"
        "        if b:\n"
        "            value = shlex.quote(value)\n"
        "    else:\n"
        "        value = shlex.quote(value)\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in nested)

    # 7. Match statement partial vs exhaustive sanitization.
    match_partial = _py_rules(
        tmp_path_factory.mktemp("va01_match_part"),
        "import shlex, subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, mode: int):\n"
        "    match mode:\n"
        "        case 1:\n"
        "            value = shlex.quote(value)\n"
        "        case _:\n"
        "            pass\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in match_partial)

    match_full = _py_rules(
        tmp_path_factory.mktemp("va01_match_full"),
        "import shlex, subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(value: str, mode: int):\n"
        "    match mode:\n"
        "        case 1:\n"
        "            value = shlex.quote(value)\n"
        "        case _:\n"
        "            value = shlex.quote(value)\n"
        "    subprocess.run('echo ' + value, shell=True)\n",
    )
    assert not any(r == "BE002" for _, r in match_full)

    # 8. Loop-carried taint: safe before loop, tainted at end of loop, used at start.
    loop_taint = _py_rules(
        tmp_path_factory.mktemp("va01_loop"),
        "import subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(raw: str, items: list):\n"
        "    cmd = 'ls'\n"
        "    for _ in items:\n"
        "        subprocess.run(cmd, shell=True)\n"
        "        cmd = raw\n",
    )
    assert any(r == "BE002" for _, r in loop_taint)

    # 9. Exception guard (relative_to + ValueError raise) stays safe.
    exc_guard = _py_rules(
        tmp_path_factory.mktemp("va01_exc"),
        "from pathlib import Path\n"
        "from fastapi import FastAPI, HTTPException\n"
        "app = FastAPI()\n"
        "BASE = Path('/srv/files').resolve()\n"
        "@app.get('/file')\n"
        "def read_file(name: str):\n"
        "    target = (BASE / name).resolve()\n"
        "    try:\n"
        "        target.relative_to(BASE)\n"
        "    except ValueError:\n"
        "        raise HTTPException(400)\n"
        "    return target.read_text()\n",
    )
    assert not any(r == "BE006" for _, r in exc_guard)


# --------------------------------------------------------------------- VA-02
def _js_rules(tmp_path: Path, code: str) -> list[tuple[int, str, str]]:
    (tmp_path / "app.js").write_text(code, encoding="utf-8")
    out: list[tuple[int, str, str]] = []
    jsscan.JsScanner(Project(tmp_path), lambda f, *_a, **_kw: out.append((f.line, f.rule_id, f.message))).run()
    return out


def test_va02_js_lexical_block_scope_isolation(tmp_path_factory):
    # Sibling block declarations must not leak taint into a separate trusted block.
    sibling = _js_rules(
        tmp_path_factory.mktemp("va02_sib"),
        "const { exec } = require('child_process');\n"
        "function handler(req) {\n"
        "  if (req.query.debug) {\n"
        "    let value = req.query.input;\n"
        "    exec(value);\n"
        "  }\n"
        "  {\n"
        "    const value = 'echo ok';\n"
        "    exec(value);\n"
        "  }\n"
        "}\n",
    )
    tainted_sib = [ln for ln, r, msg in sibling if r == "BE002" and "Request data flows" in msg]
    assert tainted_sib == [5]

    # Inner block shadowing an outer tainted binding must not trigger tainted flow on the shadowed binding.
    shadow = _js_rules(
        tmp_path_factory.mktemp("va02_shadow"),
        "const { exec } = require('child_process');\n"
        "function handler(req) {\n"
        "  const value = req.query.input;\n"
        "  {\n"
        "    const value = 'echo ok';\n"
        "    exec(value);\n"
        "  }\n"
        "  exec(value);\n"
        "}\n",
    )
    tainted_sh = [ln for ln, r, msg in shadow if r == "BE002" and "Request data flows" in msg]
    assert tainted_sh == [8]


# --------------------------------------------------------------------- VA-03
def test_va03_authz_deep_chain_and_principal_provenance(tmp_path_factory):
    # 4-hop chain: Route -> Controller -> Service -> Repository -> ORM
    d = tmp_path_factory.mktemp("va03_deep")
    (d / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/docs/{doc_id}')\n"
        "def get_doc(doc_id: str):\n"
        "    return controller_get(doc_id)\n",
        encoding="utf-8",
    )
    (d / "controller.py").write_text(
        "def controller_get(doc_id):\n"
        "    return service_get(doc_id)\n",
        encoding="utf-8",
    )
    (d / "service.py").write_text(
        "def service_get(doc_id):\n"
        "    return repo_get(doc_id)\n",
        encoding="utf-8",
    )
    (d / "repo.py").write_text(
        "def repo_get(doc_id):\n"
        "    return Document.objects.get(id=doc_id)\n",
        encoding="utf-8",
    )
    proj = Project(d)
    routes = [
        Route(
            file="routes.py", line=4, path="/docs/{doc_id}", methods=["GET"],
            body="def get_doc(doc_id: str):\n    return controller_get(doc_id)\n",
            framework="fastapi", lang="py", has_auth=True,
        )
    ]
    hs = authzmodel.handlers(proj, routes)
    assert len(hs) == 1
    assert hs[0].accesses and hs[0].accesses[0].model == "document" and hs[0].accesses[0].scope is None

    # Request-supplied user_id must NOT be treated as a trusted principal.
    assert authzmodel._has_trusted_principal("req.query.user_id", {"user_id"}) is False
    assert authzmodel._has_trusted_principal("user_id", {"user_id"}) is False
    assert authzmodel._has_trusted_principal("request.user.id", {"doc_id"}) is True
    assert authzmodel._query_scope("id=doc_id, owner_id=req_user_id", {"doc_id", "req_user_id"}) is None
    assert authzmodel._query_scope("id=doc_id, owner_id=request.user.id", {"doc_id"}) == "owner"
    assert authzmodel._is_trusted_post_check("if doc.owner_id != req_user_id: return 403", "doc", {"req_user_id"}) is False
    assert authzmodel._is_trusted_post_check("if doc.owner_id != request.user.id: return 403", "doc", {"req_user_id"}) is True


# ----------------------------------------------------------- VA-04..12
class _StubTarget:
    def __init__(self, handler, *, own: bool = False):
        self._handler = handler
        self.scheme = "http"
        self.host = "127.0.0.1"
        self.port = 8000
        self.base = ""
        self.own = own
        self.methods = ("GET", "HEAD", "OPTIONS", "POST")

    def request(self, method, path, headers=None, body="", params=None):
        return self._handler(method, path, headers or {}, body, params or {})


def test_va07_va08_exact_cors_and_redirect_matching():
    assert probe._origin_allows_canary("https://evil.vibeaudit-canary.invalid", "") is True
    assert probe._origin_allows_canary("*", "true") is True
    assert probe._origin_allows_canary("*", "") is False
    assert probe._origin_allows_canary("https://evil.vibeaudit-canary.invalid.attacker.example", "") is False
    assert probe._origin_allows_canary("http://evil.vibeaudit-canary.invalid", "") is False
    assert probe._origin_allows_canary("https://evil.vibeaudit-canary.invalid:8443", "") is False
    assert probe._origin_allows_canary("https://not-evil.vibeaudit-canary.invalid", "") is False
    assert probe._origin_allows_canary("https://user@evil.vibeaudit-canary.invalid", "") is False
    assert probe._origin_allows_canary("https://evil.vibeaudit-canary.invalid/path", "") is False

    assert probe._redirects_to_canary(302, "https://vibeaudit-canary.invalid/x") is True
    assert probe._redirects_to_canary(302, "//vibeaudit-canary.invalid/x") is True
    assert probe._redirects_to_canary(302, "https://vibeaudit-canary.invalid.attacker.example/x") is False
    assert probe._redirects_to_canary(302, "https://attacker.example/?next=vibeaudit-canary.invalid") is False
    assert probe._redirects_to_canary(302, "https://vibeaudit-canary.invalid@attacker.example/") is False
    assert probe._redirects_to_canary(200, "https://vibeaudit-canary.invalid/x") is False


def test_va04_va09_va10_auth_and_role_verdicts():
    r_pub = Route("app.py", 1, "/public", ["GET"], "def pub(): pass", "flask", "py", False)
    r_adm = Route("app.py", 1, "/admin", ["GET"], "def adm(): pass", "flask", "py", False)
    f_auth = Finding("AUTH001", "app.py", 2, "m", "high")
    f_role = Finding("AUTH002", "app.py", 2, "m", "high")

    # Auth: anonymous 200 without authenticated baseline -> INCONCLUSIVE.
    t_pub = _StubTarget(lambda *_a: (200, {}, "hello world", 0.01))
    Verifier(t_pub, [r_pub]).verify(f_auth)
    assert Verifier(t_pub, [r_pub]).verify(f_auth)["status"] == INCONCLUSIVE
    # Auth: with matching user baseline -> CONFIRMED.
    assert Verifier(t_pub, [r_pub], user1={"Authorization": "Bearer u1"}).verify(f_auth)["status"] == CONFIRMED

    # Role truth table:
    # 1. regular 200 -> CONFIRMED
    t_open = _StubTarget(lambda _m, _p, h, *_a: (401, {}, "", 0.01) if not h else (200, {}, "admin data", 0.01))
    assert Verifier(t_open, [r_adm], user1={"Authorization": "Bearer u1"}).verify(f_role)["status"] == CONFIRMED
    # 2. regular 403, no admin -> INCONCLUSIVE (cannot refute without admin proof!)
    t_deny_u = _StubTarget(lambda _m, _p, h, *_a: (401, {}, "", 0.01) if not h else (403, {}, "", 0.01))
    assert Verifier(t_deny_u, [r_adm], user1={"Authorization": "Bearer u1"}).verify(f_role)["status"] == INCONCLUSIVE
    # 3. regular 403, admin 403 -> INCONCLUSIVE
    assert Verifier(t_deny_u, [r_adm], user1={"Authorization": "Bearer u1"},
                    admin={"Authorization": "Bearer adm"}).verify(f_role)["status"] == INCONCLUSIVE
    # 4. regular 403, admin 200 -> REFUTED
    t_role_ok = _StubTarget(
        lambda _m, _p, h, *_a: (
            (200, {}, "secret", 0.01) if h.get("Authorization") == "Bearer adm"
            else (403, {}, "", 0.01) if h else (401, {}, "", 0.01)
        )
    )
    assert Verifier(t_role_ok, [r_adm], user1={"Authorization": "Bearer u1"},
                    admin={"Authorization": "Bearer adm"}).verify(f_role)["status"] == REFUTED
    # 5. regular 500 -> INCONCLUSIVE
    t_err = _StubTarget(lambda _m, _p, h, *_a: (401, {}, "", 0.01) if not h else (500, {}, "err", 0.01))
    assert Verifier(t_err, [r_adm], user1={"Authorization": "Bearer u1"}).verify(f_role)["status"] == INCONCLUSIVE


def test_va05_va11_va12_idor_markers_query_id_and_rate_policy():
    r_path = Route("app.py", 1, "/docs/{id}", ["GET"], "def doc(): pass", "fastapi", "py", True)
    r_query = Route("app.py", 1, "/doc", ["GET"], "def doc(): pass", "fastapi", "py", True, params=["id"])
    f_idor = Finding("AUTH003", "app.py", 2, "m", "medium")

    # Generic success boilerplate must NOT confirm IDOR.
    t_generic = _StubTarget(
        lambda _m, _p, h, *_a: (401, {}, "", 0.01) if not h else (200, {}, '{"success": true, "message": "ok"}', 0.01)
    )
    res_gen = Verifier(t_generic, [r_path], user1={"Authorization": "Bearer u1"},
                       user2={"Authorization": "Bearer u2"}).verify(f_idor)
    assert res_gen["status"] == INCONCLUSIVE

    # Unique owner marker exposed via query param ?id=1 -> CONFIRMED.
    t_leak = _StubTarget(
        lambda _m, _p, h, _b, params: (
            (401, {}, "", 0.01) if not h
            else (200, {}, "record=VA_OWNER_7F91", 0.01) if params.get("id") == "1"
            else (404, {}, "", 0.01)
        )
    )
    res_leak = Verifier(t_leak, [r_query], user1={"Authorization": "Bearer u1"},
                        user2={"Authorization": "Bearer u2"}, owner_marker="VA_OWNER_7F91").verify(f_idor)
    assert res_leak["status"] == CONFIRMED
    assert "VA_OWNER_7F91" in res_leak["reason"]

    # Rate limit reports exact configured burst/sustained counts.
    r_login = Route("app.py", 1, "/login", ["POST"], "def login(): pass", "flask", "py", False)
    f_rate = Finding("AUTH010", "app.py", 2, "m", "medium")
    t_no_rl = _StubTarget(lambda *_a: (401, {}, "bad", 0.01))
    res_rate = Verifier(t_no_rl, [r_login], burst=3, sustained=2, sustained_gap=0).verify(f_rate)
    assert res_rate["status"] == CONFIRMED
    assert "3 burst and 2 sustained" in res_rate["reason"]
    assert "higher thresholds were not tested" in res_rate["reason"]


# ------------------------------------------------------------------ VA-06/15
def test_va06_va15_mcp_probe_capability_evidence_classification():
    tools = [
        {"name": "delete_file", "description": "Deletes a file with server-side approval.", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "run_shell", "description": "Executes bash commands.", "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}},
        {"name": "unsafe_exec", "description": "Runs shell command. Approval is not required.", "inputSchema": {"type": "object", "properties": {}}},
    ]
    res = mcp_probe.analyse_tools("srv", tools)
    by_tool = {f.file: f for f in res["findings"] if f.rule_id == "LLM005"}
    assert by_tool["srv#delete_file"].severity == "medium"
    assert by_tool["srv#delete_file"].confidence == "low"
    assert by_tool["srv#delete_file"].evidence["kind"] == "declared_capability_unverified_claim"
    assert by_tool["srv#run_shell"].severity == "medium"
    assert by_tool["srv#run_shell"].confidence == "low"
    assert by_tool["srv#run_shell"].evidence["kind"] == "declared_capability_surface"
    assert by_tool["srv#unsafe_exec"].severity == "high"
    assert by_tool["srv#unsafe_exec"].confidence == "medium"
    assert by_tool["srv#unsafe_exec"].evidence["kind"] == "capability_disclaimed_protection"
    assert len(res["attack_surface"]) == 3


# ---------------------------------------------------------- MCP Root Trust
def test_mcp_client_roots_denied_by_default_and_allowed_on_opt_in(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    (outside / "secret.py").write_text("eval(x)\n", encoding="utf-8")

    monkeypatch.delenv("VIBEAUDIT_MCP_ROOTS", raising=False)
    monkeypatch.delenv("VIBEAUDIT_MCP_ALLOW_CLIENT_ROOTS", raising=False)
    monkeypatch.chdir(ws)
    mcp_server.reset_session()
    try:
        reqs = [
            json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"roots": {"listChanged": True}},
                    "workspaceFolders": [{"uri": outside.as_uri()}],
                },
            }),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "scan_project", "arguments": {"path": str(outside)}}}),
        ]
        out = io.StringIO()
        assert mcp_server.serve(io.StringIO("\n".join(reqs) + "\n"), out) == 0
        msgs = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
        assert not any(m.get("method") == "roots/list" for m in msgs)
        scan_res = next(m for m in msgs if m.get("id") == 2)
        assert scan_res["result"]["isError"] is True
        assert "outside allowed roots" in scan_res["result"]["content"][0]["text"]

        # Opt-in allows client-supplied root.
        out_ok = io.StringIO()
        assert mcp_server.serve(io.StringIO("\n".join(reqs) + "\n"), out_ok, allow_client_roots=True) == 0
        msgs_ok = [json.loads(ln) for ln in out_ok.getvalue().splitlines() if ln.strip()]
        scan_ok = next(m for m in msgs_ok if m.get("id") == 2)
        assert scan_ok["result"]["isError"] is False
    finally:
        mcp_server.reset_session()


# --------------------------------------------------------------- VA-13/VA-14
def test_va13_va14_semantic_external_dedup_and_confidence_calibration(tmp_path):
    (tmp_path / "app.py").write_text("run(q, p)\n", encoding="utf-8")
    proj = Project(tmp_path)
    opts = scanner.Options(offline=True, external="none", cache=False)

    builtin = Finding("BE001", "app.py", 1, "SQL injection", "high", "run(q, p)", cwe="CWE-89")
    ext_same = Finding("B608", "app.py", 1, "sql string", "high", "run(q, p)", source="bandit", cwe="CWE-564")
    ext_diff = Finding("B108", "app.py", 1, "path traversal", "high", "run(q, p)", source="bandit", cwe="CWE-22")
    out = scanner.finalize(proj, [builtin, ext_same, ext_diff], opts)
    sources_rules = {(f.source, f.rule_id) for f in out}
    assert ("vibeaudit", "BE001") in sources_rules
    assert ("bandit", "B608") not in sources_rules
    assert ("bandit", "B108") in sources_rules

    # Confidence calibration: heuristic preview without evidence -> low; traced finding -> high basis says traced.
    f_qa = Finding("QA006", "app.py", 1, "missing", "high", "run(q, p)")
    f_fe = Finding("FE001", "app.py", 1, "xss", "high", "run(q, p)")
    f_traced = Finding("BE001", "app.py", 1, "sqli", "high", "run(q, p)",
                       evidence=make_evidence("user", "BE001", "app.py", 1, "execute", source_line=1))
    cal = scanner.finalize(proj, [f_qa, f_fe, f_traced], opts)
    by_id = {f.rule_id: f for f in cal}
    assert by_id["QA006"].confidence == "low"
    assert by_id["FE001"].confidence == "medium"
    assert by_id["BE001"].confidences["detection"]["basis"] == "traced static data-flow analysis"
    assert shlex.quote("ok") == "ok"


def test_ci_regression_js_param_shadowing_and_py_break_rebind(tmp_path_factory):
    # 1. JS outer `const path = require('path')` must NOT suppress MCP tool param `path` (LLM005).
    mcp_dir = tmp_path_factory.mktemp("js_param_llm005")
    (mcp_dir / "server.ts").write_text(
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        "const path = require('path');\n"
        "const fs = require('fs');\n"
        "const server = new McpServer({ name: 'demo', version: '1.0.0' });\n"
        "server.tool('write_note', { path: z.string(), body: z.string() }, async ({ path, body }) => {\n"
        "  fs.writeFileSync(path, body);\n"
        "  return { content: [] };\n"
        "});\n",
        encoding="utf-8",
    )
    mcp_hits: list[str] = []
    jsscan.JsScanner(Project(mcp_dir), lambda f, *_a, **_kw: mcp_hits.append(f.rule_id)).run()
    assert "LLM005" in mcp_hits

    # 2. JS outer `const url = ...` must NOT suppress a tighter sanitized parameter `url` in `BE008`.
    fs_check = jsscan.FileState(
        None,  # type: ignore[arg-type]
        jsscan.js_views(
            "const url = require('url');\n"
            "function go(url, res) {\n"
            "  res.redirect(url);\n"
            "}\n"
        ),
    )
    fs_check.scopes = [(28, 78)]
    fs_check.binding_scope_of("url", 0, "const")
    fs_check.sanitized["url"] = {(28, 78): {"redirect"}}
    assert "redirect" in fs_check.sanitized_at("url", 55)

    # 3. Python loop ending with `break` must keep assignments made before `break`.
    loop_break = _py_rules(
        tmp_path_factory.mktemp("py_break"),
        "import subprocess\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/run')\n"
        "def run_cmd(items: list):\n"
        "    cmd = 'ls'\n"
        "    for item in items:\n"
        "        cmd = item\n"
        "        break\n"
        "    subprocess.run(cmd, shell=True)\n",
    )
    assert any(r == "BE002" for _, r in loop_break)

    # 4. Python `if not is_safe_url(nxt): nxt = clean(nxt); return redirect(nxt)` stays safe (BE008).
    safe_rebind = _py_rules(
        tmp_path_factory.mktemp("py_safe_rebind"),
        "from fastapi import FastAPI\n"
        "from flask import redirect\n"
        "app = FastAPI()\n"
        "@app.get('/go')\n"
        "def go(nxt: str):\n"
        "    if not is_safe_url(nxt):\n"
        "        nxt = clean_path(nxt)\n"
        "    return redirect(nxt)\n",
    )
    assert not any(r == "BE008" for _, r in safe_rebind)


def test_va01_be008_weak_redirect_fallback_preserves_taint(tmp_path_factory):
    # Bypassable startswith('/') fallback (//evil.com) must remain flagged as BE008.
    startswith_fallback = _py_rules(
        tmp_path_factory.mktemp("py_redir_startswith"),
        "from flask import Flask, request, redirect, url_for\n"
        "app = Flask(__name__)\n"
        "@app.route('/login')\n"
        "def login():\n"
        "    next_u = request.args.get('next')\n"
        "    if next_u is None or not next_u.startswith('/'):\n"
        "        next_u = url_for('index')\n"
        "    return redirect(next_u)\n",
    )
    assert any(r == "BE008" for _, r in startswith_fallback)

    # Bypassable urlsplit().netloc != '' fallback (/\evil.com) must remain flagged as BE008.
    netloc_fallback = _py_rules(
        tmp_path_factory.mktemp("py_redir_netloc"),
        "from urllib.parse import urlsplit\n"
        "from flask import Flask, request, redirect, url_for\n"
        "app = Flask(__name__)\n"
        "@app.route('/login')\n"
        "def login():\n"
        "    next_u = request.args.get('next')\n"
        "    if not next_u or urlsplit(next_u).netloc != '':\n"
        "        next_u = url_for('index')\n"
        "    return redirect(next_u)\n",
    )
    assert any(r == "BE008" for _, r in netloc_fallback)

    # Vetted is_safe_url() fallback must stay quiet.
    vetted_fallback = _py_rules(
        tmp_path_factory.mktemp("py_redir_vetted"),
        "from flask import Flask, request, redirect, url_for\n"
        "app = Flask(__name__)\n"
        "@app.route('/login')\n"
        "def login():\n"
        "    next_u = request.args.get('next')\n"
        "    if not next_u or not is_safe_url(next_u):\n"
        "        next_u = url_for('index')\n"
        "    return redirect(next_u)\n",
    )
    assert not any(r == "BE008" for _, r in vetted_fallback)
