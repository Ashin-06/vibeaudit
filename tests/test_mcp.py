"""The MCP server, driven end to end over stdio in a real subprocess, plus protocol edge cases."""
import io
import json
import subprocess
import sys

from helpers import materialize
from vibeaudit.mcp_server import handle, serve


def rpc(proc, msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    if "id" not in msg:
        return None
    return json.loads(proc.stdout.readline())


def test_stdio_session_with_a_real_client_sequence(tmp_path):
    root = materialize("vuln_flask_llm", tmp_path)
    proc = subprocess.Popen([sys.executable, "-m", "vibeaudit", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", cwd=str(root))
    try:
        init = rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
        assert init["result"]["protocolVersion"] == "2025-06-18"
        assert init["result"]["serverInfo"]["name"] == "vibeaudit" and "tools" in init["result"]["capabilities"]
        assert rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        tools = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        assert {t["name"] for t in tools} == {"scan_project", "scan_file", "list_routes", "check_package", "explain_rule", "auto_repair", "fix_prompt", "validate_fix", "regression_test",
                                               "audit_current_file", "verify_package", "simulate_migration", "doctor",
                                               "repo_map", "map_symbol", "map_file", "map_path"}
        assert all(t["inputSchema"]["type"] == "object" for t in tools)

        res = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "scan_project", "arguments": {"path": str(root)}}})["result"]
        assert res["isError"] is False
        data = res["structuredContent"]
        assert json.loads(res["content"][0]["text"]) == data
        assert ("app.py", 49, "LLM002") in {(f["file"], f["line"], f["rule_id"]) for f in data["findings"]}

        one = rpc(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                         "params": {"name": "scan_file", "arguments": {"file": str(root / "app.py"), "project": str(root)}}})
        assert {f["file"] for f in one["result"]["structuredContent"]["findings"]} == {"app.py"}

        routes = rpc(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                            "params": {"name": "list_routes", "arguments": {"path": str(root)}}})["result"]["structuredContent"]
        assert any(r["path"] == "/api/chat" and not r["authenticated"] for r in routes["routes"])

        rule = rpc(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                          "params": {"name": "explain_rule", "arguments": {"rule_id": "auth001"}}})["result"]["structuredContent"]
        assert rule["id"] == "AUTH001" and rule["fix"]
        assert rpc(proc, {"jsonrpc": "2.0", "id": 7, "method": "ping"})["result"] == {}
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)
    assert proc.returncode == 0


def test_tool_errors_are_reported_not_raised(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bad = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan_project", "arguments": {"path": str(tmp_path / "nope")}}})
    assert bad["result"]["isError"] is True and "not a directory" in bad["result"]["content"][0]["text"]
    assert handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "explain_rule", "arguments": {"rule_id": "X9"}}})["result"]["isError"]
    assert handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nope"}})["error"]["code"] == -32602
    assert handle({"jsonrpc": "2.0", "id": 4, "method": "nope/nope"})["error"]["code"] == -32601
    assert handle({"id": 5, "method": "ping"})["error"]["code"] == -32600
    assert handle({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})["result"]["protocolVersion"] == "2025-06-18"


def test_check_package_with_stubbed_registry(monkeypatch):
    from vibeaudit import deps

    monkeypatch.setattr(deps, "registry_info", lambda d: ("missing", None, "") if d.name == "fake-ai-sdk" else ("ok", None, ""))
    gone = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_package", "arguments": {"name": "fake-ai-sdk", "ecosystem": "PyPI"}}})
    assert gone["result"]["structuredContent"]["registry"] == "missing" and "Do not install" in gone["result"]["structuredContent"]["advice"]
    squat = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "check_package", "arguments": {"name": "reqeusts", "ecosystem": "PyPI"}}})
    assert squat["result"]["structuredContent"]["similar_popular_package"] == "requests"


def test_serve_handles_garbage_batches_and_blank_lines():
    out = io.StringIO()
    serve(io.StringIO('\nnot json\n[{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/x"}]\n'), out)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert lines[0]["error"]["code"] == -32700
    assert lines[1] == [{"jsonrpc": "2.0", "id": 1, "result": {}}]


def test_agent_fix_loop_fix_prompt_then_validate_fix(tmp_path):
    (tmp_path / "app.py").write_text("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
                                     "@app.get('/x')\ndef x():\n    os.system('ls ' + request.args['d'])\n    return 'ok'\n",
                                     encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "vibeaudit", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", cwd=str(tmp_path))

    def call(i, name, **args):
        out = rpc(proc, {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return json.loads(out["result"]["content"][0]["text"])

    try:
        rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
        scan = call(2, "scan_project", path=str(tmp_path))
        f = next(x for x in scan["findings"] if x["rule_id"] == "BE002")
        brief = call(3, "fix_prompt", path=str(tmp_path), fingerprint=f["fingerprint"])
        assert "BE002" in brief["prompt"] and "validate_fix" in brief["prompt"]
        assert call(4, "validate_fix", path=str(tmp_path), rule_id="BE002", file="app.py",
                    fingerprint=f["fingerprint"])["fixed"] is False
        (tmp_path / "app.py").write_text("import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
                                         "@app.get('/x')\ndef x():\n    subprocess.run(['ls', '--', request.args['d']])\n"
                                         "    return 'ok'\n", encoding="utf-8")
        done = call(5, "validate_fix", path=str(tmp_path), rule_id="BE002", file="app.py",
                    fingerprint=f["fingerprint"], before=brief["before"])
        assert done["fixed"] is True, done
    finally:
        proc.kill()
        proc.wait()


def test_validate_fix_rejects_a_file_that_no_longer_parses(tmp_path):
    from vibeaudit.mcp_server import _syntax_error
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "bad.py").write_text("def f(:\n")
    (tmp_path / "bad.json").write_text("{")
    assert _syntax_error(tmp_path / "ok.py") == ""
    assert "line 1" in _syntax_error(tmp_path / "bad.py") and _syntax_error(tmp_path / "bad.json")
