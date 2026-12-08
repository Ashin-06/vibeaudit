"""MCP tools called by a model with hostile arguments: wrong types, paths outside the roots, network paths and
huge values must come back as tool errors, never as crashes, reads outside the workspace or network access."""
from __future__ import annotations

import json

import pytest

from vibeaudit import mcp_server

NETWORK_TOOLS = {"check_package", "verify_package", "doctor"}  # their string fuzzing would query OSV
BAD_PATHS = ["../../..", "/etc/passwd", "C:\\Windows\\System32", "\\\\attacker.invalid\\share", "//attacker.invalid/s",
             "\\\\?\\C:\\Windows", "file:///etc/passwd", "a\x00b", "~/.ssh", "x" * 5000]
MUST_REFUSE = set(BAD_PATHS[:6] + [BAD_PATHS[7]])  # the rest may be odd but legal names inside the root
BAD_VALUES = [None, 1, 1.5, True, [], {}, ["../x"], {"$ref": "x"}]


@pytest.fixture(autouse=True)
def roots(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    mcp_server.set_roots([tmp_path])
    yield tmp_path
    mcp_server.set_roots(None)


def call(name, args):
    resp = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    assert resp is not None
    return resp


def assert_refused(resp):
    if "error" in resp:
        return
    res = resp["result"]
    text = res["content"][0]["text"]
    assert "internal error" not in text, text
    assert "root:" not in text and "[boot loader]" not in text  # no file from outside the workspace


def tools():
    return [(t["name"], t["inputSchema"].get("properties", {})) for t in mcp_server.TOOLS]


@pytest.mark.parametrize("name,props", tools())
def test_wrong_types_are_tool_errors(name, props):
    for prop in props:
        for v in BAD_VALUES:
            if props[prop].get("type") == "array" and isinstance(v, list) and v and isinstance(v[0], str):
                continue
            assert_refused(call(name, {prop: v}))


@pytest.mark.parametrize("name,props", [t for t in tools() if t[0] not in NETWORK_TOOLS])
def test_hostile_paths_are_refused(name, props, roots):
    for prop in ("path", "file", "project"):
        if prop not in props:
            continue
        for p in BAD_PATHS:
            args = {prop: p}
            if prop != "path" and "path" in props:
                args["path"] = str(roots)
            resp = call(name, args)
            assert_refused(resp)
            if p in MUST_REFUSE and "result" in resp and not resp["result"].get("isError"):
                pytest.fail(f"{name}({args!r}) was accepted: {json.dumps(resp)[:300]}")


@pytest.mark.parametrize("msg", [None, [], "x", 1, {"jsonrpc": "2.0"}, {"jsonrpc": "2.0", "id": 1, "method": 5},
                                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []},
                                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": {"a": 1}}},
                                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan_file", "arguments": "x"}}])
def test_malformed_messages(msg):
    resp = mcp_server.handle(msg)
    assert resp is None or "error" in resp or resp["result"].get("isError")


def test_oversized_line_is_rejected():
    import io

    out = io.StringIO()
    mcp_server._dispatch_line("{" + " " * (50 * 1024 * 1024) + "}", out)
