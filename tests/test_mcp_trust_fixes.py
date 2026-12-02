"""Package verification never passes malware; the MCP server bounds a line while reading it."""
import io
import json

from vibeaudit import mcp_server


def _verdict(monkeypatch, report):
    monkeypatch.setattr(mcp_server, "_package_report", lambda a: dict(report))
    return mcp_server.tool_verify_package({"name": "evil-pkg", "ecosystem": "npm"})


def test_malware_is_blocked_with_or_without_a_version(monkeypatch):
    for extra in ({}, {"version_check": "missing", "vulnerability_check": "skipped"}):
        out = _verdict(monkeypatch, {"registry": "malware", **extra})
        assert out["verdict"] == "block" and any("malware" in r for r in out["reasons"])


def test_unknown_or_failed_registry_status_is_never_ok(monkeypatch):
    assert _verdict(monkeypatch, {"registry": "surprise"})["verdict"] == "caution"
    assert _verdict(monkeypatch, {"registry": "error"})["verdict"] == "caution"
    assert _verdict(monkeypatch, {"registry": "missing"})["verdict"] == "block"


def test_oversized_line_without_newline_is_rejected_while_reading(monkeypatch):
    monkeypatch.setattr(mcp_server, "MAX_LINE_BYTES", 1000)
    stdin = io.StringIO("x" * 50_000 + "\n" + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n")
    assert mcp_server._read_message(stdin) == mcp_server.TOO_LARGE
    assert json.loads(mcp_server._read_message(stdin))["id"] == 1  # the next message is read normally
    assert mcp_server._read_message(io.StringIO("y" * 5000)) == mcp_server.TOO_LARGE  # never a newline
