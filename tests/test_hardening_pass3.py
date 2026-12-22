"""Pass 3 top-class hardening regression tests (plain ASCII)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from vibeaudit import (
    docexport,
    exploit,
    gitdiff,
    mcp_probe,
    policy,
    report,
    rulecheck,
    supaprobe,
    verify,
)
from vibeaudit.exploit import ExploitError
from vibeaudit.model import Finding


def test_exploit_controls_headers_timeout_and_ansi():
    with pytest.raises(ExploitError, match="control characters"):
        exploit.validate_localhost("http://127.0.0.1:8000/\x01bad")
    with pytest.raises(ExploitError, match="control characters"):
        exploit.validate_localhost("http://127.0.0.1:8000/\x7fbad")

    poc = {
        "url": "http://127.0.0.1:9/",
        "method": "GET",
        "headers": {"Host": "evil.example"},
        "body": "",
        "finding": {"rule_id": "AUTH001"},
    }
    with pytest.raises(ExploitError, match="timeout"):
        exploit.send_poc(poc, timeout=float("nan"))
    with pytest.raises(ExploitError, match="timeout"):
        exploit.send_poc(poc, timeout=float("inf"))
    with pytest.raises(ExploitError, match="Host"):
        exploit.send_poc(poc, timeout=1.0)
    with pytest.raises(ExploitError, match="method"):
        exploit.send_poc({**poc, "headers": {}, "method": "GET\r\nX: 1"}, timeout=1.0)
    with pytest.raises(ExploitError, match="header"):
        exploit.send_poc({**poc, "headers": {"X-Test": "a\r\nb"}}, timeout=1.0)

    rendered = exploit.render_text({
        "finding": {"rule_id": "BE001", "file": "a\x1b[31m.py", "line": 1, "title": "T\x1b[2J"},
        "method": "GET",
        "url": "http://127.0.0.1:8000/\x1b]0;pwn\x07",
        "expected_safe": "401",
        "oracle": "200",
        "curl": "curl http://127.0.0.1:8000/\x1b[31m",
        "verdict": "inconclusive",
        "detail": "bad\x1b[31mdetail",
        "tls_warning": "warn\x1b[31m",
        "response_excerpt": "resp\x1b[31m",
    })
    assert "\x1b" not in rendered
    assert "\x07" not in rendered


def test_verify_hardening_and_reproducible_test_case_injection(tmp_path, monkeypatch):
    # reproducible_test_case must never allow comment breakout / code injection
    evil_f = Finding("AUTH001", "routes/a.py\nimport os; os.system('evil')\n#", 10, "msg", "high")
    src = verify.reproducible_test_case(
        evil_f,
        {
            "check": "auth\nassert False\n#",
            "method": "GET\r\nX: 1",
            "path": "/ok\r\nX",
            "target": "http://127.0.0.1:8080",
            "detail": "ok\n__import__('os').system('pwn')\n#",
        },
    )
    tree = ast.parse(src)
    fn_names = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
    assert len(fn_names) == 1 and fn_names[0].startswith("test_reproduce_auth001")
    comment_lines = [ln for ln in src.splitlines() if ln.strip().startswith("#")]
    assert len(comment_lines) == 1
    assert not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "system" for n in ast.walk(tree))
    assert not any(isinstance(n, ast.Assert) and isinstance(n.test, ast.Constant) and n.test.value is False for n in ast.walk(tree))
    assert "_NoRedirect" in src

    # load_users rejects CRLF in JSON and env var headers
    users_file = tmp_path / "users.json"
    users_file.write_text(json.dumps({"user1": {"Authorization": "Bearer ok\r\nX-Evil: 1"}}), encoding="utf-8")
    with pytest.raises(ExploitError, match="control characters"):
        verify.load_users(str(users_file))

    monkeypatch.setenv("VIBEAUDIT_USER1", "Bad Header: value")
    with pytest.raises(ExploitError, match="invalid header name"):
        verify.load_users(None)
    monkeypatch.delenv("VIBEAUDIT_USER1", raising=False)

    # make_target rejects non-finite rate and control chars in allow_host
    with pytest.raises(ExploitError, match="allow_host"):
        verify.make_target("http://127.0.0.1:8000", allow_host="bad\nhost")
    with pytest.raises(ExploitError, match="rate"):
        verify.make_target("http://127.0.0.1:8000", rate=float("nan"))
    with pytest.raises(ExploitError, match="rate"):
        verify.make_target("http://127.0.0.1:8000", rate=float("inf"))

    # Verifier.__init__ tolerates NaN sustained_gap; run() still closes canary on _canary_file OSError
    target = verify.make_target("http://127.0.0.1:9")
    v = verify.Verifier(target, [], sustained_gap=float("nan"))
    assert 0.0 <= v.sustained_gap <= 2.0
    closed = []

    class FakeCanary:
        url = "http://127.0.0.1:9"
        hits: list[str] = []

        def close(self):
            closed.append(True)

    monkeypatch.setattr(verify, "Canary", FakeCanary)
    monkeypatch.setattr(v, "_canary_file", lambda: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        v.run([])
    assert closed == [True]


def test_supaprobe_hardening(monkeypatch):
    with pytest.raises(ValueError, match="control characters"):
        supaprobe.SupabaseProbe("https://abcdefghij.supabase.co", "key\x01bad")
    with pytest.raises(ValueError, match="timeout"):
        supaprobe.SupabaseProbe("https://abcdefghij.supabase.co", "anonkey", timeout=float("nan"))
    with pytest.raises(ValueError, match="rate"):
        supaprobe.SupabaseProbe("https://abcdefghij.supabase.co", "anonkey", rate=float("inf"))

    sp = supaprobe.SupabaseProbe("https://abcdefghij.supabase.co", "anonkey", max_requests=99999)
    assert sp.left == 1000

    def fake_get(path):
        if "/rest/v1/users" in path:
            return 200, [{"email\x1b[31m`x`": "secret"}]
        if path == "/storage/v1/bucket":
            return 200, [{"name": "pub\x1b[31m`b`", "public": True}]
        return 404, None

    monkeypatch.setattr(sp, "get", fake_get)
    findings = sp.run(["users"])
    assert len(findings) == 2
    for f in findings:
        assert "\x1b" not in f.message


def test_mcp_probe_session_guards():
    sess = mcp_probe.Session.__new__(mcp_probe.Session)
    sess.root = ""
    sess.server_requests = []
    sent = []
    sess.send = lambda msg, _dl: sent.append(msg)

    # Non-scalar dict id and bool id must be ignored
    sess._answer({"jsonrpc": "2.0", "id": {"bad": 1}, "method": "evil"}, 999999.0)
    sess._answer({"jsonrpc": "2.0", "id": True, "method": "evil"}, 999999.0)
    assert sent == []

    # Valid string id answered, server_requests capped at MAX_SERVER_REQUESTS
    for i in range(mcp_probe.MAX_SERVER_REQUESTS + 10):
        sess._answer({"jsonrpc": "2.0", "id": f"id-{i}", "method": f"m{i}"}, 999999.0)
    assert len(sess.server_requests) == mcp_probe.MAX_SERVER_REQUESTS

    # list_all rejects oversized cumulative item counts
    sess.request = lambda _m, _p, _dl: {"tools": [{"name": "t"}] * (mcp_probe.MAX_LIST_ITEMS + 1)}
    with pytest.raises(mcp_probe.McpProbeError, match="item limit"):
        sess.list_all("tools/list", "tools", 999999.0)


def test_gitdiff_hardening(tmp_path, monkeypatch):
    diff = (
        "diff --git a/../../etc/passwd b/../../etc/passwd\n"
        "--- a/../../etc/passwd\n"
        "+++ b/../../etc/passwd\n"
        "@@ -0,0 +1,5 @@\n"
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ app.py\n"
        "@@ -0,0 +1,99999999 @@\n"
    )
    parsed = gitdiff.parse_diff(diff)
    assert "../../etc/passwd" not in parsed
    assert "app.py" in parsed
    assert parsed["app.py"] is not None
    assert len(parsed["app.py"]) == gitdiff.MAX_HUNK_LINES

    monkeypatch.setattr(gitdiff, "_git", lambda *_a: "true\n")
    with pytest.raises(gitdiff.DiffError, match="not a git revision"):
        gitdiff.changed(tmp_path, base="main\n--output=evil")


def test_policy_and_rulecheck_hardening(tmp_path):
    bad_pol = tmp_path / "pol.toml"
    bad_pol.write_text("min_coverage = nan\n", encoding="utf-8")
    with pytest.raises(Exception, match="min_coverage"):
        policy.load(bad_pol)

    assert policy.coverage_percent({}) == 0.0
    assert policy.coverage_percent({"files_discovered": "bad"}) == 0.0  # type: ignore[arg-type]
    assert policy.coverage_percent({"files_discovered": 10, "unknown_surface": "nope"}) == 100.0
    violations = policy.check(
        {"allowed_severities": ["low"], "required_rules": ["BE001"], "min_coverage": 50},
        {
            "meta": {"disabled": "BE001", "threat_feed": "not-a-dict"},
            "findings": ["not-a-dict", {"rule_id": "BE001", "severity": "high", "file": "a.py", "line": 1}],
            "coverage": "bad",
        },
    )
    assert any(v["policy"] == "allowed_severities" for v in violations)
    assert any(v["policy"] == "min_coverage" for v in violations)

    cfg = tmp_path / ".vibeaudit.toml"
    cfg.write_text('baseline = "../../outside.json"\n', encoding="utf-8")
    out = rulecheck.validate(tmp_path, None, [], None)
    assert out["ok"] is False
    assert any("outside" in e or "symlink" in e for e in out["errors"])


def test_report_and_docexport_hardening(tmp_path):
    res = report.Result(str(tmp_path), [], {"files_scanned": 1})
    badge = report.render_badge(res)
    assert "<svg " in badge and "100 A" in badge

    out_path = tmp_path / "sub" / "report.txt"
    report.write_report(res, "txt", str(out_path))
    assert out_path.is_file() and "vibeaudit" in out_path.read_text(encoding="utf-8")

    huge = "\n".join(f"line {i}" for i in range(docexport.MAX_PDF_LINES + 50))
    pdf = docexport.to_pdf(huge)
    assert pdf.startswith(b"%PDF-1.4")
    assert b"truncated" in pdf


def test_feed_channel_hardening(tmp_path):
    tools_dir = str(Path(__file__).resolve().parent.parent / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import feed_channel
    from vibeaudit import feed

    for bad_commit in ("-evil", "a/b", "a\nb", "a..b"):
        with pytest.raises(feed.FeedError, match="invalid commit"):
            feed_channel.publish(tmp_path, b"{}", bad_commit)

    with pytest.raises(feed.FeedError, match="non-negative"):
        feed_channel.promote(tmp_path, days=-1)

    (tmp_path / feed_channel.STATE).write_text("{corrupt", encoding="utf-8")
    with pytest.raises(feed.FeedError, match="invalid channels.json"):
        feed_channel.load(tmp_path)
