"""`scan --verify-secrets`: opt-in live identity checks, mocked here (no network in tests)."""
import datetime as dt
import json
import time
import types

from vibeaudit import secretverify
from vibeaudit.cli import build_parser
from vibeaudit.scanner import Options, scan

GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_ID = "AKIA" + "QWERTYUIOPASDFGH"
AWS_SECRET = "Zx9" + "Yw8Xv7Uu6Tt5Ss4Rr3Qq2Pp1Oo0NnMmLlKkJjI"


def test_off_by_default_and_cli_only():
    assert Options().verify_secrets is False
    assert build_parser().parse_args(["scan", "."]).verify_secrets is False


def test_statuses_from_mocked_providers():
    seen = []

    def fake(code, body=b"{}"):
        def fetch(req):
            seen.append((req.full_url, req.get_method()))
            return code, body
        return fetch
    assert secretverify.check("github", GH, fake(200))[0] == "active"
    assert secretverify.check("github", GH, fake(401))[0] == "inactive"
    assert secretverify.check("openai", "sk-x", fake(429))[0] == "unknown"
    assert secretverify.check("stripe", "sk_live_x", fake(403))[0] == "active"
    assert secretverify.check("slack", "xoxb-1", fake(200, b'{"ok": false, "error": "token_revoked"}'))[0] == "inactive"
    assert secretverify.check("slack", "xoxb-1", fake(200, b'{"ok": true}'))[0] == "active"
    assert secretverify.check("aws", AWS_ID, fake(403), AWS_SECRET)[0] == "inactive"
    assert secretverify.check("aws", AWS_ID, fake(200))[0] == "unknown"  # no secret key: no call
    hosts = {u.split("/")[2] for u, _ in seen}
    assert hosts == {"api.github.com", "api.openai.com", "api.stripe.com", "slack.com", "sts.amazonaws.com"}

    def boom(req):
        raise OSError("down")
    status, why = secretverify.check("github", GH, boom)
    assert status == "unknown" and GH not in why


def test_sigv4_shape():
    req = secretverify._sigv4(AWS_ID, AWS_SECRET, dt.datetime(2015, 8, 30, 12, 36, tzinfo=dt.timezone.utc))
    auth = req.headers["Authorization"]
    assert auth.startswith(f"AWS4-HMAC-SHA256 Credential={AWS_ID}/20150830/us-east-1/sts/aws4_request")
    assert AWS_SECRET not in auth and req.data == b"Action=GetCallerIdentity&Version=2011-06-15"


def test_scan_marks_findings_dedupes_and_never_leaks(tmp_path, monkeypatch, capsys):
    (tmp_path / "config.py").write_text(f'TOKEN = "{GH}"\nOTHER = "{GH}"\n')
    calls, sleeps = [], []

    def fetch(req):
        calls.append(req.full_url)
        return 200, b"{}"
    monkeypatch.setattr(secretverify, "_fetch", fetch)
    monkeypatch.setattr(secretverify, "time", types.SimpleNamespace(monotonic=time.monotonic, sleep=sleeps.append))
    res = scan(str(tmp_path), Options(offline=False, external="none", verify_secrets=True, cache=False))
    sec = [f for f in res.findings if f.rule_id == "SEC001"]
    assert sec and all(f.secret_validity == "active" and f.severity == "critical" for f in sec)
    assert "Rotate:" in sec[0].message and calls == ["https://api.github.com/user"]  # one call per distinct secret
    dumped = json.dumps([f.to_dict() for f in res.findings]) + json.dumps(res.meta) + capsys.readouterr().err
    assert GH not in dumped
    off = scan(str(tmp_path), Options(offline=True, external="none", verify_secrets=True, cache=False))
    assert all(not f.secret_validity for f in off.findings) and len(calls) == 1  # --offline: no calls


def test_rate_limit_and_cap(tmp_path, monkeypatch):
    other = GH[:-4] + "ZZZZ"
    third = GH[:-4] + "YYYY"
    (tmp_path / "a.py").write_text(f'A = "{GH}"\n')
    (tmp_path / "b.py").write_text(f'B = "{other}"\n')
    (tmp_path / "c.py").write_text(f'C = "{third}"\n')
    calls, sleeps = [], []
    monkeypatch.setattr(secretverify, "_fetch", lambda req: (calls.append(1), (401, b""))[1])
    monkeypatch.setattr(secretverify, "time", types.SimpleNamespace(monotonic=time.monotonic, sleep=sleeps.append))
    monkeypatch.setattr(secretverify, "MAX_CHECKS", 2)
    res = scan(str(tmp_path), Options(offline=False, external="none", verify_secrets=True, cache=False))
    got = sorted(f.secret_validity for f in res.findings if f.rule_id == "SEC001")
    assert len(calls) == 2 and got == ["inactive", "inactive", "unknown"]
    assert len(sleeps) == 1 and 0 < sleeps[0] <= secretverify.MIN_INTERVAL  # spaced calls
