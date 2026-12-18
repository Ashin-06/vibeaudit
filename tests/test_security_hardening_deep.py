"""Deep security hardening regression tests across feed/updater, config baselines, hook, feedback, prove, attest, mcppin, and probers."""
from __future__ import annotations

import base64
import gzip
import json
import os
from pathlib import Path

import pytest

from vibeaudit import attest, config, exploit, feed, feedback, hook, mcppin, probe, prove, store, supaprobe, updater
from vibeaudit.fix import Change


# ------------------------------------------------------------------ bounded reads & gzip bomb defense
def test_read_bounded_bytes_and_updater_gzip_bomb(tmp_path, monkeypatch):
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"hello world")
    assert store.read_bounded_bytes(sample, 11) == b"hello world"
    with pytest.raises(ValueError, match="size limit"):
        store.read_bounded_bytes(sample, 5)

    monkeypatch.setattr(updater, "MAX_UNCOMPRESSED_TOP", 128)
    compressed = gzip.compress(("pkg\n" * 100).encode("utf-8"))
    with pytest.raises(ValueError, match="size limit"):
        updater._names(compressed)
    assert updater._valid_top(compressed) is False


def test_feed_cached_rejects_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path))
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    (data_dir / feed.FEED).write_bytes(b"{" + b"x" * 200 + b"}")
    monkeypatch.setattr(feed, "MAX_FEED_BYTES", 64)
    feed._WARNED.clear()
    assert feed.cached() is None


# ------------------------------------------------------------------ config baseline, hook & feedback confinement
def test_repo_baseline_confinement_and_hook_confined_baseline(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"findings": [{"fingerprint": "a" * 32}]}), encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / ".vibeaudit.toml").write_text('baseline = "../outside.json"\n', encoding="utf-8")

    with pytest.raises(config.ConfigError, match="inside the project root"):
        config.project_options(str(repo))

    (repo / ".vibeaudit.toml").write_text('baseline = "/etc/passwd"\n', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="inside the project root"):
        config.project_options(str(repo))

    assert hook._known(repo, {"baseline": "../outside.json"}) == set()
    (repo / "base.json").write_text(json.dumps({"findings": [{"fingerprint": "b" * 32}]}), encoding="utf-8")
    assert hook._known(repo, {"baseline": "base.json"}) == {"b" * 32}


def test_feedback_rejects_symlinked_or_escaping_store(tmp_path, monkeypatch):
    outside = tmp_path / "outside_fb.json"
    outside.write_text(
        json.dumps({"version": 1, "entries": [{"fingerprint": "f" * 32, "verdict": "false-positive"}]}),
        encoding="utf-8",
    )
    repo = tmp_path / "repo"
    (repo / ".vibeaudit").mkdir(parents=True)

    # Simulate symlink/reparse rejection in store.verify_confined_path / read_confined_bytes regardless of OS privilege.
    monkeypatch.setattr(feedback, "verify_confined_path", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")))
    monkeypatch.setattr(feedback, "read_confined_bytes", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")))
    assert feedback.load(repo) == []
    with pytest.raises(PermissionError, match="symlink"):
        feedback.triage(repo, "f" * 32, "reopen")

    monkeypatch.undo()
    link = repo / ".vibeaudit" / "feedback.json"
    try:
        os.symlink(outside, link)
    except OSError:
        return
    assert feedback.load(repo) == []
    with pytest.raises(PermissionError):
        feedback.triage(repo, "f" * 32, "reopen")


# ------------------------------------------------------------------ prove path confinement
def test_prove_and_write_tests_confine_paths(tmp_path):
    chg = Change("../escape.py", tmp_path / "escape.py", b"eval(x)\n", "eval(x)\n", "pass\n", "\n", False)
    status, detail = prove._prove(tmp_path, chg, "BE003", "tests/test_x.py", "def test_x(): pass\n", ("pytest", Path("python")))
    assert status == "not-proved" and "outside temporary directory" in detail

    bad_proof = prove.Proof("REL001", "app.py", "proved", "ok", "../escape_test.py", "def test_x(): pass\n")
    assert prove.write_tests(tmp_path, [bad_proof]) == []
    assert not (tmp_path.parent / "escape_test.py").exists()


# ------------------------------------------------------------------ attest DSSE & CLI option injection hardening
def test_attest_rejects_oversized_malformed_and_dash_args(tmp_path, monkeypatch):
    rep = tmp_path / "rep.json"
    rep.write_text(json.dumps({"tool": "vibeaudit", "version": "1", "findings": [], "meta": {}, "summary": {}}), encoding="utf-8")

    monkeypatch.setattr(attest, "MAX_REPORT_BYTES", 8)
    with pytest.raises(attest.AttestError, match="cannot be read|valid JSON"):
        attest.statement(rep, tmp_path)
    monkeypatch.undo()

    stmt = {
        "_type": attest.STATEMENT_TYPE,
        "predicateType": attest.PREDICATE_TYPE,
        "subject": [],
        "predicate": {"verificationResult": "PASSED"},
    }
    good_payload = base64.b64encode(json.dumps(stmt).encode("utf-8")).decode("ascii")

    monkeypatch.setattr(attest, "MAX_ATTESTATION_BYTES", 16)
    with pytest.raises(attest.AttestError, match="too large"):
        attest.verify({"payloadType": attest.PAYLOAD_TYPE, "payload": good_payload, "signatures": []}, allow_unsigned=True)
    monkeypatch.undo()

    for bad_sigs in ("not-a-list", ["not-a-dict"]):
        with pytest.raises(attest.AttestError, match="malformed signatures"):
            attest.verify({"payloadType": attest.PAYLOAD_TYPE, "payload": good_payload, "signatures": bad_sigs})

    with pytest.raises(attest.AttestError, match="malformed SSH signature"):
        attest.verify(
            {"payloadType": attest.PAYLOAD_TYPE, "payload": good_payload, "signatures": [{"keyid": "ssh:k", "sig": "!!!bad"}]},
            allowed_signers=str(tmp_path / "signers"),
            identity="alice@example.com",
        )

    with pytest.raises(attest.AttestError, match="--identity"):
        attest.verify(
            {"payloadType": attest.PAYLOAD_TYPE, "payload": good_payload, "signatures": [{"keyid": "ssh:k", "sig": ""}]},
            allowed_signers=str(tmp_path / "signers"),
            identity="-evil-flag",
        )

    with pytest.raises(attest.AttestError, match="--cert-identity"):
        attest.verify(
            {"payloadType": attest.PAYLOAD_TYPE, "payload": good_payload, "signatures": [{"keyid": "sigstore", "sigstoreBundle": {}}]},
            cert_identity="--evil",
            cert_issuer="https://accounts.google.com",
        )


# ------------------------------------------------------------------ mcppin container env-flag injection & config size bounds
def test_mcppin_rejects_bad_container_env_names_and_oversized_config(tmp_path, monkeypatch):
    bad_source = {"command": ["python", "srv.py"], "container": ["docker", "run", "--rm", "img"], "pass_env": ["--privileged"]}
    with pytest.raises(mcppin.PinError, match="invalid environment variable"):
        mcppin.command(bad_source, str(tmp_path))

    bad_env_key = {"command": ["python", "srv.py"], "container": ["docker", "run", "img"], "pass_env": ["FOO=BAR"]}
    with pytest.raises(mcppin.PinError, match="invalid environment variable"):
        mcppin.command(bad_env_key, str(tmp_path))

    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"s": {"command": "python", "args": ["srv.py"]}}}), encoding="utf-8")
    monkeypatch.setattr(mcppin, "MAX_CONFIG_BYTES", 16)
    with pytest.raises(mcppin.PinError, match="cannot read MCP config"):
        mcppin.config_servers(str(cfg))


# ------------------------------------------------------------------ probe / supaprobe / exploit CRLF & scheme checks
def test_probe_supaprobe_and_exploit_reject_crlf_and_unsafe_remote_http():
    with pytest.raises(ValueError, match="https://"):
        supaprobe.SupabaseProbe("http://remote-db.example", "anon-key")
    with pytest.raises(ValueError, match="control characters"):
        supaprobe.SupabaseProbe("https://abcdefghijklmnop.supabase.co", "bad\r\nkey")
    local_sp = supaprobe.SupabaseProbe("http://127.0.0.1:54321", "anon-key")
    assert local_sp.base == "http://127.0.0.1:54321"

    with pytest.raises(exploit.ExploitError, match="control characters"):
        exploit.validate_localhost("http://127.0.0.1:8000/\r\nX-Test: 1")
    with pytest.raises(exploit.ExploitError, match="control characters"):
        probe.Target("http://127.0.0.1:8000\n", own=False, rate=5.0, max_requests=5)

    t = probe.Target("http://127.0.0.1:8000", own=False, rate=10.0, max_requests=5)
    with pytest.raises(exploit.ExploitError, match="control characters"):
        t.request("GET", "/ok", headers={"X-Custom": "val\r\nInjected: 1"})
    with pytest.raises(exploit.ExploitError, match="control characters"):
        t.request("GET", "/ok\r\n")
