"""`vibeaudit attest`: in-toto statement, DSSE envelope, signing with the user's own SSH key, and `attest verify`."""
import base64
import json
import shutil
import subprocess

import pytest

from vibeaudit import attest
from vibeaudit.cli import main


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.py").write_text("x = 1\n")
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "init"], check=True)
    subprocess.run([*git, "remote", "add", "origin", "https://user:secret@example.invalid/o/r.git"], check=True)
    return tmp_path


def _report(path, findings):
    path.write_text(json.dumps({"tool": "vibeaudit", "version": "1", "summary": {"counts": {}}, "meta": {},
                                "findings": findings}))
    return path


def test_unsigned_statement_and_policy(repo, tmp_path):
    rep = _report(tmp_path / "r.json", [{"severity": "medium", "gates": True}, {"severity": "critical", "gates": False}])
    stmt = attest.statement(rep, repo, "high")
    assert stmt["predicate"]["verificationResult"] == "PASSED"  # the critical one does not gate
    assert attest.statement(rep, repo, "medium")["predicate"]["verificationResult"] == "FAILED"
    assert stmt["subject"][0]["name"] == "git+https://example.invalid/o/r.git"  # credentials stripped
    assert len(stmt["subject"][0]["digest"]["gitCommit"]) == 40
    assert len(stmt["predicate"]["dataBundle"]["sha256"]) == 64
    env = attest.envelope(stmt)
    assert env["signatures"] == []
    with pytest.raises(attest.AttestError, match="unsigned"):
        attest.verify(env)
    assert attest.verify(env, allow_unsigned=True)[0] == stmt


def test_cli_and_tamper(repo, tmp_path, capsys):
    rep = _report(tmp_path / "r.json", [])
    out = tmp_path / "att.json"
    assert main(["attest", str(rep), "--repo", str(repo), "-o", str(out)]) == 0
    assert main(["attest", "verify", str(out), "--allow-unsigned", "--require-pass"]) == 0
    assert "PASSED" in capsys.readouterr().out
    env = json.loads(out.read_text())
    env["payloadType"] = "text/plain"
    out.write_text(json.dumps(env))
    assert main(["attest", "verify", str(out), "--allow-unsigned"]) == 2


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_ssh_sign_and_verify(repo, tmp_path):
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "me", "-f", str(key)], check=True)
    signers = tmp_path / "allowed"
    signers.write_text("me@example.invalid " + (tmp_path / "k.pub").read_text())
    stmt = attest.statement(_report(tmp_path / "r.json", []), repo)
    env = attest.envelope(stmt, "ssh", str(key))
    assert env["signatures"][0]["keyid"].startswith("ssh:SHA256:")
    got, checked = attest.verify(env, str(signers), "me@example.invalid")
    assert got == stmt and "SSH signature" in checked[0]
    forged = dict(stmt, predicate=dict(stmt["predicate"], verificationResult="PASSED", scan={}))
    env["payload"] = base64.b64encode(json.dumps(forged).encode()).decode()
    with pytest.raises(attest.AttestError, match="SSH signature check failed"):
        attest.verify(env, str(signers), "me@example.invalid")
