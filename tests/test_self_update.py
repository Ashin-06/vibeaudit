"""Self-update tiers (docs/SELF_UPDATE.md): feed channels, promotion, rollback, the kill switch, freeze, the
report's record of the bundle, rule proposals and the proposal path check."""
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

from vibeaudit import cli, feed, store, updater
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import check_proposal_paths  # noqa: E402
import feed_channel  # noqa: E402
import propose_rules  # noqa: E402
from _feed_signer import build, generate_key  # noqa: E402

KEY = generate_key(1024)
OTHER = generate_key(1024)
PUBLIC = {"n": KEY["n"], "e": KEY["e"]}
A = {"slopsquatted": [], "model_sunsets": [], "prompt_injection": []}
B = {**A, "model_sunsets": [{"id": "test-model-9", "date": "2020-01-01", "source": "https://example.org"}]}
KILL = {**A, "disabled_rules": [{"id": "BE003", "reason": "test", "source": "https://example.org"}]}
T0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def signed(data, days_ago=0.0, key=KEY):
    return build(data, key, now=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_ago))


@pytest.fixture
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(store, "ENABLED", True)
    monkeypatch.setattr(feed, "public_key", lambda: PUBLIC)
    feed._WARNED.clear()
    updater.forget_loaded_data()
    yield tmp_path / "cache" / "data"
    updater.forget_loaded_data()


def serve(*bundles):
    """A fetch that answers the feed URL with each bundle in turn."""
    seen = []

    def fetch(url):
        seen.append(url)
        return bundles[min(len(seen), len(bundles)) - 1]
    fetch.seen = seen  # type: ignore[attr-defined]
    return fetch


# ------------------------------------------------------------------ client: signature, channel, freeze, rollback
def test_update_rejects_bad_signature_and_keeps_current(cache):
    good = signed(A, days_ago=1)
    assert updater._update_feed(print, serve(good)) == 0
    forged = signed(B, key=OTHER)
    assert updater._update_feed(print, serve(forged)) == 1
    assert (cache / feed.FEED).read_bytes() == good
    tampered = json.loads(signed(B))
    tampered["payload"] = tampered["payload"].replace("test-model-9", "test-model-8")
    assert updater._update_feed(print, serve(json.dumps(tampered).encode())) == 1
    assert (cache / feed.FEED).read_bytes() == good


def test_channel_url_and_report_records_bundle(cache, tmp_path, monkeypatch):
    monkeypatch.delenv("VIBEAUDIT_FEED_URL", raising=False)
    assert updater.set_state(channel="canary")
    fetch = serve(signed(B))
    assert updater._update_feed(print, fetch) == 0
    assert fetch.seen == [updater.FEED_BASE + "canary/threat_feed.json"]
    updater.forget_loaded_data()
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    meta = scan(str(tmp_path / "app.py"), Options(offline=True, external="none", cache=False)).meta["threat_feed"]
    raw = (cache / feed.FEED).read_bytes()
    import hashlib
    assert meta["source"] == "feed" and meta["channel"] == "canary" and meta["sha256"] == hashlib.sha256(raw).hexdigest()


def test_report_records_shipped_data_without_feed(cache, tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    meta = scan(str(tmp_path / "app.py"), Options(offline=True, external="none", cache=False)).meta["threat_feed"]
    assert meta["source"] == "shipped" and len(meta["sha256"]) == 64 and meta["channel"] is None


def test_canary_to_stable_switch_accepts_older_stable(cache):
    assert updater.set_state(channel="canary")
    assert updater._update_feed(print, serve(signed(B))) == 0
    assert updater.set_state(channel="stable")
    assert updater._update_feed(print, serve(signed(A, days_ago=2))) == 0  # older, but a channel switch
    assert updater._update_feed(print, serve(signed(A, days_ago=3))) == 1  # older on the same channel: refused


def test_freeze_pins_the_bundle(cache):
    first = signed(A, days_ago=1)
    assert updater._update_feed(print, serve(first)) == 0
    assert cli.main(["update", "--freeze"]) == 0
    fetch = serve(signed(B))
    assert updater._update_feed(print, fetch) == 0 and fetch.seen == []
    assert (cache / feed.FEED).read_bytes() == first
    updater.refresh_feed_for_scan(print, fetch)
    assert fetch.seen == []
    assert cli.main(["update", "--unfreeze"]) == 0
    assert updater._update_feed(print, fetch) == 0 and (cache / feed.FEED).read_bytes() != first


def test_rollback_restores_previous_and_freezes(cache):
    first, second = signed(A, days_ago=1), signed(B)
    assert updater._update_feed(print, serve(first)) == 0
    assert updater._update_feed(print, serve(second)) == 0
    assert cli.main(["update", "--rollback"]) == 0
    assert (cache / feed.FEED).read_bytes() == first and feed.state()["frozen"]
    assert updater.rollback_feed(print) == 1  # nothing left to roll back to


def test_rollback_rejects_tampered_previous(cache):
    assert updater._update_feed(print, serve(signed(A, days_ago=1))) == 0
    assert updater._update_feed(print, serve(signed(B))) == 0
    (cache / updater.PREVIOUS).write_bytes(signed(A, key=OTHER))
    current = (cache / feed.FEED).read_bytes()
    assert updater.rollback_feed(print) == 1
    assert (cache / feed.FEED).read_bytes() == current and not feed.state()["frozen"]


def test_scan_start_update_is_daily(cache):
    fetch = serve(signed(A))
    updater.refresh_feed_for_scan(print, fetch)
    updater.refresh_feed_for_scan(print, fetch)
    assert len(fetch.seen) == 1


# ------------------------------------------------------------------ kill switch
def test_kill_switch_disables_rule(cache, tmp_path):
    app = tmp_path / "app.py"
    app.write_text("def run(code):\n    return eval(code)\n", encoding="utf-8")
    opts = dict(offline=True, external="none", cache=False, min_severity="low", include_preview=True)
    assert any(f.rule_id == "BE003" for f in scan(str(app), Options(**opts)).findings)
    (cache / feed.FEED).parent.mkdir(parents=True, exist_ok=True)
    (cache / feed.FEED).write_bytes(signed(KILL))
    updater.forget_loaded_data()
    res = scan(str(app), Options(**opts))
    assert not any(f.rule_id == "BE003" for f in res.findings)
    assert res.meta["threat_feed"]["disabled_rules"] == ["BE003"]


def test_kill_switch_entry_is_validated():
    with pytest.raises(feed.FeedError, match="disabled_rules"):
        feed.check_data({**A, "disabled_rules": [{"id": "be003; rm", "reason": "x", "source": "y"}]})
    with pytest.raises(feed.FeedError, match="disabled_rules"):
        feed.check_data({**A, "disabled_rules": [{"id": "BE003"}]})


# ------------------------------------------------------------------ server: publish, promote, hold, rollback, health
def test_promotion_waits_n_clean_days_and_copies_bytes(tmp_path):
    d = tmp_path / "fb"
    old, new = signed(A, days_ago=1), signed(B)
    feed_channel.publish(d, old, "c1", rollback=True, key=PUBLIC, at=T0)
    feed_channel.publish(d, new, "c2", key=PUBLIC, at=T0)
    assert "promotes after" in feed_channel.promote(d, days=3, key=PUBLIC, at=T0 + dt.timedelta(days=2))
    assert "promoted" in feed_channel.promote(d, days=3, key=PUBLIC, at=T0 + dt.timedelta(days=3))
    assert (d / "stable" / "threat_feed.json").read_bytes() == new == (d / "threat_feed.json").read_bytes()
    assert [h["commit"] for h in feed_channel.load(d)["history"]] == ["c1", "c2"]


def test_republished_same_data_keeps_its_age(tmp_path):
    d = tmp_path / "fb"
    feed_channel.publish(d, signed(B, days_ago=1), "c1", key=PUBLIC, at=T0)
    feed_channel.publish(d, signed(B), "c1", key=PUBLIC, at=T0 + dt.timedelta(days=2))
    assert feed_channel.load(d)["canary"]["since"] == T0.isoformat()


def test_promotion_refuses_unsigned_or_swapped_bundle(tmp_path):
    d = tmp_path / "fb"
    feed_channel.publish(d, signed(B), "c1", key=PUBLIC, at=T0)
    (d / "canary" / "threat_feed.json").write_bytes(signed(B, key=OTHER))
    with pytest.raises(feed.FeedError):
        feed_channel.promote(d, days=0, key=PUBLIC, at=T0)
    (d / "canary" / "threat_feed.json").write_bytes(signed(A))  # signed, but not the bundle channels.json records
    with pytest.raises(feed.FeedError, match="not the bundle"):
        feed_channel.promote(d, days=0, key=PUBLIC, at=T0)
    assert not (d / "stable").exists()


def test_hold_stops_publish_and_promotion_until_cleared(tmp_path):
    d = tmp_path / "fb"
    feed_channel.publish(d, signed(B), "c1", key=PUBLIC, at=T0)
    feed_channel.hold(d, "benchmark run 1: BE001 precision 0.50, baseline 0.90", at=T0)
    assert "held" in feed_channel.promote(d, days=0, key=PUBLIC, at=T0)
    assert "held" in feed_channel.publish(d, signed(A), "c2", key=PUBLIC, at=T0)
    assert "rollback" in feed_channel.publish(d, signed(A), "c0", rollback=True, key=PUBLIC, at=T0)
    assert (d / "stable" / "threat_feed.json").is_file()
    feed_channel.clear_hold(d)
    assert feed_channel.load(d)["hold"] is None


def test_rollback_ref_blames_a_fresh_promotion(tmp_path):
    d = tmp_path / "fb"
    feed_channel.publish(d, signed(A, days_ago=1), "good", rollback=True, key=PUBLIC, at=T0)
    feed_channel.publish(d, signed(B), "suspect", key=PUBLIC, at=T0)
    feed_channel.promote(d, days=0, key=PUBLIC, at=T0 + dt.timedelta(days=1))
    assert feed_channel.rollback_ref(d, at=T0 + dt.timedelta(days=1, hours=5)) == "good"
    assert feed_channel.rollback_ref(d, at=T0 + dt.timedelta(days=5)) == "suspect"  # stable has been fine for days


def test_health_detects_precision_drop_and_error_spike():
    base = {"rules": {"BE001": {"precision": 0.9}, "BE002": {"precision": 0.9}}}
    bench = {"rules": {"BE001": {"precision": 0.5, "tp": 5, "fp": 5}, "BE002": {"precision": 0.88, "tp": 9, "fp": 1}}}
    assert feed_channel.health("benchmark", bench, base) == ["BE001: precision 0.50, baseline 0.90"]
    rw = {"repos": [{"name": "r", "failures": ["2 internal analyzer error(s)", "missed BE001 at a.py:3"]}]}
    assert feed_channel.health("realworld", rw) == ["r: 2 internal analyzer error(s)"]
    assert feed_channel.health("realworld", {"repos": [{"name": "r", "failures": []}]}) == []


def test_publish_cli_reads_bounded_feed(tmp_path, monkeypatch):
    d = tmp_path / "fb"
    signed_file = tmp_path / "threat_feed.json"
    raw = signed(A)
    signed_file.write_bytes(raw)
    monkeypatch.setattr(feed, "public_key", lambda: PUBLIC)
    assert feed_channel.main(["publish", str(d), str(signed_file), "--commit", "abc1234"]) == 0
    assert (d / "canary" / feed_channel.FEED).read_bytes() == raw

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * (feed.MAX_FEED_BYTES + 1))
    assert feed_channel.main(["publish", str(d), str(oversized), "--commit", "abc1234"]) == 1


def test_feed_branch_script_checkout_and_push(tmp_path):
    import shutil
    import subprocess

    script = ROOT / "tools" / "feed_branch.sh"
    src = script.read_text(encoding="utf-8")
    assert "GIT_INDEX_FILE=$(mktemp " not in src

    bash = shutil.which("bash")
    git = shutil.which("git")
    if sys.platform == "win32" or not bash or not git:
        pytest.skip("POSIX bash checkout/push test runs on Linux/macOS")
    if subprocess.run([bash, "-c", "realpath -m /tmp >/dev/null 2>&1"], check=False).returncode != 0:
        pytest.skip("GNU realpath -m not available in bash")

    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    fb = tmp_path / "fb"
    subprocess.run([git, "init", "--bare", str(origin)], check=True)
    subprocess.run([git, "init", str(work)], check=True)
    subprocess.run([git, "-C", str(work), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run([git, "-C", str(work), "config", "user.name", "Test"], check=True)
    subprocess.run([git, "-C", str(work), "remote", "add", "origin", str(origin)], check=True)
    (work / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run([git, "-C", str(work), "add", "README.md"], check=True)
    subprocess.run([git, "-C", str(work), "commit", "-m", "init"], check=True)

    r1 = subprocess.run([bash, str(script), "checkout", str(fb)], cwd=work, capture_output=True, text=True, check=False)
    if r1.returncode != 0 and "mktemp" in r1.stderr:
        pytest.skip("mktemp unsupported in bash environment")
    assert r1.returncode == 0, r1.stderr
    (fb / "threat_feed.json").write_text('{"v": 1}\n', encoding="utf-8")
    r2 = subprocess.run([bash, str(script), "push", str(fb), "test publish 1"], cwd=work, capture_output=True, text=True, check=False)
    assert r2.returncode == 0, r2.stderr

    fb2 = tmp_path / "fb2"
    r3 = subprocess.run([bash, str(script), "checkout", str(fb2)], cwd=work, capture_output=True, text=True, check=False)
    assert r3.returncode == 0, r3.stderr
    assert (fb2 / "threat_feed.json").read_text(encoding="utf-8") == '{"v": 1}\n'
    (fb2 / "threat_feed.json").write_text('{"v": 2}\n', encoding="utf-8")
    r4 = subprocess.run([bash, str(script), "push", str(fb2), "test publish 2"], cwd=work, capture_output=True, text=True, check=False)
    assert r4.returncode == 0, r4.stderr


# ------------------------------------------------------------------ tier 2: proposals and the path check
INPUTS = {
    "realworld": [{"repos": [{"name": "app", "failures": ["missed BE001 at src/db.py:12", "1 internal analyzer error(s)"]}]}],
    "benchmark": [{"repos": {"svc": {"lost_tp": ["BE002 web/run.js:4"]}}}],
    "issues": [[{"number": 7, "title": "BE006 flags a safe join", "body": "", "labels": [{"name": "false-positive"}], "url": "u"},
                {"number": 8, "title": "unrelated", "body": "", "labels": [{"name": "bug"}]}]],
    "feedback": [{"entries": [{"rule": "AUTH001", "verdict": "false-positive"}] * 3}],
    "advisories": [[{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "summary": "Path traversal", "cwes": [{"cwe_id": "CWE-22"}],
                     "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "mcp-server-files"}}]},
                    {"ghsa_id": "GHSA-dddd-eeee-ffff", "summary": "unrelated",
                     "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "django"}}]}],
                   {"vulns": [{"id": "PYSEC-1", "summary": "eval", "database_specific": {"cwe_ids": ["CWE-94"]},
                               "affected": [{"package": {"ecosystem": "PyPI", "name": "langchain"}}]}]}],
}


def test_proposals_are_deterministic_and_complete(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    new = propose_rules.propose(INPUTS, a)
    assert new == propose_rules.propose(INPUTS, b) and len(new) == 6
    files = sorted(p.relative_to(a).as_posix() for p in a.rglob("*") if p.is_file())
    assert files == sorted(p.relative_to(b).as_posix() for p in b.rglob("*") if p.is_file())
    assert all((a / f).read_bytes() == (b / f).read_bytes() for f in files)
    manifest = json.loads((a / "proposals" / "manifest.json").read_text(encoding="utf-8"))["proposals"]
    kinds = sorted(p["kind"] for p in manifest)
    assert kinds == ["advisory", "advisory", "false-positive", "false-positive", "recall-gap", "recall-gap"]
    for p in manifest:
        assert len(p["files"]) == 3 and all((a / f).is_file() for f in p["files"])
        assert not check_proposal_paths.problems(p["files"])
    adv = next(p for p in manifest if p["source"].get("id") == "GHSA-aaaa-bbbb-cccc")
    assert adv["class"] == "path" and "os.path.join" in (a / next(f for f in adv["files"] if "vulnerable" in f)).read_text(encoding="utf-8")
    assert propose_rules.propose(INPUTS, a) == []  # already in the manifest


def test_proposal_stub_loads_as_plugin(tmp_path):
    from vibeaudit import plugins

    new = propose_rules.propose({"advisories": INPUTS["advisories"]}, tmp_path, max_new=1)
    try:
        plugins.load(str(tmp_path / "proposals" / new[0] / "rule.py"))
        assert new[0] in plugins.REGISTRY
    finally:
        plugins.unregister(new[0])


def test_proposal_path_check():
    ok = ["proposals/PR1/rule.py", "proposals/manifest.json", "tests/fixtures/proposals/PR1/fixed.py",
          "src/vibeaudit/data/threat_data.json", "src/vibeaudit/data/rule_evidence.json", "benchmark/labels/x.json"]
    assert check_proposal_paths.problems(ok) == []
    never = ["src/vibeaudit/scanner.py", "src/vibeaudit/report.py", "src/vibeaudit/updater.py", "src/vibeaudit/feed.py",
             "src/vibeaudit/feedback.py", "src/vibeaudit/data/feed_key.json", "tools/sign_feed.py", "tools/_feed_signer.py",
             "tools/propose_rules.py", ".github/workflows/ci.yml", "proposals/../src/vibeaudit/cli.py",
             "src/vibeaudit/data/sub/x.json", "tests/test_feed.py"]
    assert len(check_proposal_paths.problems(never)) == len(never)
    assert check_proposal_paths.main(["src/vibeaudit/scanner.py"]) == 1
    assert check_proposal_paths.main(ok) == 0
