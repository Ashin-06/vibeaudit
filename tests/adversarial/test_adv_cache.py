"""A tampered scan cache must be rejected, not trusted: no injected paths, severities, flags or probe results."""
from __future__ import annotations

import json

import pytest

from vibeaudit import scancache, store
from vibeaudit.model import Finding, Route

GOOD = Finding("BE002", "app.py", 3, "m", "high", fingerprint="a" * 32)


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(store, "ENABLED", True)
    monkeypatch.setattr(store, "cache_dir", lambda: tmp_path / "cache")
    root = tmp_path / "proj"
    root.mkdir()
    scancache.save_snapshot(root, "fp", [GOOD], [Route("app.py", 1, "/x", ["GET"], "", "flask", "py")])
    return root


def poison(root, **finding):
    path = scancache._snapshot_path(root)
    doc = json.loads(path.read_text())
    doc["findings"][0].update(finding)
    path.write_text(json.dumps(doc))


def test_clean_cache_round_trips(cache):
    got = scancache.load_snapshot(cache, "fp")
    assert got is not None and got[0][0].file == "app.py" and got[0][0].verification_status == "static"


@pytest.mark.parametrize("bad", [
    {"file": "/etc/passwd"}, {"file": "C:\\Windows\\win.ini"}, {"file": "\\\\attacker\\share\\a"}, {"file": "../x.py"},
    {"severity": "catastrophic"}, {"rule_id": "<script>"}, {"line": -1}, {"line": "3"}, {"preview": "false"},
])
def test_poisoned_entries_are_rejected(cache, bad):
    poison(cache, **bad)
    loaded, info = scancache.load_snapshot_info(cache, "fp")
    assert loaded is None and info["reason"] == "corrupt"


def test_cache_can_never_claim_dynamic_confirmation(cache):
    poison(cache, confirmed="HTTP 200 for an unauthenticated request")
    got = scancache.load_snapshot(cache, "fp")
    assert got is not None and got[0][0].confirmed is None and got[0][0].verification_status == "static"


def test_route_flags_must_be_booleans(cache):
    path = scancache._snapshot_path(cache)
    doc = json.loads(path.read_text())
    doc["routes"][0]["has_auth"] = "yes"
    path.write_text(json.dumps(doc))
    assert scancache.load_snapshot(cache, "fp") is None
