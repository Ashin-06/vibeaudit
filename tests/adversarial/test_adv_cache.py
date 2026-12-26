"""A tampered scan cache must be rejected, not trusted: no injected paths, severities, flags or probe results."""
from __future__ import annotations

import json

import pytest

from vibeaudit import scancache, store
from vibeaudit.files import Project
from vibeaudit.model import Finding, Route

GOOD = Finding("BE002", "app.py", 3, "m", "high", fingerprint="a" * 32)


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(store, "ENABLED", True)
    monkeypatch.setattr(store, "cache_dir", lambda: tmp_path / "cache")
    root = tmp_path / "proj"
    root.mkdir()
    (root / ".dockerignore").write_text(".env\n")
    project = Project(root)
    project.disk = {("disk", str(root / "poetry.lock"), "exists"): False}
    scancache.save_snapshot_info(project, "fp", [GOOD], [Route("app.py", 1, "/x", ["GET"], "", "flask", "py")])
    return root


def load(root):
    return scancache.load_snapshot_info(Project(root), "fp")


def poison(root, **finding):
    path = scancache._snapshot_path(root)
    doc = json.loads(path.read_text())
    doc["findings"][0].update(finding)
    doc["integrity"] = scancache._sign_doc(doc)
    path.write_text(json.dumps(doc))


def test_unsigned_or_modified_cache_is_rejected_as_tampered(cache):
    path = scancache._snapshot_path(cache)
    doc = json.loads(path.read_text())
    doc["findings"][0]["message"] = "tampered without re-signing"
    path.write_text(json.dumps(doc))
    loaded, info = load(cache)
    assert loaded is None and info["reason"] == "tampered"

    doc.pop("integrity", None)
    path.write_text(json.dumps(doc))
    loaded2, info2 = load(cache)
    assert loaded2 is None and info2["reason"] == "tampered"


def test_clean_cache_round_trips(cache):
    got = load(cache)[0]
    assert got is not None and got[0][0].file == "app.py" and got[0][0].verification_status == "static"


@pytest.mark.parametrize("bad", [
    {"file": "/etc/passwd"}, {"file": "C:\\Windows\\win.ini"}, {"file": "\\\\attacker\\share\\a"}, {"file": "../x.py"},
    {"severity": "catastrophic"}, {"rule_id": "<script>"}, {"line": -1}, {"line": "3"}, {"preview": "false"},
])
def test_poisoned_entries_are_rejected(cache, bad):
    poison(cache, **bad)
    loaded, info = load(cache)
    assert loaded is None and info["reason"] == "corrupt"


def test_cache_can_never_claim_dynamic_confirmation(cache):
    poison(cache, confirmed="HTTP 200 for an unauthenticated request")
    got = load(cache)[0]
    assert got is not None and got[0][0].confirmed is None and got[0][0].verification_status == "static"


def test_route_flags_must_be_booleans(cache):
    path = scancache._snapshot_path(cache)
    doc = json.loads(path.read_text())
    doc["routes"][0]["has_auth"] = "yes"
    doc["integrity"] = scancache._sign_doc(doc)
    path.write_text(json.dumps(doc))
    assert load(cache)[0] is None


def test_a_changed_disk_fact_is_a_miss(cache):
    (cache / "poetry.lock").write_text("")
    loaded, info = load(cache)
    assert loaded is None and info["reason"] == "disk_changed"


@pytest.mark.parametrize("bad", [
    ["disk", "//attacker.invalid/share/x", "exists", False], ["disk", "\\\\attacker.invalid\\share", "exists", False],
    ["disk", "C:/Windows", "dir", True], ["disk", "../../outside", "exists", False],
    ["run", "x", False], ["disk", 5, "exists", False], ["disk"], "x", None,
])
def test_poisoned_disk_facts_are_rejected_before_the_disk_is_touched(cache, bad):
    path = scancache._snapshot_path(cache)
    doc = json.loads(path.read_text())
    doc["disk"] = [bad] if bad is not None else None
    doc["integrity"] = scancache._sign_doc(doc)
    path.write_text(json.dumps(doc))
    loaded, info = load(cache)
    assert loaded is None and info["reason"] == "corrupt"
