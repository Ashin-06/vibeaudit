"""Nothing the documentation calls stable disappears by accident: see docs/COMPATIBILITY.md."""
import json
import sys
from pathlib import Path

import vibeaudit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import public_contract  # noqa: E402

CONTRACT = json.loads(public_contract.CONTRACT.read_text(encoding="utf-8"))


def test_no_flag_rule_format_config_key_or_json_field_was_removed():
    gone = public_contract.removed(CONTRACT, public_contract.current())
    assert gone == [], ("removed from the public interface (docs/COMPATIBILITY.md has the deprecation steps; "
                        f"tests/public_contract.json is the record): {gone}")


def test_every_release_records_what_it_added():
    assert CONTRACT["version"] == vibeaudit.__version__, "run `python tools/public_contract.py --write` for this release"


def test_a_removal_is_caught_and_write_never_drops_one():
    now = public_contract.current()
    for part, item in (("rules", "BE001"), ("json_fields", "findings[].fingerprint"), ("report_formats", "sarif"),
                       ("config_keys", "fail_on")):
        less = {**now, part: [x for x in now[part] if x != item]}
        assert public_contract.removed(now, less) == [f"{part}: {item}"]
        assert item in public_contract.merge(now, less)[part]
    flags = {**now["flags"], "vibeaudit scan": [f for f in now["flags"]["vibeaudit scan"] if f != "--fail-on"]}
    assert public_contract.removed(now, {**now, "flags": flags}) == ["flag `vibeaudit scan --fail-on`"]
    assert public_contract.removed(now, {**now, "flags": {"vibeaudit": []}})
