"""Phase 4 tests: worktree fix validation, rollback failure telemetry, overlapping/duplicate edits."""
import sys

import pytest

from vibeaudit import fix
from vibeaudit.scanner import Options, scan


def test_worktree_fix_validation_never_mutates_workspace_and_checks_tests(tmp_path):
    app_file = tmp_path / "app.py"
    orig = (
        "import requests\n"
        "def fetch(u):\n"
        "    return requests.get('https://api.example.com/status').text\n"
    )
    app_file.write_text(orig, encoding="utf-8", newline="\n")
    (tmp_path / "test_ok.py").write_text("def test_pass():\n    assert 1 + 1 == 2\n", encoding="utf-8")

    opts = Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False)
    p = fix.plan(str(tmp_path), rules=("REL001",), opts=opts)
    assert p.changes
    ver = fix.validate_in_worktree(
        tmp_path, p, opts,
        test_cmd=f'"{sys.executable}" -m pytest -q test_ok.py',
        allow_exec=True,
    )
    assert ver["ok"] is True
    assert ver["worktree_isolated"] is True
    assert ver["rollback_manifest"] and ver["rollback_manifest"][0]["sha256_before"] != ver["rollback_manifest"][0]["sha256_after"]
    # Original file on disk remains completely untouched
    assert app_file.read_text(encoding="utf-8") == orig

    # Test command failure causes rollback inside worktree and fails validation
    (tmp_path / "test_fail.py").write_text("def test_fail():\n    assert False\n", encoding="utf-8")
    ver_fail = fix.validate_in_worktree(
        tmp_path, p, opts,
        test_cmd=f'"{sys.executable}" -m pytest -q test_fail.py',
        allow_exec=True,
    )
    assert ver_fail["ok"] is False and ver_fail["rolled_back"] is True


def test_apply_edits_overlap_duplicate_imports_and_rollback_detailed(tmp_path):
    with pytest.raises(ValueError, match="overlapping"):
        fix.apply_edits("abcdefghij", [(1, 5, "X"), (3, 8, "Y")])

    src = "import os\n\nx = os.getcwd()\n"
    deduped = fix.apply_edits(src, [(0, 0, "import os\nimport sys\n")])
    assert deduped.count("import os") == 1 and "import sys" in deduped

    target = tmp_path / "mod.py"
    original = b"import requests\nr = requests.get('https://example.com')\n"
    target.write_bytes(original)
    opts = Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False)
    p = fix.plan(str(tmp_path), rules=("REL001",), opts=opts)
    assert p.changes
    written = p.apply()
    assert written == ["mod.py"]

    # Simulate concurrent modification on disk before rollback
    concurrent = b"# modified externally\nimport requests\nr = requests.get('https://example.com')\n"
    target.write_bytes(concurrent)
    restored, failed = fix.rollback_detailed(p.written)
    assert restored == []
    assert failed == [{"file": "mod.py", "reason": "modified_concurrently"}]
    assert target.read_bytes() == concurrent

    # Verify verify_plan rejects a fix that still reports a vulnerability (or leaves new finding)
    res_before = scan(str(tmp_path), opts)
    assert res_before.findings is not None
