"""Tests enforcing the cyclomatic complexity cap and ratchet gate."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_complexity_ratchet_passes():
    tools_dir = str(ROOT / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import check_complexity

    errors = check_complexity.check()
    assert errors == [], f"complexity violations: {errors}"
