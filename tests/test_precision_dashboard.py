"""Tests for tools/precision_dashboard.py offline per-language and per-framework dashboard generation."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import precision_dashboard as PD  # noqa: E402


def test_dashboard_metrics_match_benchmark_totals():
    data = PD.build_dashboard()
    ov_t = data["overall"]["tuned"]["all"]
    ov_h = data["overall"]["heldout"]["all"]
    assert ov_t["tp"] + ov_t["fp"] == ov_t["n"] == 3223
    assert ov_h["tp"] + ov_h["fp"] == ov_h["n"] == 1042

    # Sum across languages and frameworks preserves exact labelled totals
    lang_t = sum(v["tuned"]["all"]["n"] for v in data["by_language"].values())
    lang_h = sum(v["heldout"]["all"]["n"] for v in data["by_language"].values())
    fw_t = sum(v["tuned"]["all"]["n"] for v in data["by_framework"].values())
    fw_h = sum(v["heldout"]["all"]["n"] for v in data["by_framework"].values())
    assert (lang_t, lang_h) == (3223, 1042)
    assert (fw_t, fw_h) == (3223, 1042)

    # Wilson 95% CI invariants hold everywhere
    for section in (data["by_language"], data["by_framework"]):
        for row in section.values():
            for split in ("tuned", "heldout"):
                for tier in ("all", "stable"):
                    st = row[split][tier]
                    if st["n"] > 0:
                        lo, hi = st["ci_95"]
                        assert 0.0 <= lo <= st["precision"] <= hi <= 1.0


def test_dashboard_cli_check_and_json_output():
    chk = subprocess.run([sys.executable, str(ROOT / "tools" / "precision_dashboard.py"), "--check"],
                         capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr

    out = subprocess.run([sys.executable, str(ROOT / "tools" / "precision_dashboard.py"), "--format", "json"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    parsed = json.loads(out.stdout)
    assert "Python" in parsed["by_language"]
    assert "Next.js" in parsed["by_framework"]

    md = (ROOT / "docs" / "PRECISION_DASHBOARD.md").read_text(encoding="utf-8")
    assert "## Per-language precision" in md
    assert "## Per-framework precision" in md
