"""Deterministic fast offline scan-time performance budget checks."""
from __future__ import annotations

import time
from pathlib import Path

from helpers import materialize
from vibeaudit.scanner import Options, scan


def _build_mixed_repo(root: Path, count: int = 200) -> None:
    for i in range(count // 2):
        sub = root / f"pkg{i % 10}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"mod_{i}.py").write_text(
            f"def handler_{i}(name: str) -> dict:\n    return {{'hello': name}}\n",
            encoding="utf-8",
        )
        (sub / f"comp_{i}.js").write_text(
            f"export function view_{i}(x) {{ return String(x); }}\n",
            encoding="utf-8",
        )
    (root / "pkg0" / "vuln.py").write_text(
        "import os\ndef run_cmd(arg: str):\n    os.system('echo ' + arg)\n",
        encoding="utf-8",
    )
    (root / "config.yml").write_text("service: demo\nversion: 1\n", encoding="utf-8")


def test_offline_scan_performance_budget(tmp_path):
    fixture_dir = materialize("vuln_flask_llm", tmp_path / "fixture")
    t0 = time.perf_counter()
    fix_res = scan(str(fixture_dir), Options(offline=True, external="none", cache=False, feedback=False))
    fix_elapsed = time.perf_counter() - t0
    assert fix_res.meta.get("internal_errors", []) == []
    assert fix_res.meta.get("files_scanned", 0) > 0
    assert fix_res.findings
    assert fix_elapsed < 10.0, f"vuln_flask_llm scan took {fix_elapsed:.2f}s"

    repo_dir = tmp_path / "mixed_200"
    repo_dir.mkdir()
    _build_mixed_repo(repo_dir, 200)
    t1 = time.perf_counter()
    res = scan(str(repo_dir), Options(offline=True, external="none", cache=False, feedback=False))
    elapsed = time.perf_counter() - t1
    assert res.meta.get("internal_errors", []) == []
    assert res.meta.get("files_scanned", 0) >= 200
    assert ("pkg0/vuln.py", 3, "BE002") in {(f.file, f.line, f.rule_id) for f in res.findings}
    assert elapsed < 15.0, f"200-file mixed repo scan took {elapsed:.2f}s"
