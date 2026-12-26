"""Cyclomatic complexity ratchet gate for src/vibeaudit modules.

    python tools/check_complexity.py --write   # refresh tools/complexity_baseline.json
    python tools/check_complexity.py --check   # fail on regressions or CC > GLOBAL_MAX_CC
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src" / "vibeaudit"
BASELINE_PATH = ROOT / "tools" / "complexity_baseline.json"

NEW_FUNC_LIMIT = 25
GLOBAL_MAX_CC = 100


def function_cc(node: ast.AST) -> int:
    """Compute McCabe-style cyclomatic complexity over direct statements (1 + branches)."""
    c = 1
    for n in ast.walk(node):
        if isinstance(
            n,
            (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.comprehension),
        ):
            c += 1
        elif isinstance(n, ast.BoolOp):
            c += len(n.values) - 1
    return c


class _ModuleVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, counts: Dict[str, int]) -> None:
        self.filename = filename
        self.counts = counts
        self.stack: List[str] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    def _visit_fn(self, node: ast.AST, name: str) -> None:
        qual = ".".join([*self.stack, name]) if self.stack else name
        key = f"{self.filename}:{qual}"
        if key in self.counts:
            key = f"{key}@{getattr(node, 'lineno', 0)}"
        self.counts[key] = function_cc(node)
        self.stack.append(name)
        self.generic_visit(node)
        self.stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_fn(node, node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_fn(node, node.name)


def measure_all(src_dir: Path = SRC_DIR) -> Dict[str, int]:
    """Return mapping `module.py:qualname -> CC` for every function/method in `src/vibeaudit`."""
    counts: Dict[str, int] = {}
    for path in sorted(src_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        _ModuleVisitor(path.name, counts).visit(tree)
    return dict(sorted(counts.items()))


def build_baseline(src_dir: Path = SRC_DIR) -> Dict[str, int]:
    """Snapshot every function above NEW_FUNC_LIMIT as the complexity ratchet ceiling."""
    return {k: v for k, v in measure_all(src_dir).items() if v > NEW_FUNC_LIMIT}


def check(baseline_path: Path = BASELINE_PATH, src_dir: Path = SRC_DIR) -> List[str]:
    """Return plain-ASCII violation strings, or [] if all complexity gates pass."""
    if not baseline_path.is_file():
        return [f"missing complexity baseline at {baseline_path}"]
    baseline: Dict[str, int] = json.loads(baseline_path.read_text(encoding="utf-8"))
    measured = measure_all(src_dir)
    errors: List[str] = []
    for key, val in measured.items():
        if val > GLOBAL_MAX_CC:
            errors.append(f"{key}: CC={val} exceeds GLOBAL_MAX_CC={GLOBAL_MAX_CC}")
        elif key in baseline:
            if val > baseline[key]:
                errors.append(f"{key}: CC regressed from {baseline[key]} to {val}")
        elif val > NEW_FUNC_LIMIT:
            errors.append(f"{key}: new function has CC={val} > NEW_FUNC_LIMIT={NEW_FUNC_LIMIT}")
    return errors


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Enforce cyclomatic complexity ratchet on src/vibeaudit.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Write current baseline to tools/complexity_baseline.json")
    mode.add_argument("--check", action="store_true", help="Verify complexity against tools/complexity_baseline.json")
    a = ap.parse_args(argv)
    if a.write:
        data = build_baseline()
        BASELINE_PATH.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {len(data)} baseline entries to {BASELINE_PATH.relative_to(ROOT)}")
        return 0
    errors = check()
    if errors:
        for e in errors:
            print(f"complexity gate failed: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
