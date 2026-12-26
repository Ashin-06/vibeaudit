"""`vibeaudit fix --prove`: a regression test for each deterministic fix, run against the code before and after it.

The test reads the fixed source file and fails while the flaw is in it (it checks the code, it does not import or run
it). A fix is proved when its test fails on the original file and passes on the fixed one. Both runs happen in a
temporary directory that holds only the source file and the test; pytest runs there with conftest files and project
config turned off, and jest or vitest from the project's node_modules. Running a test runner can still run code the
project installed, so the CLI asks for consent (--allow-exec) first.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .fix import JS_FIX_EXTS, Change, Plan
from .mcp_probe import printable
from .rules import RULES
from .store import _validate_rel_parts, loads_json, read_confined_bytes, verify_confined_path, write_atomic

MARKER = "VIBEAUDIT-REGRESSION"
RUN_TIMEOUT = 180

PY_HELPERS = '''

def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _const(node, value):
    return isinstance(node, ast.Constant) and node.value is value
'''

# rule -> the body of `_flaws(tree)`, which yields the line of every place the flaw is in the file
PY: Dict[str, str] = {
    "REL001": '''
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            d = _dotted(n.func)
            http = re.fullmatch(r"requests\\.(?:get|post|put|patch|delete|head|options|request)", d) or d.endswith("urlopen")
            if http and not any(k.arg in (None, "timeout") for k in n.keywords) \\
                    and not (d.endswith("urlopen") and len(n.args) >= 3):
                yield n.lineno''',
    "BE013": '''
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            for k in n.keywords:
                if k.arg == "verify" and _const(k.value, False):
                    yield n.lineno''',
    "BE011": '''
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            for k in n.keywords:
                if k.arg == "debug" and _const(k.value, True):
                    yield n.lineno
        elif isinstance(n, ast.Assign) and _const(n.value, True) \\
                and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in n.targets):
            yield n.lineno''',
    "AUTH011": '''
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _dotted(n.func).endswith("jwt.decode") \\
                and not any(k.arg in (None, "algorithms", "verify") for k in n.keywords):
            yield n.lineno''',
    "BE016": '''
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            for k in n.keywords:
                if k.arg == "algorithms" and isinstance(k.value, (ast.List, ast.Tuple)) and any(
                        isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in k.value.elts):
                    yield n.lineno''',
    "BE012": '''
    def wild(v):
        return isinstance(v, ast.Constant) and v.value == "*" or isinstance(v, (ast.List, ast.Tuple)) and any(
            isinstance(e, ast.Constant) and e.value == "*" for e in v.elts)
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        kws = {k.arg: k.value for k in n.keywords}
        name = _dotted(n.func).rsplit(".", 1)[-1]
        if name == "CORS" and ("origins" not in kws and "resources" not in kws or wild(kws.get("origins"))):
            yield n.lineno
        elif name == "add_middleware" and n.args and "CORS" in _dotted(n.args[0]) and wild(kws.get("allow_origins")):
            yield n.lineno''',
}

# rule -> JavaScript regular expressions (source, flags) that match the flaw
JS: Dict[str, List[Tuple[str, str]]] = {
    "BE013": [(r"\brejectUnauthorized\s*:\s*false\b", "g")],
    "BE016": [(r"\bignoreExpiration\s*:\s*true\b", "g"), (r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", "gi")],
    "BE012": [(r"\bcors\s*\(\s*\{[^}]*\borigin\s*:\s*(?:['\"]\*['\"]|true\b)", "g")],
}


def coverage() -> List[Tuple[str, str, str]]:
    """(rule, title, languages) for every rule `--prove` writes a test for."""
    rules = sorted(set(PY) | set(JS))
    return [(r, RULES[r].title, ", ".join(x for x, d in (("Python (pytest)", PY), ("JavaScript/TypeScript (jest, vitest)", JS))
                                          if r in d)) for r in rules]


@dataclass
class Proof:
    rule: str
    file: str
    status: str  # proved | not-proved | no test template
    detail: str = ""
    test_file: str = ""
    test_text: str = ""


def _slug(rel: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", rel.lower()).strip("_")


def _test_dir(root: Path, names: Sequence[str]) -> str:
    return next((n for n in names if (root / n).is_dir()), "")


def js_runner(root: Path) -> Optional[Tuple[str, Path]]:
    """("vitest" or "jest", the runner binary in node_modules), when the project declares and installed one."""
    try:
        pkg = loads_json(read_confined_bytes(root, Path("package.json"), 5 * 1024 * 1024).decode("utf-8"))
    except (OSError, PermissionError, ValueError):
        return None
    if not isinstance(pkg, dict):
        return None
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    for name in ("vitest", "jest"):
        if name in deps:
            exe = root / "node_modules" / ".bin" / (name + (".cmd" if os.name == "nt" else ""))
            return (name, exe) if exe.is_file() else None
    return None


def py_test(rule: str, rel: str, test_dir: str) -> Tuple[str, str]:
    path = f"{test_dir + '/' if test_dir else ''}test_vibeaudit_{rule.lower()}_{_slug(rel)}.py"
    depth = len(Path(test_dir).parts) if test_dir else 0
    text = (f'"""Regression test for {rule} ({RULES[rule].title}), written by `vibeaudit fix --prove`.\n\n'
            f'It parses {rel} and fails if the flaw comes back. It reads the code; it does not import it.\n"""\n'
            "import ast\nimport re  # noqa: F401\nfrom pathlib import Path\n\n"
            f"SOURCE = Path(__file__).resolve().parents[{depth}] / {rel!r}\n" + PY_HELPERS +
            "\n\ndef _flaws(tree):" + PY[rule] + "\n\n\n"
            f"def test_{rule.lower()}_{_slug(rel)}():\n"
            '    bad = sorted(set(_flaws(ast.parse(SOURCE.read_text(encoding="utf-8")))))\n'
            f'    assert not bad, f"{MARKER}: {rule} is back in {rel} at lines {{bad}}"\n')
    return path, text


def js_test(rule: str, rel: str, test_dir: str, runner: str) -> Tuple[str, str]:
    path = f"{test_dir + '/' if test_dir else ''}vibeaudit-{rule.lower()}-{_slug(rel)}.test.js"
    up = "/".join([".."] * len(Path(test_dir).parts)) or "."
    pats = ", ".join(f"new RegExp({json.dumps(p)}, {json.dumps(f)})" for p, f in JS[rule])
    if runner == "vitest":
        head = ('import { test, expect } from "vitest";\nimport fs from "node:fs";\nimport path from "node:path";\n'
                'import { fileURLToPath } from "node:url";\n\nconst here = path.dirname(fileURLToPath(import.meta.url));\n')
    else:
        head = 'const fs = require("fs");\nconst path = require("path");\n\nconst here = __dirname;\n'
    text = (f"// Regression test for {rule} ({RULES[rule].title}), written by `vibeaudit fix --prove`.\n"
            f"// It reads {rel} and fails if the flaw comes back.\n" + head +
            f"const SOURCE = path.join(here, {json.dumps(up)}, {json.dumps(rel)});\n\n"
            f"test({json.dumps(f'{rule} stays fixed in {rel}')}, () => {{\n"
            '  const text = fs.readFileSync(SOURCE, "utf8");\n'
            "  const bad = [];\n"
            f"  for (const re of [{pats}]) {{\n"
            "    for (const m of text.matchAll(re)) bad.push(text.slice(0, m.index).split(\"\\n\").length);\n"
            "  }\n"
            f'  expect(bad.length ? "{MARKER}: {rule} is back in {rel} at lines " + bad.join(", ") : "").toBe("");\n'
            "});\n")
    return path, text


def commands(root: Path, plan: Plan) -> List[str]:
    """The commands `--prove` would run, for the consent prompt."""
    out = []
    kinds = {"js" if c.file.lower().endswith(JS_FIX_EXTS) else "py" for c in plan.changes}
    if "py" in kinds:
        out.append(f"{sys.executable} -m pytest --noconftest (in a temporary directory)")
    run = js_runner(root) if "js" in kinds else None
    if run:
        out.append(f"{run[1]} (in a temporary directory)")
    return out


def _run(cmd: List[str], cwd: str) -> Tuple[int, str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "CI": "1"}
    try:
        p = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",  # noqa: S603 - fixed argv, consented
                           errors="replace", timeout=RUN_TIMEOUT, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _prove(root: Path, c: Change, rule: str, test_path: str, test_text: str, runner: Tuple[str, Path]) -> Tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="vibeaudit-prove-") as tmp:
        tmp_res = Path(tmp).resolve()
        try:
            _validate_rel_parts(Path(c.file))
            _validate_rel_parts(Path(test_path))
            src = (tmp_res / c.file).resolve()
            test = (tmp_res / test_path).resolve()
            if not src.is_relative_to(tmp_res) or not test.is_relative_to(tmp_res):
                return "not-proved", "refused unsafe file path outside temporary directory"
        except (PermissionError, ValueError, OSError):
            return "not-proved", "refused unsafe file path outside temporary directory"
        src.parent.mkdir(parents=True, exist_ok=True)
        test.parent.mkdir(parents=True, exist_ok=True)
        if not write_atomic(test, test_text.encode("utf-8")):
            return "not-proved", "cannot write temporary test file"
        if runner[0] == "pytest":
            ini = Path(tmp, "vibeaudit-pytest.ini")
            if not write_atomic(ini, b"[pytest]\n"):
                return "not-proved", "cannot write temporary pytest config"
            cmd = [str(runner[1]), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--noconftest", "-c", str(ini),
                   "--rootdir", tmp, str(test)]
        elif runner[0] == "vitest":
            cmd = [str(runner[1]), "run", "--root", tmp, str(test)]
        else:
            cmd = [str(runner[1]), "--ci", "--watchman=false", "--rootDir", tmp, str(test)]
        if not write_atomic(src, c.before.encode("utf-8")):
            return "not-proved", "cannot write temporary source file"
        rc, out = _run(cmd, tmp)
        if rc == 0 or MARKER not in out:
            why = "passed on the original code" if rc == 0 else f"did not run cleanly on the original code (exit {rc})"
            return "not-proved", f"the test {why}"
        if not write_atomic(src, c.after.encode("utf-8")):
            return "not-proved", "cannot write temporary fixed source file"
        rc, out = _run(cmd, tmp)
        if rc != 0:
            return "not-proved", f"the test still fails on the fixed code (exit {rc})"
    return "proved", f"fails before the fix, passes after ({runner[0]})"


def prove_plan(root: Path, plan: Plan) -> List[Proof]:
    """A proof for every fixed finding's rule and file in `plan`."""
    proofs: List[Proof] = []
    py_dir = _test_dir(root, ("tests", "test"))
    js_dir = _test_dir(root, ("__tests__", "tests", "test"))
    js = js_runner(root)
    pytest_ok = importlib.util.find_spec("pytest") is not None
    for c in plan.changes:
        is_js = c.file.lower().endswith(JS_FIX_EXTS)
        for rule in sorted({f.rule_id for f in c.fixed}):
            if rule not in (JS if is_js else PY):
                proofs.append(Proof(rule, c.file, "no test template"))
                continue
            if is_js and js is None:
                proofs.append(Proof(rule, c.file, "not-proved", "no jest or vitest in package.json and node_modules"))
                continue
            if not is_js and not pytest_ok:
                proofs.append(Proof(rule, c.file, "not-proved", "pytest is not installed"))
                continue
            runner = js if is_js and js else ("pytest", Path(sys.executable))
            path, text = js_test(rule, c.file, js_dir, runner[0]) if is_js else py_test(rule, c.file, py_dir)
            status, detail = _prove(root, c, rule, path, text, runner)
            proofs.append(Proof(rule, c.file, status, detail, path, text))
    return proofs


def keep_proved(plan: Plan, proofs: Sequence[Proof]) -> None:
    """Drop every change with a fix that was not proved, so `--apply` never writes it."""
    failed = {p.file: p for p in proofs if p.status == "not-proved"}
    for c in [c for c in plan.changes if c.file in failed]:
        plan.changes.remove(c)
        plan.skipped += [(f, f"not proved: {failed[c.file].detail}") for f in c.fixed]


def test_diff(proofs: Sequence[Proof]) -> str:
    """A new-file diff for every proved test."""
    out = []
    for p in proofs:
        if p.status == "proved":
            lines = p.test_text.splitlines(keepends=True)
            out.append(f"--- /dev/null\n+++ b/{p.test_file}\n@@ -0,0 +1,{len(lines)} @@\n" + "".join("+" + ln for ln in lines))
    return "".join(out)


def write_tests(root: Path, proofs: Sequence[Proof]) -> List[str]:
    """Write every proved test that does not exist yet; returns the files written."""
    from .store import write_atomic

    written = []
    for p in proofs:
        if p.status != "proved":
            continue
        try:
            verify_confined_path(root, Path(p.test_file), must_be_file=False)
        except (PermissionError, OSError):
            continue
        path = root / p.test_file
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            if write_atomic(path, p.test_text.encode("utf-8"), respect_umask=True):
                written.append(p.test_file)
    return written


def consent(cmds: Sequence[str], allow_exec: bool) -> bool:
    """--prove runs a test runner, which can load code the project installed: ask first, as mcp-pin does."""
    print("vibeaudit: --prove runs these test commands on this machine:", file=sys.stderr)
    for cmd in cmds:
        print(f"  {printable(cmd, 1000)}", file=sys.stderr)
    if allow_exec:
        return True
    if not (sys.stdin and sys.stdin.isatty()):
        print("vibeaudit: not running them: pass --allow-exec with --prove (no terminal to ask)", file=sys.stderr)
        return False
    sys.stderr.write("Run them? [y/N] ")
    sys.stderr.flush()
    if sys.stdin.readline().strip().lower() in ("y", "yes"):
        return True
    print("vibeaudit: not run (pass --allow-exec to skip this question)", file=sys.stderr)
    return False
