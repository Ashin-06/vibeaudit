"""`vibeaudit fix --prove` (a regression test per fix, run before and after it) and `vibeaudit claims` with CLM001."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

from vibeaudit import claims, fix, prove
from vibeaudit.cli import main
from vibeaudit.config import project_options
from vibeaudit.files import Project
from vibeaudit.model import Finding
from vibeaudit.rules import RULES
from vibeaudit.scanner import scan

ROOT = Path(__file__).resolve().parents[1]


def write(root: Path, files: Dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


# ------------------------------------------------------------------ fix --prove
PY_CASES = {
    "REL001": "import requests\n\n\ndef f(u):\n    return requests.get(u)\n",
    "BE013": "import requests\n\n\ndef f(u):\n    return requests.get(u, verify=False, timeout=5)\n",
    "AUTH011": "import jwt\n\n\ndef read(tok, key):\n    return jwt.decode(tok, key)\n",
    "BE011": "from flask import Flask\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(debug=True)\n",
    "BE016": "import jwt\n\n\ndef read(tok, key):\n    return jwt.decode(tok, key, algorithms=['HS256', 'none'])\n",
    "BE012": "from flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\nCORS(app, supports_credentials=True)\n",
}


@pytest.mark.parametrize("rule", sorted(PY_CASES))
def test_every_python_template_proves_its_fix(tmp_path, rule):
    write(tmp_path, {"app/main.py": PY_CASES[rule]})
    plan = fix.plan(str(tmp_path), [rule])
    assert rule in {f.rule_id for f in plan.fixed}, plan.skipped
    proofs = [p for p in prove.prove_plan(tmp_path, plan) if p.rule == rule]
    assert [(p.status, p.file) for p in proofs] == [("proved", "app/main.py")], proofs[0].detail


def test_apply_writes_the_fix_and_a_test_that_passes_in_the_project(tmp_path):
    write(tmp_path, {"app/net.py": PY_CASES["BE013"], "tests/__init__.py": ""})
    assert main(["fix", str(tmp_path), "--prove", "--allow-exec", "--apply", "--rule", "BE013", "--approve", "BE013"]) == 0
    assert "verify=True" in (tmp_path / "app/net.py").read_text(encoding="utf-8")
    test = tmp_path / "tests/test_vibeaudit_be013_app_net_py.py"
    run = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--noconftest", str(test)]
    assert subprocess.run(run, cwd=tmp_path, capture_output=True).returncode == 0
    (tmp_path / "app/net.py").write_text(PY_CASES["BE013"], encoding="utf-8")  # the flaw comes back
    assert subprocess.run(run, cwd=tmp_path, capture_output=True).returncode == 1


def test_an_unproved_fix_is_not_written(tmp_path, monkeypatch):
    monkeypatch.setitem(prove.PY, "BE013", "\n    yield from ()")  # a test that never fails proves nothing
    write(tmp_path, {"app/net.py": PY_CASES["BE013"]})
    assert main(["fix", str(tmp_path), "--prove", "--allow-exec", "--apply", "--rule", "BE013", "--approve", "BE013"]) == 0
    assert (tmp_path / "app/net.py").read_text(encoding="utf-8") == PY_CASES["BE013"]
    assert not (tmp_path / "tests").exists()


def test_a_rule_without_a_template_is_reported_as_such(tmp_path):
    c = fix.Change("m.py", tmp_path / "m.py", b"", "x = 1\n", "x = 2\n", "\n", False,
                   [Finding("DATA004", "m.py", 1, "money")])
    assert [p.status for p in prove.prove_plan(tmp_path, fix.Plan(tmp_path, [c]))] == ["no test template"]


def test_prove_needs_consent(tmp_path, capsys):
    write(tmp_path, {"app/net.py": PY_CASES["BE013"]})
    assert main(["fix", str(tmp_path), "--prove", "--apply", "--approve", "all"]) == 2  # no --allow-exec and no terminal to ask
    assert "--allow-exec" in capsys.readouterr().err
    assert (tmp_path / "app/net.py").read_text(encoding="utf-8") == PY_CASES["BE013"]


def test_js_templates_match_the_flaw_and_not_the_fix():
    import re

    cases = {"BE013": ("rejectUnauthorized: false", "rejectUnauthorized: true"),
             "BE016": ("algorithms: ['HS256', 'none']", "algorithms: ['HS256']"),
             "BE012": ('cors({ origin: "*", credentials: true })', "cors({ origin: allowed, credentials: true })")}
    assert set(cases) == set(prove.JS)
    for rule, (bad, good) in cases.items():
        pats = [re.compile(p, re.I if "i" in f else 0) for p, f in prove.JS[rule]]
        assert any(p.search(bad) for p in pats) and not any(p.search(good) for p in pats), rule
    path, text = prove.js_test("BE013", "src/a.js", "__tests__", "vitest")
    assert path == "__tests__/vibeaudit-be013-src_a_js.test.js" and 'from "vitest"' in text and '".."' in text


def test_coverage_list_is_published():
    usage = (ROOT / "docs/USAGE.md").read_text(encoding="utf-8")
    for rule, _title, langs in prove.coverage():
        assert rule in prove.PY or rule in prove.JS
        assert f"| {rule} |" in usage and langs in usage, rule


# ------------------------------------------------------------------ claims
README = """# Demo

All endpoints are rate limited.
Reset links are single-use.
The audit log is tamper-evident.
Customer files are encrypted at rest.

We do not rate limit the health check, and logins are not single-use.

```
data never leaves the server
```

| Claim | Phrase |
| --- | --- |
| tls | HTTPS only |

The docs may promise controls such as passwords are hashed with bcrypt.
A probe never sends an absolute URL.
"""
APP = """from fastapi import FastAPI
app = FastAPI()
_used_tokens = set()


@app.post("/login")
def login(username: str, password: str):
    return {"ok": True}


def sign(x):
    import hmac
    return hmac.new(b"k", x, "sha256")
"""


def _claims(root: Path):
    opts = project_options(str(root), offline=True, external="none")
    res = scan(str(root), opts)
    return res, {fd.claim: fd for fd in claims.check(Project(root, opts.excludes, opts.max_file_bytes), res.findings)}


def test_claims_statuses_and_clm001(tmp_path):
    write(tmp_path, {"README.md": README, "app/main.py": APP,
                     "tests/test_reset.py": "def test_reset_link_cannot_be_reused():\n    assert True\n"})
    res, found = _claims(tmp_path)
    assert set(found) == {"rate-limited", "single-use", "tamper-evident", "encrypted-at-rest"}  # negated and fenced skipped
    assert found["rate-limited"].status == "contradicted" and found["rate-limited"].contradictions[0].startswith("AUTH010 ")
    assert found["single-use"].status == "contradicted"  # TRUST005: used tokens kept in memory
    assert found["single-use"].tests == ["tests/test_reset.py:1"] and found["single-use"].code == ["app/main.py:3"]
    assert found["tamper-evident"].status == "supported" and found["tamper-evident"].code == ["app/main.py:13"]
    assert found["encrypted-at-rest"].status == "unsupported"
    clm = sorted((f.file, f.line) for f in res.findings if f.rule_id == "CLM001")
    assert clm == [("README.md", 3), ("README.md", 4)]
    assert RULES["CLM001"].maturity == "experimental"


def test_claims_ignore_findings_in_tests_and_suppressed_ones(tmp_path):
    write(tmp_path, {"README.md": "All endpoints are rate limited.\n",
                     "app/main.py": APP.replace('@app.post("/login")', '@app.post("/login")  # vibeaudit: ignore[AUTH010] -- behind the gateway limit')})
    res, found = _claims(tmp_path)
    assert found["rate-limited"].status != "contradicted"
    assert not [f for f in res.findings if f.rule_id == "CLM001"]


def test_claims_cli(tmp_path, capsys):
    write(tmp_path, {"README.md": README, "app/main.py": APP})
    assert main(["claims", str(tmp_path), "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {r["claim"]: r["status"] for r in rows}["encrypted-at-rest"] == "unsupported"
    assert main(["claims", str(tmp_path), "--fail-on", "contradicted"]) == 1
    write(tmp_path, {"README.md": "Customer files are encrypted at rest.\n"})
    assert main(["claims", str(tmp_path), "--fail-on", "contradicted"]) == 0
    assert main(["claims", str(tmp_path), "--fail-on", "unsupported"]) == 1
