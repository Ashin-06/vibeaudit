"""Regression tests for real-world false-positive fixes, missed detections, usability, and explain RULE."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from vibeaudit import cli, config, deps, explain, external, init, mcp_server, report
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import realworld_regression  # noqa: E402


def _scan(root: Path, **kw):
    opts = Options(offline=True, external="none", feedback=False, cache=False, **kw)
    return scan(str(root), opts)


# ------------------------------------------------------------------ False positives
def test_auth008_skips_user_properties_and_zero_arg_helpers(tmp_path):
    (tmp_path / "auth.py").write_text(
        "class User:\n"
        "    @property\n"
        "    def is_authenticated(self) -> bool:\n"
        "        return True\n"
        "    def require_authentication(self, realm, env):\n"
        "        return True\n"
        "    def is_admin(self):\n"
        "        return True\n"
        "def verify_token(token):\n"
        "    return True\n"
    )
    (tmp_path / "user.js").write_text(
        "const user = { isAuthenticated() { return true; } };\n"
        "function isAdmin(req) { return true; }\n"
    )
    res = _scan(tmp_path)
    auth8 = [(f.file, f.line) for f in res.findings if f.rule_id == "AUTH008"]
    assert auth8 == [("auth.py", 9), ("user.js", 2)]


def test_html_pre_and_code_blocks_are_ignored(tmp_path):
    (tmp_path / "tutorial.html").write_text(
        "<h1>Example</h1>\n"
        "<pre>\n"
        "var x = eval(req.body.preTax);\n"
        'app.use(express.session({ secret: "s3Cur3" }));\n'
        "</pre>\n"
        "<code>eval(req.body.q)</code>\n"
    )
    res = _scan(tmp_path, include_preview=True)
    assert [f for f in res.findings if f.rule_id in ("BE003", "SEC004")] == []


def test_dep002_ignores_flash_and_marks_offline_heuristic_low(tmp_path):
    assert deps.typosquat_target("flash", "npm") is None
    assert deps.typosquat_target("reqeusts", "PyPI") == "requests"
    assert deps.typosquat_target("expresss", "npm") == "express"
    (tmp_path / "package.json").write_text('{"name": "app", "dependencies": {"flash": "1.1.0"}}')
    (tmp_path / "package-lock.json").write_text("{}")
    res = _scan(tmp_path)
    assert [f for f in res.findings if f.rule_id == "DEP002"] == []


def test_qa006_skips_dynamic_vcs_version_module(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["hatchling", "hatch-vcs"]\n'
        '[project]\nname = "demo"\ndynamic = ["version"]\n'
    )
    pkg = tmp_path / "demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from ._version import __version__\nfrom .missing_mod import x\n")
    res = _scan(tmp_path, include_preview=True)
    qa6 = [f for f in res.findings if f.rule_id == "QA006"]
    assert len(qa6) == 1 and "missing_mod" in qa6[0].message


# ------------------------------------------------------------------ Missed detections
def test_js_node_missed_detections(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name": "app", "dependencies": {"express": "4.18.0", "mongoose": "7.0.0", "needle": "3.0.0", "mathjs": "11.0.0", "node-serialize": "0.0.4"}}'
    )
    (tmp_path / "dao.js").write_text(
        "function byThreshold(threshold) {\n"
        "  return { $where: `this.stocks > '${threshold}'` };\n"
        "}\n"
    )
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const needle = require('needle');\n"
        "const mathjs = require('mathjs');\n"
        "const serialize = require('node-serialize');\n"
        "const app = express();\n"
        "app.get('/fetch', (req, res) => needle.get(req.query.url, () => res.end()));\n"
        "app.post('/calc', (req, res) => res.send(String(mathjs.eval(req.body.eqn))));\n"
        "app.post('/import', (req, res) => res.json(serialize.unserialize(req.files.data)));\n"
        "const re = /([0-9]+)+#/;\n"
    )
    res = _scan(tmp_path, include_preview=True)
    rules = {f.rule_id for f in res.findings}
    assert {"BE010", "BE005", "BE003", "BE004", "BE023"} <= rules


def test_php_reflected_dom_fi_and_weak_session_id(tmp_path):
    (tmp_path / "xss_r.php").write_text("<?php\n$html = '';\n$html .= '<pre>Hello ' . $_GET['name'] . '</pre>';\n?>\n")
    (tmp_path / "xss_d.php").write_text(
        "<?php\necho <<<EOF\n<script>\nvar x = document.location.href;\ndocument.write(x);\n</script>\nEOF;\n?>\n"
    )
    sub = tmp_path / "fi" / "source"
    sub.mkdir(parents=True)
    (sub / "low.php").write_text("<?php\n$page_target = $_GET['page'];\n?>\n")
    (tmp_path / "fi" / "index.php").write_text("<?php\nrequire_once 'source/low.php';\ninclude($page_target);\n?>\n")
    (tmp_path / "weak.php").write_text(
        "<?php\n$val = md5($_SESSION['id']);\nsetcookie('dvwaSession', $val, time()+3600, '/', $_SERVER['HTTP_HOST']);\n?>\n"
    )
    res = _scan(tmp_path, include_preview=True)
    by_file = {(f.file, f.rule_id) for f in res.findings}
    assert ("xss_r.php", "FE001") in by_file
    assert ("xss_d.php", "FE001") in by_file
    assert ("fi/index.php", "BE006") in by_file
    assert ("weak.php", "BE015") in by_file


# ------------------------------------------------------------------ Usability & Top-Class features
def test_bandit_noise_reduction():
    raw = {
        "results": [
            {"test_id": "B108", "issue_severity": "MEDIUM", "issue_confidence": "HIGH", "filename": "a.py", "line_number": 1, "issue_text": "/tmp"},
            {"test_id": "B324", "issue_severity": "MEDIUM", "issue_confidence": "HIGH", "filename": "a.py", "line_number": 2, "issue_text": "sha1", "code": "hashlib.sha1(s)"},
            {"test_id": "B324", "issue_severity": "HIGH", "issue_confidence": "HIGH", "filename": "a.py", "line_number": 3, "issue_text": "md5", "code": "hashlib.md5(s)", "issue_cwe": {"id": 327}},
        ]
    }
    parsed = external.parse_bandit(raw, Path("."))
    assert [(f.rule_id, f.line) for f in parsed] == [("bandit:B324", 3)]


def test_context_downgrade_grouped_output_and_languages(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "demo.py").write_text(
        "from flask import Flask, request\nimport pickle\napp = Flask(__name__)\n"
        "@app.post('/load')\ndef load():\n    return pickle.loads(request.data)\n"
    )
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / "example.py").write_text('AWS_KEY = "AKIA' + 'Z7W9X2M4K8Q3P5R1"\n')
    (tmp_path / "app.php").write_text("<?php\necho $_GET['x'];\n?>\n")
    wf = tmp_path / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "on: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "".join("      - uses: docker/build-push-action@v5\n" for _ in range(5))
    )
    res = _scan(tmp_path, include_preview=True)
    doc_f = next(f for f in res.findings if f.file == "docs/demo.py" and f.rule_id == "BE004")
    # Severity reflects impact ("high"), never erased by folder name; context is separated and non-gating
    assert doc_f.severity == "high"
    assert doc_f.context == "documentation"
    assert doc_f.gates is False
    # Real secret in samples/ keeps its severity (medium for lone AWS access key id) and still gates
    sec_f = next(f for f in res.findings if f.file == "samples/example.py" and f.rule_id == "SEC001")
    assert sec_f.severity == "medium" and sec_f.context == "example" and sec_f.gates is True
    assert res.meta["languages"]["PHP"].startswith("preview")
    txt = report.render_text(res, color=False, verbose=True)
    assert "Top 5 findings (fix these first)" in txt
    assert "Languages:" in txt and "PHP (preview" in txt
    assert "(x5 across 1 files)" in txt
    md = report.render_markdown(res)
    assert "(x5 across 1 files)" in md
    html_out = report.render_html(res)
    assert "AI assistant fix prompt" in html_out


def test_require_ignore_reason(tmp_path):
    (tmp_path / "a.py").write_text(
        "eval(x)  # vibeaudit: ignore[BE003]\n"
        "eval(y)  # vibeaudit: ignore[BE003] -- legacy expression evaluator for static constants\n"
    )
    default_res = _scan(tmp_path, include_preview=True)
    assert default_res.findings == []
    strict_res = _scan(tmp_path, include_preview=True, require_ignore_reason=True)
    lines = [f.line for f in strict_res.findings if f.rule_id == "BE003"]
    assert lines == [1]
    assert strict_res.meta["suppressions"] == [
        {"file": "a.py", "line": 2, "rule_id": "BE003", "reason": "legacy expression evaluator for static constants"}
    ]


def test_explain_rule_cli_and_mcp(capsys):
    rc = cli.main(["explain", "BE001"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "BE001" in out and "Unsafe example" in out and "Safe example" in out

    rc_json = cli.main(["explain", "BE023", "--format", "json"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    assert data["rule_id"] == "BE023" and "unsafe" in data["example"] and "safe" in data["example"]

    mcp_data = mcp_server.tool_explain_rule({"rule_id": "BE001"})
    assert "example" in mcp_data and "unsafe" in mcp_data["example"]


def test_explain_finding_includes_ai_prompt(tmp_path):
    (tmp_path / "app.py").write_text("eval(user_input)\n")
    res = _scan(tmp_path, include_preview=True)
    f = next(x for x in res.findings if x.rule_id == "BE003")
    info = explain.explain(f, (tmp_path / "app.py").read_text())
    assert "ai_prompt" in info and "BE003" in info["ai_prompt"]
    assert "AI assistant prompt:" in explain.render(info)
    assert "rule_url" in info


# ------------------------------------------------------------------ Audit hardening & Phase 2-3 features
def test_suppression_expiry_and_verification_meta(tmp_path):
    (tmp_path / "app.py").write_text(
        "eval(x)  # vibeaudit: ignore[BE003] -- legacy constant; expires: 2020-01-01\n"
        "eval(y)  # vibeaudit: ignore[BE003] -- temporary exception; expires: 2099-12-31\n"
        "eval(z)  # vibeaudit: ignore[BE003] -- next-line expiry reason\n"
        "# expires: 2020-05-01\n"
    )
    res = _scan(tmp_path, include_preview=True, require_ignore_reason=True)
    be3_lines = [f.line for f in res.findings if f.rule_id == "BE003"]
    assert be3_lines == [1, 3]
    exp = res.meta["expired_suppressions"]
    assert [(e["line"], e["expires"]) for e in exp] == [(1, "2020-01-01"), (3, "2020-05-01")]
    assert res.meta["verification"]["suppressed_findings"] == 1
    assert res.meta["verification"]["expired_suppressions"] == 2
    assert any("expired" in n for n in res.meta["notes"])


def test_realworld_regression_fails_on_skipped_invalid_cache_or_partial_coverage(tmp_path, monkeypatch):
    # Incomplete cache directory without .bench-ok must not pass validate_checkout
    bad_repo = tmp_path / "cache" / "demo-123456789012"
    bad_repo.mkdir(parents=True)
    valid, _ = realworld_regression.validate_checkout({"name": "demo", "commit": "123456789012" + "0" * 28}, bad_repo)
    assert valid is False

    # Missing/skipped repo in manifest must fail --check with exit 1 and payload passed == False
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"repos": [{"name": "missing", "kind": "training", "url": "https://example.com/x.git", "commit": "a" * 40}]}))
    out_json = tmp_path / "res.json"
    rc = realworld_regression.main(["--manifest", str(manifest), "--cache-dir", str(tmp_path / "cache"), "--check", "--json", str(out_json)])
    assert rc == 1
    assert json.loads(out_json.read_text(encoding="utf-8"))["passed"] is False

    # Partial scan coverage inside evaluate_repo must mark repo as failed
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("x = 1\n")
    (proj / "big.py").write_text("y = '" + ("A" * 500) + "'\n")
    real_scan = realworld_regression.scan

    def partial_scan(root, opts):
        opts.max_file_bytes = 128
        return real_scan(root, opts)

    monkeypatch.setattr(realworld_regression, "scan", partial_scan)
    ev = realworld_regression.evaluate_repo({"name": "proj", "kind": "training", "must_detect": [], "must_not_flag": []}, proj)
    assert ev["passed"] is False and ev["coverage_status"] == "partial"


def test_kql_cross_module_agent_path_ssrf_and_python_mongodb_json(tmp_path):
    (tmp_path / "path_utils.py").write_text(
        "from pathlib import Path\n"
        "def safe_path(p, workdir):\n"
        "    base = Path(workdir).resolve()\n"
        "    resolved = (base / p).resolve()\n"
        "    resolved.relative_to(base)\n"
        "    return resolved\n"
    )
    (tmp_path / "reader_helper.py").write_text(
        "from pathlib import Path\n"
        "def read_doc(file_path):\n"
        "    return Path(file_path).read_bytes()\n"
    )
    (tmp_path / "agent_tools.py").write_text(
        "from path_utils import safe_path\n"
        "from reader_helper import read_doc\n"
        "import httpx\n"
        "class ReadTool:\n"
        "    pass\n"
        "def tool_dec(fn): return fn\n"
        "@mcp.tool()\n"
        "def get_table_schema(table_name: str):\n"
        "    client = get_kusto_client()\n"
        "    q = f'{table_name} | getschema'\n"
        "    return client.execute('db', q)\n"
        "@mcp.tool()\n"
        "def unsafe_read(file_path: str):\n"
        "    return read_doc(file_path)\n"
        "@mcp.tool()\n"
        "def safe_read(file_path: str):\n"  # the root is fixed; a model-chosen root confines nothing (GHSA-jqmf-mx4f-hfr6)
        "    return safe_path(file_path, '/srv/work').read_text()\n"
        "@mcp.tool()\n"
        "def fetch_url(url: str):\n"
        "    c = httpx.Client()\n"
        "    return c.get(url)\n"
    )
    (tmp_path / "mongo_utils.py").write_text(
        "import json\n"
        "from pymongo import MongoClient\n"
        "def from_params(params):\n"
        "    query = json.loads(params['q'])\n"
        "    query['status'] = {'$ne': 'deleted'}\n"
        "    return query\n"
    )
    res = _scan(tmp_path, include_preview=True)
    agent_hits = [(f.file, f.line, f.rule_id, f.reachable, f.evidence) for f in res.findings if f.file in ("agent_tools.py", "reader_helper.py")]
    # KQL on line 11, cross-module read_doc at reader_helper.py:3 (flow from agent_tools.py), and httpx.Client SSRF on line 21; NO FP on safe_read!
    assert any(fl == "agent_tools.py" and r == "LLM005" and ln == 11 for fl, ln, r, _rc, _ev in agent_hits)
    assert any(fl == "reader_helper.py" and r == "LLM005" and ln == 3 and ev and "agent_tools.py" in "".join(str(v) for v in ev.values()) for fl, ln, r, _rc, ev in agent_hits)
    assert any(fl == "agent_tools.py" and r == "LLM005" and ln == 21 for fl, ln, r, _rc, _ev in agent_hits)
    assert not any(f.file == "agent_tools.py" and f.line == 17 and f.rule_id == "LLM005" for f in res.findings)
    assert any(f.file == "mongo_utils.py" and f.rule_id == "BE010" and f.line == 4 for f in res.findings)


def test_security_and_production_quality_profiles_and_init(tmp_path):
    (tmp_path / "requirements.txt").write_text("openai==1.0.0\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import requests\nr = requests.get('https://example.com')\n", encoding="utf-8")
    (tmp_path / "page.tsx").write_text("export default function P() { return <img src='/a.png' />; }\n", encoding="utf-8")

    assert {"security", "ai-agent", "production-quality", "vibe-web", "strict-ci"} <= set(config.PROFILES)
    res_sec = _scan(tmp_path, disabled=set(config.PROFILES["security"]["disable"]), include_preview=True)
    assert all(f.category in ("secrets", "supply-chain", "backend", "frontend", "auth", "config", "llm", "llm-review") for f in res_sec.findings)

    info = init.run(tmp_path, ci="none", hook=False, profile="security")
    assert info["recommended_profile"] == "ai-agent"
    assert "Python" in info["languages"]
    assert 'profile = "security"' in (tmp_path / ".vibeaudit.toml").read_text(encoding="utf-8")
