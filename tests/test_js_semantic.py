"""Semantic data-flow tests for JS/TS nested destructuring, Promise/async chains, reduce, and for..of."""
from __future__ import annotations

from vibeaudit import jsscan
from vibeaudit.files import Project


def _scan_js(tmp_path, files: dict[str, str]) -> list:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    proj = Project(tmp_path)
    out: list = []

    def emit(finding, *_a, **_kw):
        out.append((finding.file, finding.line, finding.rule_id, finding.message))

    jsscan.JsScanner(proj, emit).run()
    return out


def test_nested_object_and_array_destructuring_propagates_taint(tmp_path):
    findings = _scan_js(
        tmp_path,
        {
            "server/app.js": (
                "const express = require('express');\n"
                "const { exec } = require('child_process');\n"
                "const app = express();\n"
                "app.post('/run', (req, res) => {\n"
                "  const { job: { cmd = 'ls' }, args: [first, { flag }] } = req.body;\n"
                "  exec(cmd + ' ' + flag);\n"
                "  res.send('ok');\n"
                "});\n"
            )
        },
    )
    assert any(r == "BE002" for _, _, r, _ in findings)


def test_decl_names_extracts_bound_names_not_property_keys():
    assert jsscan._decl_names("{ user: { id, profile: { url = 'x' } }, ...rest }") == ["id", "url", "rest"]
    assert jsscan._decl_names("[first, { nested: renamed }]") == ["first", "renamed"]


def test_for_of_and_reduce_propagate_taint_to_sink(tmp_path):
    findings = _scan_js(
        tmp_path,
        {
            "server/routes.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "app.post('/fetch', async (req, res) => {\n"
                "  const { urls } = req.body;\n"
                "  for (const target of urls) {\n"
                "    await fetch(target);\n"
                "  }\n"
                "  res.json({ ok: true });\n"
                "});\n"
                "app.post('/cmd', (req, res) => {\n"
                "  const { exec } = require('child_process');\n"
                "  const parts = req.body.parts;\n"
                "  const joined = parts.reduce((acc, item) => acc + item, '');\n"
                "  exec(joined);\n"
                "  res.json({ ok: true });\n"
                "});\n"
            )
        },
    )
    rules = {r for _, _, r, _ in findings}
    assert "BE005" in rules
    assert "BE002" in rules


def test_promise_all_destructuring_and_safe_constants_no_fp(tmp_path):
    findings = _scan_js(
        tmp_path,
        {
            "server/safe.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "app.get('/ok', async (req, res) => {\n"
                "  const [a, b] = await Promise.all([Promise.resolve('hello'), Promise.resolve('world')]);\n"
                "  res.json({ a, b });\n"
                "});\n"
            )
        },
    )
    assert not any(r in ("BE001", "BE002", "BE005") for _, _, r, _ in findings)
