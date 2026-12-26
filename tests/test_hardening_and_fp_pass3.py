"""Paired TP/no-FP tests for Pass 3 precision upgrades (FE001, QA006, AUTH001)."""
from __future__ import annotations

from pathlib import Path

from vibeaudit.scanner import Options, scan


def _scan_rules(root: Path, *rule_ids: str) -> list[tuple[str, int, str]]:
    res = scan(
        str(root),
        Options(offline=True, external="none", feedback=False, cache=False, min_severity="low", include_preview=True),
    )
    want = set(rule_ids)
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if not want or f.rule_id in want)


def test_vue_vhtml_and_react_static_constant_fe001(tmp_path: Path) -> None:
    (tmp_path / "SafeChat.vue").write_text(
        "<template>\n"
        '  <div v-html="renderedHtml" />\n'
        '  <span v-html="$t(\'Next\')" />\n'
        "</template>\n"
        "<script setup lang=\"ts\">\n"
        "import DOMPurify from 'dompurify';\n"
        "import { computed } from 'vue';\n"
        "const renderedHtml = computed(() => DOMPurify.sanitize(props.message.content));\n"
        "</script>\n",
        encoding="utf-8",
    )
    (tmp_path / "UnsafeChat.vue").write_text(
        "<template>\n"
        '  <div v-html="rawBody" />\n'
        "</template>\n"
        "<script setup lang=\"ts\">\n"
        "const props = defineProps<{ rawBody: string }>();\n"
        "</script>\n",
        encoding="utf-8",
    )
    (tmp_path / "Theme.tsx").write_text(
        "const STATIC_SCRIPT = 'document.documentElement.classList.add(\"dark\");';\n"
        "export function Theme({ userHtml }: { userHtml: string }) {\n"
        "  return (\n"
        "    <div>\n"
        "      <script dangerouslySetInnerHTML={{ __html: STATIC_SCRIPT }} />\n"
        "      <div dangerouslySetInnerHTML={{ __html: userHtml }} />\n"
        "    </div>\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    assert not any(f == "SafeChat.vue" for f, _, _ in hits)
    assert ("UnsafeChat.vue", 2, "FE001") in hits
    assert not any(f == "Theme.tsx" and line == 5 for f, line, _ in hits)
    assert ("Theme.tsx", 6, "FE001") in hits


def test_vendored_html5shiv_skipped_while_app_js_flagged(tmp_path: Path) -> None:
    (tmp_path / "public" / "js").mkdir(parents=True)
    (tmp_path / "public" / "js" / "html5shiv.js").write_text(
        "function shim(el, html) { el.innerHTML = html; }\n",
        encoding="utf-8",
    )
    (tmp_path / "public" / "js" / "app.js").write_text(
        "app.get('/x', (req, res) => { el.innerHTML = req.query.x; });\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    assert not any(f.endswith("html5shiv.js") for f, _, _ in hits)
    assert any(f.endswith("app.js") for f, _, _ in hits)


def test_php_non_html_echo_and_blade_help_text_fe001(tmp_path: Path) -> None:
    (tmp_path / "stream.php").write_text(
        "<?php\n"
        "function streamJson() {\n"
        "    $id = $_GET['id'];\n"
        "    header('Content-Type: application/json');\n"
        "    echo $id;\n"
        "}\n"
        "function renderHtml() {\n"
        "    $name = $_GET['name'];\n"
        "    echo $name;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "form.blade.php").write_text(
        "<div class='help'>{!! $help_text !!}</div>\n"
        "<div class='bio'>{!! $user_bio !!}</div>\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    assert not any(f == "stream.php" and line == 5 for f, line, _ in hits)
    assert ("stream.php", 9, "FE001") in hits
    assert not any(f == "form.blade.php" and line == 1 for f, line, _ in hits)
    assert ("form.blade.php", 2, "FE001") in hits


def test_qa006_tsconfig_exclude_and_nswag_output(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text(
        '{"include":["src/**/*"],"exclude":["src/excluded/*"]}\n',
        encoding="utf-8",
    )
    (tmp_path / "nswag.json").write_text(
        '{"codeGenerators":{"openApiToTypeScriptClient":{"output":"src/web-api-client.ts"}}}\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "excluded").mkdir(parents=True)
    (tmp_path / "src" / "excluded" / "old.ts").write_text(
        "import { x } from './missing-in-excluded';\nexport const y = x;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "app.ts").write_text(
        "import { Client } from './web-api-client';\n"
        "import { Nope } from './does-not-exist';\n"
        "export { Client, Nope };\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "QA006")
    assert not any(f.startswith("src/excluded/") for f, _, _ in hits)
    assert not any(f == "src/app.ts" and line == 1 for f, line, _ in hits)
    assert ("src/app.ts", 2, "QA006") in hits


def test_auth001_compact_reset_and_first_run_paths(tmp_path: Path) -> None:
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "router.post('/resetpw', async (req, res) => {\n"
        "  await db.update({ password: req.body.password });\n"
        "  res.json({ ok: true });\n"
        "});\n"
        "router.post('/first_run', async (req, res) => {\n"
        "  await db.create({ admin: req.body.email });\n"
        "  res.json({ ok: true });\n"
        "});\n"
        "router.post('/orders', async (req, res) => {\n"
        "  await db.create({ item: req.body.item });\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "AUTH001")
    lines = [line for _, line, _ in hits]
    assert 3 not in lines
    assert 7 not in lines
    assert 11 in lines
