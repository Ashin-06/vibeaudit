"""Paired TP/no-FP tests for Pass 4 precision upgrades (QA003, FE001, UI016, DATA001, BE006, AUTH003)."""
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


def test_qa003_chained_confirm_then_catch_vs_separate_fetch(tmp_path: Path) -> None:
    (tmp_path / "dialog.ts").write_text(
        "export function act() {\n"
        "  ElMessageBox.confirm('Exit?').then(() => { go(); }).catch(() => {});\n"
        "  ElMessageBox.confirm('Del?').catch(() => {}); fetch('/api/save').catch(() => {});\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "QA003")
    assert not any(line == 2 for _, line, _ in hits)
    assert ("dialog.ts", 3, "QA003") in hits


def test_fe001_static_const_and_i18n_innerhtml(tmp_path: Path) -> None:
    (tmp_path / "icons.ts").write_text(
        "export function mount(btn: HTMLElement, el: HTMLElement, req: any, userText: string) {\n"
        "  const icon = '<svg viewBox=\"0 0 24 24\"></svg>';\n"
        "  btn.innerHTML = icon;\n"
        "  const msg = this.translate('modal.dirty');\n"
        "  el.innerHTML = '<p>' + msg + '</p>';\n"
        "  el.innerHTML = req.query.bio;\n"
        "  el.innerHTML = '<p>' + userText + '</p>';\n"
        "  let html = '<div>';\n"
        "  html += `<span>${userText}</span>`;\n"
        "  el.innerHTML = html;\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    lines = [line for _, line, _ in hits]
    assert 3 not in lines
    assert 5 not in lines
    assert 6 in lines
    assert 7 in lines
    assert 10 in lines


def test_ui016_vendored_iqonic_banner_vs_app_css(tmp_path: Path) -> None:
    (tmp_path / "dark.css").write_text(
        "/*!\n"
        "* Version: 1.2.0\n"
        "* Author: iqonic.design\n"
        "* NOTE: This file contains the styling for Template.\n"
        "*/\n"
        ":focus { outline: none; }\n",
        encoding="utf-8",
    )
    (tmp_path / "app.css").write_text(
        ".btn:focus { outline: none; }\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "UI016")
    assert not any(f == "dark.css" for f, _, _ in hits)
    assert ("app.css", 1, "UI016") in hits


def test_data001_php_class_const_and_while_true_drain_loops(tmp_path: Path) -> None:
    (tmp_path / "cleanup.php").write_text(
        "<?php\n"
        "class Cleanup {\n"
        "    const PAIRS = [['a', 'b']];\n"
        "    public function run($users) {\n"
        "        foreach (self::PAIRS as $pair) {\n"
        "            DB::table('logs')->where('k', $pair[0])->count();\n"
        "        }\n"
        "        while (true) {\n"
        "            $ids = DB::table('logs')->limit(500)->pluck('id');\n"
        "            if ($ids->isEmpty()) { break; }\n"
        "        }\n"
        "        foreach ($users as $u) {\n"
        "            $u->save();\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA001")
    lines = [line for _, line, _ in hits]
    assert 6 not in lines
    assert 9 not in lines
    assert 13 in lines


def test_be006_php_file_exists_inside_confinement_guard(tmp_path: Path) -> None:
    (tmp_path / "view.php").write_text(
        "<?php\n"
        "function showAsset() {\n"
        "    $asset = $_GET['asset'];\n"
        "    $basePath = realpath('/app/blocks');\n"
        "    $fullPath = realpath('/app/blocks/' . $asset);\n"
        "    if (!$fullPath || !file_exists($fullPath) || strpos($fullPath, $basePath . '/') !== 0) {\n"
        "        return response('Not found', 404);\n"
        "    }\n"
        "    echo file_get_contents($_GET['raw']);\n"
        "    $u = $_GET['check'];\n"
        "    if (file_exists($u)) { echo 'yes'; }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    lines = [line for _, line, _ in hits]
    assert 6 not in lines
    assert 9 in lines
    assert 11 in lines


def test_auth003_scim_provisioning_vs_regular_delete(tmp_path: Path) -> None:
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.delete('/scim/v2/Users/:id', requireAuth, async (req, res) => {\n"
        "  await User.deleteOne({ id: req.params.id });\n"
        "  res.json({ ok: true });\n"
        "});\n"
        "app.delete('/api/orders/:id', requireAuth, async (req, res) => {\n"
        "  await Order.deleteOne({ id: req.params.id });\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "AUTH003")
    lines = [line for _, line, _ in hits]
    assert 3 not in lines
    assert 7 in lines
