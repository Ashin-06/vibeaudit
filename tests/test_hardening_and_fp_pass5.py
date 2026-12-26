"""Paired TP/no-FP tests for Pass 5 precision upgrades across 10 scanner modules."""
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


def test_fe004_optional_chained_channel_and_service_worker(tmp_path: Path) -> None:
    (tmp_path / "session.ts").write_text(
        "export function init(channel: BroadcastChannel | null) {\n"
        "  channel?.addEventListener('message', (e) => { console.log(e.data); });\n"
        "  navigator.serviceWorker?.addEventListener('message', (e) => { console.log(e.data); });\n"
        "  window.addEventListener('message', (e) => { console.log(e.data); });\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE004")
    lines = [line for _, line, _ in hits]
    assert 2 not in lines
    assert 3 not in lines
    assert 4 in lines


def test_be010_req_params_and_buffer_from_vs_body(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"mongoose": "^8.0.0", "express": "^4.0.0"}}', encoding="utf-8")
    (tmp_path / "tags.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/tags/:tag', async (req, res) => {\n"
        "  const criteria = { tags: req.params.tag };\n"
        "  const count = await Article.countDocuments(criteria);\n"
        "  const credId = Buffer.from(req.body.id, 'base64url');\n"
        "  const u = await User.findOne({ credId });\n"
        "  const bad = await User.findOne(req.body);\n"
        "  const bad2 = await User.findOne({ email: req.query.email });\n"
        "  res.json({ count, u, bad, bad2 });\n"
        "});\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE010")
    lines = [line for _, line, _ in hits]
    assert 5 not in lines
    assert 7 not in lines
    assert 8 in lines
    assert 9 in lines


def test_sec009_jsx_copy_vs_env_reference(tmp_path: Path) -> None:
    (tmp_path / "components").mkdir()
    (tmp_path / "components" / "Help.tsx").write_text(
        "'use client';\n"
        "export function Help() {\n"
        "  return <p>Add <strong>SUPABASE_SERVICE_ROLE_KEY</strong> in the dashboard.</p>;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "components" / "Bad.tsx").write_text(
        "'use client';\n"
        "export function Bad() {\n"
        "  return <p>{process.env.SUPABASE_SERVICE_ROLE_KEY}</p>;\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "SEC009")
    assert not any(f.endswith("Help.tsx") for f, _, _ in hits)
    assert any(f.endswith("Bad.tsx") for f, _, _ in hits)


def test_fe007_non_request_localhost_vs_api_url(tmp_path: Path) -> None:
    (tmp_path / "components").mkdir()
    (tmp_path / "components" / "urls.tsx").write_text(
        "'use client';\n"
        "const RELATIVE_URL_BASE = 'http://localhost/';\n"
        "export function parse(s: string) {\n"
        "  const isLocal = s.startsWith('http://localhost:45462');\n"
        "  const host = /127.0.0.1|localhost/.test(document.location.hostname) ? 'http://localhost:7878' : 'https://example.com';\n"
        "  const u = new URL(s, RELATIVE_URL_BASE);\n"
        "  const api = 'http://localhost:8080/api';\n"
        "  return { isLocal, host, u, api };\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE007")
    lines = [line for _, line, _ in hits]
    assert 2 not in lines
    assert 4 not in lines
    assert 5 not in lines
    assert 7 in lines


def test_be014_surrogatepass_vs_password_hash(tmp_path: Path) -> None:
    (tmp_path / "query.py").write_text(
        "import hashlib\n"
        "def h(text, user_password):\n"
        "    a = hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()\n"
        "    b = hashlib.md5(user_password.encode()).hexdigest()\n"
        "    return a, b\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE014")
    lines = [line for _, line, _ in hits]
    assert 3 not in lines
    assert 4 in lines


def test_llm009_interactive_repl_vs_autonomous_loop(tmp_path: Path) -> None:
    (tmp_path / "cli.py").write_text(
        "def repl(client):\n"
        "    while True:\n"
        "        msg = input('> ')\n"
        "        if msg == 'quit':\n"
        "            break\n"
        "        client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': msg}])\n"
        "def auto(client):\n"
        "    while True:\n"
        "        client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': 'go'}])\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "LLM009")
    lines = [line for _, line, _ in hits]
    assert 2 not in lines
    assert 8 in lines


def test_be011_env_guarded_debug_vs_hardcoded(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "import os\n"
        "config = {}\n"
        "if 'DEBUG' in os.environ:\n"
        "    config['DEBUG'] = True\n"
        "DEBUG = True\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE011")
    lines = [line for _, line, _ in hits]
    assert 4 not in lines
    assert 5 in lines


def test_be006_python_parent_ne_base_guard(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from pathlib import Path\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.post('/up')\n"
        "def up():\n"
        "    name = request.form['name']\n"
        "    upload_root = Path('/uploads').resolve()\n"
        "    file_path = (upload_root / name).resolve()\n"
        "    if file_path.parent != upload_root:\n"
        "        return 'bad', 400\n"
        "    with open(file_path, 'wb') as f:\n"
        "        f.write(b'x')\n"
        "    raw_path = upload_root / name\n"
        "    with open(raw_path, 'wb') as f:\n"
        "        f.write(b'x')\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    lines = [line for _, line, _ in hits]
    assert 11 not in lines
    assert 14 in lines


def test_llm012_retired_model_rejection_vs_usage(tmp_path: Path) -> None:
    (tmp_path / "reject.py").write_text(
        "def check(model):\n"
        "    if model == 'gpt-4-32k':\n"
        "        raise ValueError('Model not supported')\n",
        encoding="utf-8",
    )
    (tmp_path / "use.py").write_text(
        "def call():\n"
        "    return {'model': 'gpt-4-vision-preview'}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "LLM012")
    assert not any(f == "reject.py" for f, _, _ in hits)
    assert any(f == "use.py" for f, _, _ in hits)


def test_data007_environ_assignment_vs_read(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("PORT=8000\n", encoding="utf-8")
    (tmp_path / "srv.py").write_text(
        "import os\n"
        "os.environ['OPENAI_API_BASE'] = 'http://localhost:11434'\n"
        "x = os.environ['MISSING_SECRET']\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA007")
    lines = [line for _, line, _ in hits]
    assert 2 not in lines
    assert 3 in lines


def test_data002_passport_helper_vs_http_response(tmp_path: Path) -> None:
    (tmp_path / "passport.js").write_text(
        "const passport = require('passport');\n"
        "async function loadUser(id, done) {\n"
        "  const user = await User.findById(id);\n"
        "  done(null, user);\n"
        "  return user;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "api.ts").write_text(
        "export async function GET() {\n"
        "  const user = await prisma.user.findUnique({ where: { id: '1' } });\n"
        "  return Response.json(user);\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA002")
    assert not any(f == "passport.js" for f, _, _ in hits)
    assert ("api.ts", 2, "DATA002") in hits


def test_data003_alter_column_using_vs_non_using(tmp_path: Path) -> None:
    (tmp_path / "migrations").mkdir()
    (tmp_path / "migrations" / "001_up.sql").write_text(
        "ALTER TABLE tasks ALTER COLUMN id TYPE UUID USING id::uuid;\n"
        "ALTER TABLE tasks ALTER COLUMN count TYPE INT;\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA003")
    lines = [line for _, line, _ in hits]
    assert 1 not in lines
    assert 2 in lines


def test_rel003_webhook_management_vs_inbound_receiver(tmp_path: Path) -> None:
    (tmp_path / "webhooks.ts").write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "app.post('/webhooks', async (req, res) => {\n"
        "  await db.webhooks.create({ data: req.body });\n"
        "  res.json({ ok: true });\n"
        "});\n"
        "app.patch('/webhooks/:id', async (req, res) => {\n"
        "  await db.webhooks.update({ where: { id: req.params.id }, data: req.body });\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "inbound.py").write_text(
        "@app.post('/webhooks/stripe')\n"
        "def hook():\n"
        "    event = stripe.Webhook.construct_event(request.data, sig, secret)\n"
        "    db.orders.update(paid=True)\n"
        "    return ''\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "REL003")
    assert not any(f == "webhooks.ts" for f, _, _ in hits)
    assert ("inbound.py", 2, "REL003") in hits


def test_sec008_server_only_and_ci_test_vs_client_public(tmp_path: Path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "e2e.yml").write_text(
        "jobs:\n"
        "  test:\n"
        "    env:\n"
        "      REACT_APP_TEST_USER_PASSWORD1: ${{ secrets.PW }}\n",
        encoding="utf-8",
    )
    (tmp_path / "api-server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "const key = process.env.VITE_OPENAI_API_KEY;\n"
        "app.get('/x', (req, res) => res.send('ok'));\n",
        encoding="utf-8",
    )
    (tmp_path / "components").mkdir()
    (tmp_path / "components" / "Chat.tsx").write_text(
        "export const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "SEC008")
    assert not any("e2e.yml" in f for f, _, _ in hits)
    assert not any(f == "api-server.js" for f, _, _ in hits)
    assert any(f.endswith("Chat.tsx") for f, _, _ in hits)


def test_ui002_backdrop_and_vue_slot_wrapper_vs_plain_div(tmp_path: Path) -> None:
    (tmp_path / "Page.tsx").write_text(
        "export function Page({ c }: any) {\n"
        "  return (\n"
        "    <div>\n"
        "      <div className='fixed inset-0 bg-overlay/50' onClick={() => c.setOpen(false)} aria-hidden />\n"
        "      <div onClick={() => c.submit()}>Save</div>\n"
        "    </div>\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "Dropdown.vue").write_text(
        "<template>\n"
        "  <div>\n"
        "    <div @click='open = !open'><slot name='trigger' /></div>\n"
        "    <div class='fixed inset-0 z-40' @click='open = false' />\n"
        "    <div @click='save()'>Save</div>\n"
        "  </div>\n"
        "</template>\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "UI002")
    page_lines = [ln for f, ln, _ in hits if f == "Page.tsx"]
    vue_lines = [ln for f, ln, _ in hits if f == "Dropdown.vue"]
    assert 4 not in page_lines
    assert 5 in page_lines
    assert 3 not in vue_lines
    assert 4 not in vue_lines
    assert 5 in vue_lines


def test_ui014_sized_parent_and_foreign_object_vs_unsized(tmp_path: Path) -> None:
    (tmp_path / "Banner.vue").write_text(
        "<template>\n"
        "  <span class='size-10'><img :src='logo' alt='Logo' /></span>\n"
        "  <div><img :src='hero' alt='Hero' /></div>\n"
        "</template>\n",
        encoding="utf-8",
    )
    (tmp_path / "heart.html").write_text(
        "<svg><foreignObject><img alt='' src='heart.svg' /></foreignObject></svg>\n"
        "<div><img alt='x' src='big.png' /></div>\n"
        "<td width='256px'><img src='a.png' alt='a' /></td>\n",
        encoding="utf-8",
    )
    (tmp_path / "Hero.tsx").write_text(
        "export function Hero({ styles }: any) {\n"
        "  return <div className={styles.hero}><img src='b.png' alt='b' /></div>;\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "UI014")
    vue_lines = [ln for f, ln, _ in hits if f == "Banner.vue"]
    html_lines = [ln for f, ln, _ in hits if f == "heart.html"]
    hero_lines = [ln for f, ln, _ in hits if f == "Hero.tsx"]
    assert 2 not in vue_lines
    assert 3 in vue_lines
    assert 1 not in html_lines
    assert 2 in html_lines
    assert 3 in html_lines
    assert 2 in hero_lines


def test_ui016_css_active_focus_rule_vs_unreplaced_focus(tmp_path: Path) -> None:
    (tmp_path / "base.css").write_text(
        ".btn:where(:focus-visible):active { outline: 0; }\n"
        ".link:focus { outline: none; }\n"
        ".tab:focus, .tab:active { outline: none; }\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "UI016")
    lines = [line for _, line, _ in hits]
    assert 1 not in lines
    assert 2 in lines
    assert 3 in lines


def test_qa007_setup_py_and_exact_ts_alias_and_excluded(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (tmp_path / "setup.py").write_text("from setuptools import setup\nsetup(name='x', install_requires=['flask'])\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import requests\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "18.0.0"}}', encoding="utf-8")
    (tmp_path / "tsconfig.json").write_text(
        '{"exclude": ["excluded/*"], "compilerOptions": {"paths": {"lexical": ["./vendor/lexical/index.ts"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.ts").write_text("import { createEditor } from 'lexical';\nimport x from 'missing-pkg';\n", encoding="utf-8")
    (tmp_path / "excluded").mkdir()
    (tmp_path / "excluded" / "old.ts").write_text("import y from 'yjs';\n", encoding="utf-8")
    hits = _scan_rules(tmp_path, "QA007")
    assert not any(f == "setup.py" for f, _, _ in hits)
    assert any(f == "app.py" for f, _, _ in hits)
    assert not any(f == "excluded/old.ts" for f, _, _ in hits)
    idx_hits = [(f, ln) for f, ln, _ in hits if f == "src/index.ts"]
    assert not any(ln == 1 for _, ln in idx_hits)
    assert any(ln == 2 for _, ln in idx_hits)


def test_qa006_vendored_js_skipped(tmp_path: Path) -> None:
    (tmp_path / "assets" / "external-dependencies").mkdir(parents=True)
    (tmp_path / "assets" / "external-dependencies" / "theme.js").write_text("const x = require('./missing');\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("const x = require('./missing');\n", encoding="utf-8")
    hits = _scan_rules(tmp_path, "QA006")
    assert not any("external-dependencies" in f for f, _, _ in hits)
    assert any(f == "app.js" for f, _, _ in hits)


def test_data001_php_arrow_chunk_and_bounded_upsert_retry(tmp_path: Path) -> None:
    (tmp_path / "purge.php").write_text(
        "<?php\n"
        "foreach ($ids->chunk(1000) as $chunk) {\n"
        "    DB::table('logs')->whereIn('id', $chunk)->delete();\n"
        "}\n"
        "foreach ($users as $u) {\n"
        "    $u->save();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "dim.go").write_text(
        "package repo\n"
        "func upsert() error {\n"
        "    for i := 0; i < 3; i++ {\n"
        "        err := db.Create(&row).Error\n"
        "        if !UniqueViolation(err) { return err }\n"
        "    }\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA001")
    php_lines = [ln for f, ln, _ in hits if f == "purge.php"]
    go_lines = [ln for f, ln, _ in hits if f == "dim.go"]
    assert 3 not in php_lines
    assert 6 in php_lines
    assert not go_lines


def test_auth002_pure_redirect_admin_route_vs_data_access(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "web.php").write_text(
        "<?php\n"
        "Route::get('/admin/users/all', fn() => redirect(route('showUsers')));\n"
        "Route::get('/admin/users/list', function () { return User::all(); });\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "AUTH002")
    lines = [line for _, line, _ in hits]
    assert 2 not in lines
    assert 3 in lines
