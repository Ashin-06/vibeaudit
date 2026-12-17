"""Phase 2 engine tests: cross-package taint, no-op sanitizer rejection, and multi-hop authorization."""
from vibeaudit.scanner import Options, scan


def _scan_files(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(
        str(tmp_path),
        Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False),
    )
    assert res.meta.get("internal_errors", []) == []
    return res


def test_python_cross_package_init_reexport_taint(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "packages/shared/src/shared/__init__.py": "from .runner import run_cmd\n",
            "packages/shared/src/shared/runner.py": (
                "import subprocess\n"
                "def run_cmd(cmd: str) -> str:\n"
                "    return subprocess.check_output(cmd, shell=True, text=True)\n"
            ),
            "packages/app/src/app/views.py": (
                "from flask import Flask, request\n"
                "from shared import run_cmd\n"
                "app = Flask(__name__)\n"
                "@app.get('/exec')\n"
                "def exec_view():\n"
                "    cmd = request.args.get('cmd', '')\n"
                "    return run_cmd(cmd)\n"
            ),
        },
    )
    hits = {(f.rule_id, f.file) for f in res.findings}
    assert ("BE002", "packages/shared/src/shared/runner.py") in hits


def test_python_noop_sanitizer_is_rejected(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "sanitizers.py": (
                "def sanitize_input(val: str) -> str:\n"
                "    return val.strip()\n"
                "def clean_cmd(val: str) -> str:\n"
                "    val = str(val).lower()\n"
                "    return val\n"
            ),
            "app.py": (
                "import sqlite3, subprocess\n"
                "from flask import Flask, request\n"
                "from sanitizers import sanitize_input, clean_cmd\n"
                "app = Flask(__name__)\n"
                "@app.get('/q')\n"
                "def query_user():\n"
                "    name = sanitize_input(request.args.get('name', ''))\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    return str(conn.execute(f\"SELECT * FROM u WHERE name = '{name}'\").fetchall())\n"
                "@app.get('/cmd')\n"
                "def run_tool():\n"
                "    arg = clean_cmd(request.args.get('arg', ''))\n"
                "    return subprocess.check_output(f'echo {arg}', shell=True, text=True)\n"
            ),
        },
    )
    rules = {(f.rule_id, f.file) for f in res.findings}
    assert ("BE001", "app.py") in rules
    assert ("BE002", "app.py") in rules


def test_js_workspace_tsconfig_barrel_reexport_taint(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "package.json": '{"name": "mono", "private": true, "dependencies": {"express": "4.21.2"}}\n',
            "tsconfig.json": (
                '{"compilerOptions": {"baseUrl": ".", "paths": {"@acme/db/*": ["packages/db/src/*"]}}}\n'
            ),
            "packages/shared/package.json": '{"name": "@acme/shared", "exports": {".": "./src/index.ts"}}\n',
            "packages/shared/src/index.ts": 'export { runUnsafeShell } from "./runner";\n',
            "packages/shared/src/runner.ts": (
                'import { exec } from "node:child_process";\n'
                "export function runUnsafeShell(input: string) {\n"
                "  return exec(`ls ${input}`);\n"
                "}\n"
            ),
            "packages/db/src/users.ts": (
                "export async function findByRaw(db: any, term: string) {\n"
                '  return db.query("SELECT * FROM users WHERE name = \'" + term + "\'");\n'
                "}\n"
            ),
            "apps/web/routes.ts": (
                'import express from "express";\n'
                'import { runUnsafeShell } from "@acme/shared";\n'
                'import { findByRaw } from "@acme/db/users";\n'
                "const router = express.Router();\n"
                "router.get('/run', async (req, res) => {\n"
                "  runUnsafeShell(req.query.q as string);\n"
                "  await findByRaw(globalThis, req.query.name as string);\n"
                "  res.send('ok');\n"
                "});\n"
                "export default router;\n"
            ),
        },
    )
    hits = {(f.rule_id, f.file) for f in res.findings}
    assert ("BE002", "packages/shared/src/runner.ts") in hits
    assert ("BE001", "packages/db/src/users.ts") in hits


def test_js_noop_sanitizer_is_rejected(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "package.json": '{"dependencies": {"express": "4.21.2"}}\n',
            "san.ts": "export const escapeHtml = (s: string) => s.trim();\n",
            "page.ts": (
                'import express from "express";\n'
                'import { escapeHtml } from "./san";\n'
                "const app = express();\n"
                "app.get('/view', (req, res) => {\n"
                "  const bio = escapeHtml(String(req.query.bio));\n"
                "  document.getElementById('out')!.innerHTML = bio;\n"
                "  res.send(bio);\n"
                "});\n"
            ),
        },
    )
    hits = {(f.rule_id, f.file) for f in res.findings}
    assert ("FE001", "page.ts") in hits


def test_python_multihop_idor_and_guarded_caller_suppression(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "views.py": (
                "from flask import Flask, request\n"
                "from service import load_doc_service, load_guarded_service\n"
                "app = Flask(__name__)\n"
                "def login_required(fn):\n"
                "    return fn\n"
                "def authorize_doc(user, doc_id):\n"
                "    return doc_id\n"
                "@app.get('/mine')\n"
                "@login_required\n"
                "def get_mine():\n"
                "    return str(Document.objects.get(id=request.args['id'], user=request.user))\n"
                "@app.get('/docs/<doc_id>')\n"
                "@login_required\n"
                "def get_doc(doc_id):\n"
                "    return str(load_doc_service(doc_id))\n"
                "@app.get('/safe-docs/<doc_id>')\n"
                "@login_required\n"
                "def get_safe_doc(doc_id):\n"
                "    authorize_doc(request.user, doc_id)\n"
                "    return str(load_guarded_service(doc_id))\n"
            ),
            "service.py": (
                "from repo import fetch_doc_repo, fetch_guarded_repo\n"
                "def load_doc_service(item_id):\n"
                "    return fetch_doc_repo(item_id)\n"
                "def load_guarded_service(safe_id):\n"
                "    return fetch_guarded_repo(safe_id)\n"
            ),
            "repo.py": (
                "def fetch_doc_repo(target_id):\n"
                "    return Document.objects.get(id=target_id)\n"
                "def fetch_guarded_repo(target_id):\n"
                "    return Document.objects.get(id=target_id)\n"
            ),
        },
    )
    auth027 = {(f.file, f.line) for f in res.findings if f.rule_id == "AUTH027"}
    assert ("repo.py", 2) in auth027
    assert ("repo.py", 4) not in auth027


def test_js_multihop_service_repo_idor_and_caller_scoped_helper(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "package.json": '{"dependencies": {"express": "4.21.2"}}\n',
            "services/noteService.js": (
                "export async function fetchUnsafeNote(noteId) {\n"
                "  return await prisma.note.findUnique({ where: { id: noteId } });\n"
                "}\n"
                "export async function fetchScopedNote(noteId, userId) {\n"
                "  return await prisma.note.findUnique({ where: { id: noteId } });\n"
                "}\n"
            ),
            "routes/notes.js": (
                "import express from 'express';\n"
                "import { fetchUnsafeNote, fetchScopedNote } from '../services/noteService';\n"
                "const router = express.Router();\n"
                "const requireAuth = (req, res, next) => next();\n"
                "router.get('/notes/mine/:id', requireAuth, async (req, res) => {\n"
                "  res.json(await prisma.note.findFirst({ where: { id: req.params.id, userId: req.user.id } }));\n"
                "});\n"
                "router.get('/notes/:id', requireAuth, async (req, res) => {\n"
                "  res.json(await fetchUnsafeNote(req.params.id));\n"
                "});\n"
                "router.get('/notes-guarded/:id', requireAuth, async (req, res) => {\n"
                "  res.json(await fetchScopedNote(req.params.id, req.user.id));\n"
                "});\n"
                "export default router;\n"
            ),
        },
    )
    auth027_lines = {(f.file, f.line) for f in res.findings if f.rule_id == "AUTH027"}
    assert ("services/noteService.js", 2) in auth027_lines
    assert ("services/noteService.js", 5) not in auth027_lines


def test_authzmodel_service_layer_auth030(tmp_path):
    res = _scan_files(
        tmp_path,
        {
            "services/report_svc.py": (
                "def get_report_owned(report_id, user):\n"
                "    return Report.objects.get(id=report_id, user=user)\n"
                "def get_report_unscoped(report_id):\n"
                "    return Report.objects.get(id=report_id)\n"
            ),
            "app.py": (
                "from flask import Flask, request, g\n"
                "from services.report_svc import get_report_owned, get_report_unscoped\n"
                "app = Flask(__name__)\n"
                "def login_required(fn):\n"
                "    return fn\n"
                "@app.get('/reports/<report_id>')\n"
                "@login_required\n"
                "def show_owned(report_id):\n"
                "    return str(get_report_owned(report_id, g.user))\n"
                "@app.get('/reports/edit/<report_id>')\n"
                "@login_required\n"
                "def edit_owned(report_id):\n"
                "    r = Report.objects.get(id=report_id, user=g.user)\n"
                "    return str(r)\n"
                "@app.post('/reports/export/<report_id>')\n"
                "@login_required\n"
                "def export_unscoped(report_id):\n"
                "    return str(get_report_unscoped(report_id))\n"
            ),
        },
    )
    rules = {(f.rule_id, f.file, f.line) for f in res.findings}
    assert ("AUTH030", "services/report_svc.py", 4) in rules or ("AUTH027", "services/report_svc.py", 4) in rules
