"""Tests for clean-corpus FP fixes and improved missing login, ownership, and file-path detection."""
import json

from vibeaudit.scanner import Options, scan


def _scan(tmp_path, files):
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body if isinstance(body, str) else json.dumps(body, indent=2), encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True))
    return res.findings


def _rules(tmp_path, files):
    return {f.rule_id for f in _scan(tmp_path, files)}


# ------------------------------------------------------------------ Mission 1 FP fixes
def test_pnpm_multiline_flow_mapping_has_no_dep010_fp(tmp_path):
    """Prettier-formatted pnpm-lock.yaml with trailing comma in flow mapping parses integrity hashes."""
    lock = (
        'lockfileVersion: "9.0"\n'
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      clsx:\n"
        "        specifier: ^2.1.1\n"
        "        version: 2.1.1\n"
        "packages:\n"
        '  "clsx@2.1.1":\n'
        "    resolution:\n"
        "      {\n"
        "        integrity: sha512-UrcABB+4bUrFABwbluTIBErXwvbsU/V7TZWfmbgJfbkwiBuziS9gxdODUyuiecfdGQ85jglMW6juS3+z5TsKLw==,\n"
        "      }\n"
    )
    pkg = {"dependencies": {"clsx": "^2.1.1"}}
    assert "DEP010" not in _rules(tmp_path, {"package.json": pkg, "pnpm-lock.yaml": lock})


def test_npm_arborist_unresolved_entry_has_no_dep010_fp_but_resolved_without_hash_flags(tmp_path):
    clean_lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {"version": "1.0.0", "license": "MIT"},
        },
    }
    assert "DEP010" not in _rules(tmp_path, {"package.json": {"dependencies": {"a": "^1.0.0"}}, "package-lock.json": clean_lock})

    bad_lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                "license": "MIT",
            },
        },
    }
    assert "DEP010" in _rules(tmp_path, {"package.json": {"dependencies": {"a": "^1.0.0"}}, "package-lock.json": bad_lock})


def test_npm_legacy_http_official_registry_with_hash_no_dep012_fp(tmp_path):
    legacy_lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": "http://registry.npmjs.org/a/-/a-1.0.0.tgz",
                "integrity": "sha1-WDsap3WWHUsROsF9nFC6753Xa9E=",
            },
        },
    }
    assert "DEP012" not in _rules(tmp_path, {"package.json": {"dependencies": {"a": "^1.0.0"}}, "package-lock.json": legacy_lock})

    unofficial_http = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": "http://evil.example/a/-/a-1.0.0.tgz",
                "integrity": "sha1-WDsap3WWHUsROsF9nFC6753Xa9E=",
            },
        },
    }
    assert "DEP012" in _rules(tmp_path, {"package.json": {"dependencies": {"a": "^1.0.0"}}, "package-lock.json": unofficial_http})


def test_php_dev_server_router_and_for_user_helper_not_fp(tmp_path):
    server_php = (
        "<?php\n"
        "$uri = urldecode(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH));\n"
        "if ($uri !== '/' && file_exists(__DIR__ . '/public' . $uri)) {\n"
        "    return false;\n"
        "}\n"
        "require_once __DIR__ . '/public/index.php';\n"
    )
    assert "BE006" not in _rules(tmp_path, {"server.php": server_php})


# ------------------------------------------------------------------ Mission 2: Missing Login / Auth
def test_django_cbv_unauthenticated_upload_and_delete(tmp_path):
    views = (
        "from django.views import generic\n"
        "from django.http import JsonResponse\n"
        "class UploadView(generic.View):\n"
        "    def post(self, request, *args, **kwargs):\n"
        "        img = request.FILES.get('file')\n"
        "        with open('/tmp/out.png', 'wb+') as f:\n"
        "            f.write(img.read())\n"
        "        return JsonResponse({'ok': 1})\n"
    )
    assert "AUTH001" in _rules(tmp_path, {"app/views.py": views})


def test_django_cbv_protected_variants_are_clean(tmp_path):
    views = (
        "from django.views import generic\n"
        "from django.contrib.auth.mixins import LoginRequiredMixin\n"
        "from django.contrib.auth.decorators import login_required\n"
        "from django.utils.decorators import method_decorator\n"
        "from django.http import JsonResponse\n"
        "class SafeMixinView(LoginRequiredMixin, generic.View):\n"
        "    def post(self, request):\n"
        "        Item.objects.create(name='x')\n"
        "        return JsonResponse({'ok': 1})\n"
        "class SafeDispatchView(generic.View):\n"
        "    @method_decorator(login_required)\n"
        "    def dispatch(self, *args, **kwargs):\n"
        "        return super().dispatch(*args, **kwargs)\n"
        "    def post(self, request):\n"
        "        Item.objects.create(name='x')\n"
        "        return JsonResponse({'ok': 1})\n"
        "class UrlWrappedView(generic.View):\n"
        "    def post(self, request):\n"
        "        Item.objects.create(name='x')\n"
        "        return JsonResponse({'ok': 1})\n"
        "class LoginView(generic.View):\n"
        "    def post(self, request):\n"
        "        Session.objects.create(user='x')\n"
        "        return JsonResponse({'ok': 1})\n"
    )
    urls = (
        "from django.urls import path\n"
        "from django.contrib.auth.decorators import login_required\n"
        "from .views import UrlWrappedView\n"
        "urlpatterns = [path('u/', login_required(UrlWrappedView.as_view()))]\n"
    )
    assert "AUTH001" not in _rules(tmp_path, {"app/views.py": views, "app/urls.py": urls})


def test_express_chained_route_missing_and_present_auth(tmp_path):
    bad = (
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "router.route('/orders/:id').delete(async (req, res) => {\n"
        "  await prisma.order.delete({ where: { id: req.params.id } });\n"
        "  res.json({ ok: true });\n"
        "});\n"
    )
    assert "AUTH001" in _rules(tmp_path, {"routes/orders.js": bad})

    good = (
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "router.route('/orders/:id').all(requireAuth).delete(async (req, res) => {\n"
        "  await prisma.order.delete({ where: { id: req.params.id, userId: req.user.id } });\n"
        "  res.json({ ok: true });\n"
        "});\n"
    )
    assert "AUTH001" not in _rules(tmp_path / "good", {"routes/orders.js": good})


def test_trpc_public_mutation_vs_protected_procedure(tmp_path):
    bad = (
        "import { router, publicProcedure, protectedProcedure } from './trpc';\n"
        "export const appRouter = router({\n"
        "  deleteInvoice: publicProcedure.input(z.object({ id: z.string() })).mutation(async ({ input, ctx }) => {\n"
        "    return ctx.db.invoice.delete({ where: { id: input.id } });\n"
        "  }),\n"
        "  getMe: protectedProcedure.query(({ ctx }) => ctx.session.user),\n"
        "});\n"
    )
    assert "AUTH001" in _rules(tmp_path, {"src/server/router.ts": bad})

    good = (
        "import { router, publicProcedure, protectedProcedure } from './trpc';\n"
        "export const appRouter = router({\n"
        "  loginUser: publicProcedure.input(z.object({ email: z.string() })).mutation(async ({ input, ctx }) => {\n"
        "    return ctx.db.session.create({ data: { email: input.email } });\n"
        "  }),\n"
        "  deleteInvoice: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ input, ctx }) => {\n"
        "    return ctx.db.invoice.delete({ where: { id: input.id, userId: ctx.user.id } });\n"
        "  }),\n"
        "});\n"
    )
    assert "AUTH001" not in _rules(tmp_path / "good", {"src/server/router.ts": good})


def test_js_http_mcp_server_unauthenticated_all_interfaces(tmp_path):
    bad = (
        "import express from 'express';\n"
        "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\n"
        "const app = express();\n"
        "app.use((req, res, next) => {\n"
        "  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');\n"
        "  next();\n"
        "});\n"
        "const transport = new StreamableHTTPServerTransport({});\n"
        "app.listen(3000, '0.0.0.0', () => console.log('ready'));\n"
    )
    assert "MCP007" in _rules(tmp_path, {"src/server.js": bad})

    good_local = bad.replace("'0.0.0.0'", "'127.0.0.1'")
    assert "MCP007" not in _rules(tmp_path / "local", {"src/server.js": good_local})

    good_authed = bad.replace("next();", "if (req.headers.authorization !== TOKEN) return res.status(401).end(); next();")
    assert "MCP007" not in _rules(tmp_path / "authed", {"src/server.js": good_authed})


# ------------------------------------------------------------------ Mission 2: Missing Ownership / IDOR
def test_drizzle_typeorm_sequelize_prisma_sqlalchemy_idor(tmp_path):
    drizzle_bad = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/docs/:id', requireAuth, async (req, res) => {\n"
        "  const rows = await db.select().from(documents).where(eq(documents.id, req.params.id));\n"
        "  res.json(rows);\n"
        "});\n"
    )
    assert "AUTH003" in _rules(tmp_path / "d1", {"src/routes.ts": drizzle_bad})

    drizzle_good = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/docs/:id', requireAuth, async (req, res) => {\n"
        "  const rows = await db.select().from(documents).where(and(eq(documents.id, req.params.id), eq(documents.userId, req.user.id)));\n"
        "  res.json(rows);\n"
        "});\n"
    )
    assert "AUTH003" not in _rules(tmp_path / "d2", {"src/routes.ts": drizzle_good})

    typeorm_bad = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/invoices/:id', requireAuth, async (req, res) => {\n"
        "  const id = req.params.id;\n"
        "  const inv = await invoiceRepository.findOneBy({ id });\n"
        "  res.json(inv);\n"
        "});\n"
    )
    assert "AUTH003" in _rules(tmp_path / "t1", {"src/routes.ts": typeorm_bad})

    sequelize_bad = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/orders/:id', requireAuth, async (req, res) => {\n"
        "  const order = await Order.findByPk(req.params.id);\n"
        "  res.json(order);\n"
        "});\n"
    )
    assert "AUTH003" in _rules(tmp_path / "s1", {"src/routes.ts": sequelize_bad})

    sqlalchemy_bad = (
        "from fastapi import FastAPI, Depends\n"
        "from sqlalchemy import delete\n"
        "app = FastAPI()\n"
        "@app.post('/invoices/remove')\n"
        "async def remove_invoice(invoice_id: int, db=Depends(get_db), user=Depends(get_current_user)):\n"
        "    await db.execute(delete(Invoice).where(Invoice.id == invoice_id))\n"
        "    return {'ok': True}\n"
    )
    assert "AUTH003" in _rules(tmp_path / "py1", {"app.py": sqlalchemy_bad})

    trpc_idor = (
        "import { router, protectedProcedure } from './trpc';\n"
        "export const appRouter = router({\n"
        "  getInvoice: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ input }) => {\n"
        "    return prisma.invoice.findUnique({ where: { id: input.id } });\n"
        "  }),\n"
        "});\n"
    )
    assert "AUTH003" in _rules(tmp_path / "trpc1", {"src/router.ts": trpc_idor})


def test_js_model_this_get_missing_workspace_scope_auth028(tmp_path):
    bad = (
        "const WorkspaceFiles = {\n"
        "  get: async function (clause = {}) {\n"
        "    return await prisma.workspace_files.findFirst({ where: clause });\n"
        "  },\n"
        "  moveToDocs: async function (fileId, workspace) {\n"
        "    const parsedFile = await this.get({ id: parseInt(fileId) });\n"
        "    return parsedFile;\n"
        "  },\n"
        "};\n"
    )
    assert "AUTH028" in _rules(tmp_path / "m1", {"server/models/workspaceFiles.js": bad})

    good = bad.replace("this.get({ id: parseInt(fileId) })", "this.get({ id: parseInt(fileId), workspaceId: workspace.id })")
    assert "AUTH028" not in _rules(tmp_path / "m2", {"server/models/workspaceFiles.js": good})


# ------------------------------------------------------------------ Mission 2: File-Path Traversal
def test_python_pathlib_and_shutil_path_traversal(tmp_path):
    bad_pathlib = (
        "from pathlib import Path\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "BASE = Path('/srv/files')\n"
        "@app.get('/read')\n"
        "def read_file(name: str):\n"
        "    p = BASE / name\n"
        "    return p.read_text()\n"
    )
    assert "BE006" in _rules(tmp_path / "p1", {"app.py": bad_pathlib})

    safe_pathlib = (
        "from pathlib import Path\n"
        "from fastapi import FastAPI, HTTPException\n"
        "app = FastAPI()\n"
        "BASE = Path('/srv/files').resolve()\n"
        "@app.get('/read')\n"
        "def read_file(name: str):\n"
        "    p = (BASE / name).resolve()\n"
        "    if not p.is_relative_to(BASE):\n"
        "        raise HTTPException(403)\n"
        "    return p.read_text()\n"
    )
    assert "BE006" not in _rules(tmp_path / "p2", {"app.py": safe_pathlib})

    bad_shutil = (
        "import shutil\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.post('/copy')\n"
        "def copy_file():\n"
        "    dst = request.args['dst']\n"
        "    shutil.copy('/srv/template.txt', dst)\n"
        "    return 'ok'\n"
    )
    assert "BE006" in _rules(tmp_path / "p3", {"app.py": bad_shutil})

    safe_send_from_dir = (
        "from flask import Flask, request, send_from_directory\n"
        "app = Flask(__name__)\n"
        "@app.get('/dl')\n"
        "def dl():\n"
        "    return send_from_directory('/srv/uploads', request.args['name'])\n"
    )
    assert "BE006" not in _rules(tmp_path / "p4", {"app.py": safe_send_from_dir})

    bad_send_from_dir = (
        "from flask import Flask, request, send_from_directory\n"
        "app = Flask(__name__)\n"
        "@app.get('/dl')\n"
        "def dl():\n"
        "    return send_from_directory(request.args['dir'], 'report.pdf')\n"
    )
    assert "BE006" in _rules(tmp_path / "p5", {"app.py": bad_send_from_dir})

    safe_str_replace = (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.get('/clean')\n"
        "def clean():\n"
        "    path = request.args['path']\n"
        "    return path.replace('a', 'b')\n"
    )
    assert "BE006" not in _rules(tmp_path / "p6", {"app.py": safe_str_replace})


def test_js_named_fs_imports_and_path_relative_guard(tmp_path):
    bad_named = (
        "import express from 'express';\n"
        "import path from 'node:path';\n"
        "import { readFileSync } from 'node:fs';\n"
        "const app = express();\n"
        "app.get('/file', (req, res) => {\n"
        "  const p = path.join('/srv/data', req.query.name);\n"
        "  res.send(readFileSync(p, 'utf8'));\n"
        "});\n"
    )
    assert "BE006" in _rules(tmp_path / "j1", {"src/server.ts": bad_named})

    bad_fsp = (
        "import express from 'express';\n"
        "import path from 'node:path';\n"
        "import fsp from 'node:fs/promises';\n"
        "const app = express();\n"
        "app.get('/file', async (req, res) => {\n"
        "  const p = path.join('/srv/data', req.query.name);\n"
        "  res.send(await fsp.readFile(p, 'utf8'));\n"
        "});\n"
    )
    assert "BE006" in _rules(tmp_path / "j2", {"src/server.ts": bad_fsp})

    safe_relative = (
        "import express from 'express';\n"
        "import path from 'node:path';\n"
        "import { readFileSync } from 'node:fs';\n"
        "const app = express();\n"
        "app.get('/file', (req, res) => {\n"
        "  const p = path.resolve('/srv/data', req.query.name);\n"
        "  const rel = path.relative('/srv/data', p);\n"
        "  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.status(403).end();\n"
        "  res.send(readFileSync(p, 'utf8'));\n"
        "});\n"
    )
    assert "BE006" not in _rules(tmp_path / "j3", {"src/server.ts": safe_relative})


def test_go_rename_and_guardscan_prefix_checks(tmp_path):
    go_bad = (
        "package main\n"
        "import (\n"
        '  "net/http"\n'
        '  "os"\n'
        '  "path/filepath"\n'
        ")\n"
        "func handler(w http.ResponseWriter, r *http.Request) {\n"
        '  dst := r.URL.Query().Get("dst")\n'
        '  os.Rename("/srv/base/a.txt", filepath.Join("/srv/base", dst))\n'
        "}\n"
    )
    assert "BE006" in _rules(tmp_path / "g1", {"main.go": go_bad})

    js_prefix_bug = (
        "import path from 'node:path';\n"
        "export function check(base: string, userPath: string) {\n"
        "  const root = path.resolve(base);\n"
        "  const full = path.resolve(root, userPath);\n"
        "  if (!full.startsWith(`${root}`)) throw new Error('bad');\n"
        "  return full;\n"
        "}\n"
    )
    assert "BE006" in _rules(tmp_path / "g2", {"src/guard.ts": js_prefix_bug})

    py_prefix_bug = (
        "import os\n"
        "from pathlib import Path\n"
        "def check(base, user_path):\n"
        "    root = Path(base).resolve()\n"
        "    full = (root / user_path).resolve()\n"
        "    if not os.fspath(full).startswith(os.fspath(root)):\n"
        "        raise ValueError('bad')\n"
        "    return full\n"
    )
    assert "BE006" in _rules(tmp_path / "g3", {"guard.py": py_prefix_bug})
