"""Framework request sources, traversal / SSRF / injection sinks and their sanitizers, per language.

Each case is (files, findings that must appear, findings that must not). The vulnerable line and its fixed twin
sit in the same file, so a source that is not recognised fails the first and an ignored sanitizer the second.
"""
import pytest

from vibeaudit.scanner import Options, scan


def found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low", include_preview=True))
    assert res.meta.get("internal_errors", []) == []
    return {(f.rule_id, f.line) for f in res.findings}


CASES = {
    # ---------------------------------------------------------------- Python
    "django_url_kwarg_path": ({
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('f/<str:name>/', views.download)]\n",
        "app/views.py": (
            "import os\nfrom django.http import FileResponse\nfrom django.conf import settings\n"
            "def download(request, name):\n"
            "    return FileResponse(open(os.path.join(settings.MEDIA_ROOT, name), 'rb'))\n"  # 5
            "def download_safe(request, name):\n"
            "    full = os.path.realpath(os.path.join(settings.MEDIA_ROOT, name))\n"
            "    if not full.startswith(os.path.realpath(settings.MEDIA_ROOT) + os.sep):\n"
            "        raise ValueError('bad')\n"
            "    return FileResponse(open(full, 'rb'))\n"  # 10
        )}, {("BE006", 5)}, {("BE006", 10)}),
    "django_url_kwarg_redirect_is_quiet": ({
        "docs/views.py": (
            "from django.shortcuts import redirect\n"
            "def language(request, lang):\n"
            "    return redirect(Release.objects.current(lang))\n"  # 3
            "def stable(request, lang, version):\n"
            "    return redirect(request.get_full_path().replace(version, 'dev', 1))\n"  # 5
            "def go(request):\n"
            "    return redirect(request.GET['next'])\n"  # 7: the query string still counts
        )}, {("BE008", 7)}, {("BE008", 3), ("BE008", 5)}),
    "django_cbv_kwargs_ssrf": ({
        "views.py": (
            "import requests\nfrom django.views import View\n"
            "class Proxy(View):\n"
            "    def get(self, request, *args, **kwargs):\n"
            "        return requests.get(self.kwargs['url'])\n"  # 5
            "    def post(self, request):\n"
            "        return requests.get('https://api.example.com/x')\n"  # 7
        )}, {("BE005", 5)}, {("BE005", 7)}),
    "flask_send_file_secure_filename": ({
        "app.py": (
            "from flask import Flask, request, send_file\nfrom werkzeug.utils import secure_filename\n"
            "app = Flask(__name__)\n"
            "@app.get('/a')\ndef a():\n    return send_file('/srv/files/' + request.args['f'])\n"  # 6
            "@app.get('/b')\ndef b():\n    return send_file('/srv/files/' + secure_filename(request.args['f']))\n"  # 9
        )}, {("BE006", 6)}, {("BE006", 9)}),
    "flask_view_args": ({
        "app.py": (
            "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
            "@app.before_request\ndef hook():\n    subprocess.run('echo ' + request.view_args['x'], shell=True)\n"  # 6
        )}, {("BE002", 6)}, set()),
    "aiohttp_match_info": ({
        "srv.py": (
            "import aiohttp\nfrom aiohttp import web\n"
            "async def handle(request):\n"
            "    async with aiohttp.ClientSession() as s:\n"
            "        await s.get(request.match_info['target'])\n"  # 5
            "    await s.get(request.rel_url.query['u'])\n"  # 6
            "app = web.Application()\napp.router.add_get('/p/{target}', handle)\n"
        )}, {("BE005", 5), ("BE005", 6)}, set()),
    "python_tarfile_extract": ({
        "app.py": (
            "import tarfile, zipfile\nfrom flask import Flask, request\napp = Flask(__name__)\n"
            "@app.post('/up')\ndef up():\n"
            "    tarfile.open(fileobj=request.files['a'].stream).extractall('/srv/x')\n"  # 6
            "    zipfile.ZipFile(request.files['b']).extractall('/srv/y')\n"  # 7
            "    tarfile.open(fileobj=request.files['a'].stream).extractall('/srv/x', filter='data')\n"  # 8
        )}, {("BE006", 6)}, {("BE006", 7), ("BE006", 8)}),  # zipfile strips `..` itself
    "python_sql_orm_string": ({
        "app.py": (
            "from fastapi import FastAPI\nfrom sqlalchemy import text\napp = FastAPI()\n"
            "@app.get('/u')\nasync def u(name: str, db=None):\n"
            "    db.execute(text(f\"SELECT * FROM users WHERE name = '{name}'\"))\n"  # 6
            "    db.execute(text('SELECT * FROM users WHERE name = :n'), {'n': name})\n"  # 7
            "    User.objects.raw('SELECT * FROM u WHERE n = %s' % name)\n"  # 8
            "    User.objects.extra(where=[\"name = '%s'\" % name])\n"  # 9
            "    User.objects.raw('SELECT * FROM u WHERE n = %s', [name])\n"  # 10
        )}, {("BE001", 6), ("BE001", 8), ("BE001", 9)}, {("BE001", 7), ("BE001", 10)}),
    "python_ssrf_allowlist": ({
        "app.py": (
            "import httpx\nfrom urllib.parse import urlparse\nfrom fastapi import FastAPI\napp = FastAPI()\n"
            "ALLOWED = {'api.example.com'}\n"
            "@app.get('/f')\nasync def f(url: str):\n"
            "    httpx.get(url)\n"  # 8
            "    if urlparse(url).hostname not in ALLOWED:\n        raise ValueError(url)\n"
            "    httpx.get(url)\n"  # 11
        )}, {("BE005", 8)}, {("BE005", 11)}),
    "python_jinja_from_string": ({
        "app.py": (
            "from flask import Flask, request\nfrom jinja2 import Environment\napp = Flask(__name__)\nenv = Environment()\n"
            "@app.post('/t')\ndef t():\n    return env.from_string(request.form['tpl']).render()\n"  # 7
            "@app.post('/s')\ndef s():\n    return env.get_template('x.html').render(name=request.form['tpl'])\n"  # 10
        )}, {("BE007", 7)}, {("BE007", 10)}),
    # ---------------------------------------------------------------- JS / TS
    "next_route_handler_params": ({
        "app/api/files/[name]/route.ts": (
            "import { readFile } from 'fs/promises';\nimport path from 'path';\n"
            "export async function GET(req: Request, { params }: { params: { name: string } }) {\n"
            "  const data = await readFile(path.join(process.cwd(), 'uploads', params.name));\n"  # 4
            "  return new Response(data);\n}\n"
            "export async function POST(req: Request, { params }: { params: { name: string } }) {\n"
            "  const base = path.resolve('uploads');\n"
            "  const p = path.resolve(base, params.name);\n"
            "  if (!p.startsWith(base + path.sep)) return new Response('no', { status: 400 });\n"
            "  return new Response(await readFile(p));\n}\n"  # 11
        )}, {("BE006", 4)}, {("BE006", 11)}),
    "next_proxy_to_server_origin_is_quiet": ({
        "app/api/config/route.ts": (
            "import { NextRequest } from 'next/server';\n"
            "export async function GET(request: NextRequest) {\n"
            "  const qs = request.nextUrl.searchParams.toString();\n"
            "  const backendUrl = `${getBackendOrigin()}/api/config?${qs}`;\n"
            "  return fetch(backendUrl);\n}\n"  # 5: the origin is a server setting
            "export async function POST(request: NextRequest) {\n"
            "  const baseUrl = request.nextUrl.searchParams.get('base');\n"
            "  return fetch(`${baseUrl}/x`);\n}\n"  # 9: here the "base URL" is the client's
        )}, {("BE005", 9)}, {("BE005", 5)}),
    "next_server_action_ssrf": ({
        "app/actions.ts": (
            "'use server';\n"
            "export async function preview(formData: FormData) {\n"
            "  const url = formData.get('url') as string;\n"
            "  const r = await fetch(url);\n"  # 4
            "  return r.text();\n}\n"
        )}, {("BE005", 4)}, set()),
    "next_request_nexturl": ({
        "app/api/p/route.ts": (
            "import { NextRequest } from 'next/server';\n"
            "export async function GET(request: NextRequest) {\n"
            "  const target = request.nextUrl.searchParams.get('u');\n"
            "  return fetch(target!);\n}\n"  # 4
        )}, {("BE005", 4)}, set()),
    "hono_header_and_valid": ({
        "src/index.ts": (
            "import { Hono } from 'hono';\nimport { exec } from 'child_process';\nconst app = new Hono();\n"
            "app.get('/x', (c) => { exec('git log ' + c.req.header('x-ref')); return c.text('ok'); });\n"  # 4
            "app.post('/y', (c) => { const { url } = c.req.valid('json'); return fetch(url); });\n"  # 5
        )}, {("BE002", 4), ("BE005", 5)}, set()),
    "nestjs_decorated_params": ({
        "src/files.controller.ts": (
            "import { Controller, Get, Query, Param, Body, Post } from '@nestjs/common';\n"
            "import * as fs from 'fs';\nimport axios from 'axios';\n"
            "@Controller('files')\nexport class FilesController {\n"
            "  @Get(':name')\n  read(@Param('name') name: string) {\n"
            "    return fs.readFileSync('/srv/files/' + name);\n  }\n"  # 8
            "  @Post('hook')\n  hook(@Body() dto: HookDto) {\n"
            "    return axios.get(dto.callbackUrl);\n  }\n"  # 12
            "  @Get('q')\n  q(@Query('id') id: string) {\n"
            "    return this.repo.query(`SELECT * FROM t WHERE id = ${id}`);\n  }\n"  # 16
            "  @Get('safe')\n  safe(@Query('id') id: string) {\n"
            "    return this.repo.query('SELECT * FROM t WHERE id = $1', [id]);\n  }\n"  # 20
            "}\n"
        )}, {("BE006", 8), ("BE005", 12), ("BE001", 16)}, {("BE001", 20)}),
    "express_got_and_tar": ({
        "server.js": (
            "const express = require('express');\nconst got = require('got');\nconst tar = require('tar');\n"
            "const app = express();\n"
            "app.get('/a', async (req, res) => { res.send(await got(req.query.u)); });\n"  # 5
            "app.post('/b', (req, res) => { res.sendFile(req.body.file, { root: '/srv' }); });\n"  # 6
            "app.post('/c', (req, res) => { res.sendFile(req.body.file); });\n"  # 7
        )}, {("BE005", 5), ("BE006", 7)}, {("BE006", 6)}),
    "express_nosql_operator": ({
        "package.json": '{"dependencies": {"express": "4", "mongoose": "8"}}',
        "server.js": (
            "const express = require('express');\nconst app = express();\n"
            "app.post('/login', async (req, res) => { const u = await User.findOne({ name: req.body.name, pass: req.body.pass }); res.json(u); });\n"  # 3
            "app.post('/l2', async (req, res) => { const u = await User.findOne({ name: String(req.body.name) }); res.json(u); });\n"  # 4
        )}, {("BE010", 3)}, {("BE010", 4)}),
    "js_template_compile": ({
        "server.js": (
            "const express = require('express');\nconst ejs = require('ejs');\nconst Handlebars = require('handlebars');\n"
            "const app = express();\n"
            "app.post('/a', (req, res) => res.send(ejs.render(req.body.tpl, {})));\n"  # 5
            "app.post('/b', (req, res) => res.send(Handlebars.compile(req.body.tpl)({})));\n"  # 6
            "app.post('/c', (req, res) => res.send(ejs.render('<p><%= n %></p>', { n: req.body.tpl })));\n"  # 7
        )}, {("BE007", 5), ("BE007", 6)}, {("BE007", 7)}),
    # ---------------------------------------------------------------- Go
    "go_text_template_parse": ({
        "main.go": (
            "package main\n\nimport (\n\t\"net/http\"\n\t\"text/template\"\n)\n\n"
            "func h(w http.ResponseWriter, r *http.Request) {\n"
            "\tt, _ := template.New(\"x\").Parse(r.FormValue(\"tpl\"))\n"  # 9
            "\tt.Execute(w, nil)\n"
            "\tu, _ := template.New(\"y\").Parse(\"<p>{{.}}</p>\")\n"  # 11
            "\tu.Execute(w, r.FormValue(\"name\"))\n"
            "}\n"
        )}, {("BE007", 9)}, {("BE007", 11)}),
    "go_gin_getquery_ssrf": ({
        "main.go": (
            "package main\n\nimport (\n\t\"net/http\"\n\t\"github.com/gin-gonic/gin\"\n)\n\n"
            "func proxy(c *gin.Context) {\n"
            "\tu, _ := c.GetQuery(\"url\")\n"
            "\thttp.Get(u)\n"  # 10
            "}\n"
        )}, {("BE005", 10)}, set()),
    "go_request_name_and_newrequest": ({
        "main.go": (
            "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n\t\"path/filepath\"\n)\n\n"
            "func h(w http.ResponseWriter, httpReq *http.Request) {\n"
            "\ttarget := httpReq.URL.Query().Get(\"u\")\n"
            "\treq, _ := http.NewRequest(\"GET\", target, nil)\n"  # 11
            "\thttp.DefaultClient.Do(req)\n"
            "\tname := httpReq.FormValue(\"f\")\n"
            "\tos.ReadFile(filepath.Join(\"/srv\", name))\n"  # 14
            "\tos.ReadFile(filepath.Join(\"/srv\", filepath.Base(name)))\n"  # 15
            "}\n"
        )}, {("BE005", 11), ("BE006", 14)}, {("BE006", 15)}),
    "go_echo_gin_context_request": ({
        "main.go": (
            "package main\n\nimport (\n\t\"os/exec\"\n\t\"github.com/labstack/echo/v4\"\n)\n\n"
            "func run(c echo.Context) error {\n"
            "\tq := c.Request().URL.Query().Get(\"cmd\")\n"
            "\texec.Command(\"sh\", \"-c\", q).Run()\n"  # 10
            "\treturn nil\n}\n"
        )}, {("BE002", 10)}, set()),
    "go_gin_file_issubpath_guard": ({
        "main.go": (
            "package main\n\nimport (\n\t\"path/filepath\"\n\t\"github.com/gin-gonic/gin\"\n)\n\n"
            "func serve(c *gin.Context) {\n"
            "\tc.File(filepath.Join(\"/srv\", c.Request.URL.Path))\n"  # 9
            "\tfull := filepath.Join(\"/srv\", c.Request.URL.Path)\n"
            "\tif !gulu.File.IsSubPath(\"/srv\", full) {\n"
            "\t\treturn\n\t}\n"
            "\tc.File(full)\n"  # 14
            "}\n"
        )}, {("BE006", 9)}, {("BE006", 14)}),
    # ---------------------------------------------------------------- PHP
    "php_request_helper_and_psr7": ({
        "app/Http/Controllers/FileController.php": (
            "<?php\nnamespace App\\Http\\Controllers;\n"
            "class FileController extends Controller {\n"
            "  public function show() {\n"
            "    return file_get_contents(storage_path('files/' . request()->input('name')));\n"  # 5
            "  }\n"
            "  public function psr($request) {\n"
            "    $q = $request->getQueryParams();\n"
            "    $ch = curl_init($q['url']);\n"  # 9
            "    curl_exec($ch);\n"
            "  }\n"
            "  public function safe() {\n"
            "    return file_get_contents(storage_path('files/' . basename(request()->input('name'))));\n"  # 13
            "  }\n"
            "}\n"
        )}, {("BE006", 5), ("BE005", 9)}, {("BE006", 13)}),
    "php_realpath_prefix": ({
        "dl.php": (
            "<?php\n$base = realpath(__DIR__ . '/files');\n"
            "$p = realpath($base . '/' . $_GET['f']);\n"
            "if ($p === false || strpos($p, $base . DIRECTORY_SEPARATOR) !== 0) { exit; }\n"
            "readfile($p);\n"  # 5
            "readfile($base . '/' . $_GET['g']);\n"  # 6
        )}, {("BE006", 6)}, {("BE006", 5)}),
    "php_yii_craft_order_by": ({
        "src/controllers/ItemsController.php": (
            "<?php\nnamespace app\\controllers;\n"
            "class ItemsController extends Controller {\n"
            "  public function actionIndex() {\n"
            "    $field = $this->request->getParam('sort');\n"
            "    $q->addOrderBy($field . ' ASC');\n"  # 6
            "    $q->andWhere(['sku' => $this->request->getParam('sku')]);\n"  # 7
            "    $q->where('name = :n', [':n' => $field]);\n"  # 8
            "  }\n"
            "}\n"
        )}, {("BE001", 6)}, {("BE001", 7), ("BE001", 8)}),
    "php_laravel_order_by_column_is_quiet": ({
        "app/Http/Controllers/AssetsController.php": (
            "<?php\nnamespace App\\Http\\Controllers;\n"
            "class AssetsController extends Controller {\n"
            "  public function index(Request $request) {\n"
            "    $sort = $request->input('sort');\n"
            "    return Asset::orderBy('assets.' . $sort, 'asc')->get();\n"  # 6: Laravel quotes the column
            "  }\n"
            "}\n"
        )}, set(), {("BE001", 6)}),
    "php_twig_create_template": ({
        "src/Controller/PageController.php": (
            "<?php\nnamespace App\\Controller;\nuse Symfony\\Component\\HttpFoundation\\Request;\n"
            "class PageController {\n"
            "  public function preview(Request $request) {\n"
            "    return $this->twig->createTemplate($request->request->get('body'))->render([]);\n"  # 6
            "  }\n"
            "  public function show(Request $request) {\n"
            "    return $this->twig->render('page.html.twig', ['body' => $request->request->get('body')]);\n"  # 9
            "  }\n"
            "}\n"
        )}, {("BE007", 6)}, {("BE007", 9)}),
    "php_symfony_request_ssrf": ({
        "src/Controller/HookController.php": (
            "<?php\nnamespace App\\Controller;\nuse Symfony\\Component\\HttpFoundation\\Request;\n"
            "class HookController {\n"
            "  public function ping(Request $req) {\n"
            "    $url = $req->query->get('u');\n"
            "    return $this->client->request('GET', $url);\n"  # 7
            "  }\n"
            "  public function body(Request $req) {\n"
            "    $data = json_decode($req->getContent(), true);\n"
            "    return file_get_contents($data['url']);\n"  # 11
            "  }\n"
            "}\n"
        )}, {("BE005", 7), ("BE005", 11)}, set()),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_framework_taint(tmp_path, name):
    files, must, must_not = CASES[name]
    got = found(tmp_path, files)
    assert must <= got, f"missing {sorted(must - got)}; got {sorted(got)}"
    assert not (must_not & got), f"unexpected {sorted(must_not & got)}"
