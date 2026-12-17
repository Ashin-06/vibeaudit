"""Paired positive (must hit) and negative (must NOT hit) precision tests for Phase 1 rules:
BE002, BE008, DATA001, DATA007, DATA011, DATA012, and CFG013.
"""
from __future__ import annotations

from pathlib import Path

from test_lang_precision_fixes import _scan


def _check(tmp_path: Path, files: dict, rule: str) -> None:
    res = _scan(tmp_path, files)
    want = sorted(
        (n, i)
        for n, t in files.items()
        for i, ln in enumerate(t.split("\n"), 1)
        if "# hit" in ln or "// hit" in ln or "-- hit" in ln
    )
    assert sorted((f.file, f.line) for f in res.findings if f.rule_id == rule) == want


def test_be002_strict_validators_cli_and_settings_vs_real_injection(tmp_path: Path):
    _check(tmp_path, {
        "net_tools.py": """import ipaddress, os, re, subprocess, uuid
from flask import Flask, request
app = Flask(__name__)

@app.get('/ping')
def ping_ip():
    host = str(ipaddress.ip_address(request.args['ip']))
    subprocess.run('ping -c 1 ' + host, shell=True)
    return 'ok'

@app.get('/slug')
def slug_job():
    slug = request.args['slug']
    if not re.fullmatch(r'[a-zA-Z0-9._-]+', slug):
        return 'bad', 400
    os.system('build ' + slug)
    return 'ok'

@app.get('/uid')
def uid_job():
    uid = str(uuid.UUID(request.args['id']))
    os.system('export ' + uid)
    return 'ok'

@app.get('/bad_regex')
def bad_regex():
    cmd = request.args['cmd']
    if not re.fullmatch(r'[a-zA-Z0-9 ;|]+', cmd):
        return 'bad', 400
    os.system('run ' + cmd)  # hit
    return 'ok'
""",
        "cli_tool.py": """import argparse, os
p = argparse.ArgumentParser()
def main(target):
    os.system('make ' + target)
""",
        "settings_runner.py": """import os
def build(settings):
    os.system('make ' + settings.BUILD_TARGET)
""",
        "routes.js": """const express = require('express');
const { exec } = require('child_process');
const net = require('net');
const app = express();

app.get('/safe-ip', (req, res) => {
  const host = req.query.host;
  if (!net.isIP(host)) return res.status(400).end();
  exec('ping -c 1 ' + host);
  res.end('ok');
});

app.get('/safe-regex', (req, res) => {
  const tag = req.query.tag;
  if (!/^[a-zA-Z0-9._-]+$/.test(tag)) return res.status(400).end();
  exec('git show ' + tag);
  res.end('ok');
});

app.get('/unsafe-regex', (req, res) => {
  const cmd = req.query.cmd;
  if (!/^[a-zA-Z0-9;]+$/.test(cmd)) return res.status(400).end();
  exec('git show ' + cmd);  // hit
  res.end('ok');
});
""",
        "cli.js": """const { Command } = require('commander');
const { execSync } = require('child_process');
function runTarget(target) {
  execSync('npm run ' + target);
}
""",
        "PingController.php": """<?php
class PingController {
    public function safeIp() {
        $ip = $_GET['ip'];
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
        shell_exec('ping -c 1 ' . $ip);
    }
    public function safeOctets() {
        $target = $_REQUEST['ip'];
        $substitutions = explode('.', $target);
        if (is_numeric($substitutions[0]) && is_numeric($substitutions[1]) && is_numeric($substitutions[2]) && is_numeric($substitutions[3])) {
            shell_exec('ping -c 1 ' . $target);
        }
    }
    public function unsafeRegex() {
        $host = $_GET['host'];
        if (!preg_match('/^[a-z; ]+$/', $host)) { return; }
        shell_exec('ping -c 1 ' . $host);  // hit
    }
}
""",
    }, "BE002")


def test_be008_same_origin_and_router_redirects_vs_open_redirect(tmp_path: Path):
    _check(tmp_path, {
        "app.py": """from urllib.parse import urljoin
from flask import Flask, request, redirect, url_for
app = Flask(__name__)

@app.get('/a')
def a():
    target = url_for('home')
    return redirect(target)

@app.get('/b')
def b():
    return redirect(url_for('home') + '?tab=' + request.args.get('tab', '1'))

@app.get('/c')
def c():
    return redirect(request.host_url + 'dashboard')

@app.get('/d')
def d():
    return redirect(urljoin(request.host_url, '/profile'))

@app.get('/e')
def e():
    return redirect(f'/{request.args["next"]}')  # hit: f"/{next}" with //evil.com
""",
        "next_redirect.ts": """import { NextRequest, NextResponse } from 'next/server';
export function GET(req: NextRequest) {
  const ok = req.nextUrl.origin + '/dashboard';
  if (req.nextUrl.searchParams.get('ok')) {
    return NextResponse.redirect(ok);
  }
  const next = req.nextUrl.searchParams.get('next') || '/';
  return NextResponse.redirect(next);  // hit
}
""",
        "RedirectController.php": """<?php
class RedirectController {
    public function ok(Request $request) {
        return redirect($request->getSchemeAndHttpHost() . '/home');
    }
    public function bad(Request $request) {
        return redirect($request->input('to'));  // hit
    }
}
""",
    }, "BE008")


def test_data007_guarded_and_platform_env_vs_required_missing_env(tmp_path: Path):
    _check(tmp_path, {
        ".env.example": "DATABASE_URL=\n",
        "config.py": """import os

try:
    OPTIONAL_DSN = os.environ['OPTIONAL_DSN']
except KeyError:
    OPTIONAL_DSN = None

if os.getenv('SMTP_HOST'):
    SMTP_PORT = os.environ['SMTP_PORT']

LOG_LEVEL = os.environ['LOG_LEVEL']
REQUIRED_API_KEY = os.environ['REQUIRED_API_KEY']  # hit
""",
        "config.ts": """if (process.env.REDIS_URL) {
  const pwd = process.env.REDIS_PASSWORD;
}
const strict = Boolean(process.env.ENABLE_BETA);
const key = process.env.STRIPE_SECRET_KEY;  // hit
""",
        "scripts/dev_helper.py": """import os
print(os.environ['DEV_SCRATCH'])
""",
    }, "DATA007")


def test_data011_and_data012_dialects_tx_and_alter_constraints(tmp_path: Path):
    _check(tmp_path, {
        "db/migrations/001_pg.sql": """CREATE TABLE users (id bigserial PRIMARY KEY);
CREATE TABLE items (id bigserial PRIMARY KEY, user_id bigint REFERENCES users(id));
ALTER TABLE items ADD CONSTRAINT items_user_uniq UNIQUE (user_id);
""",
        "db/migrations/002_tx.sql": """BEGIN;
CREATE INDEX items_name_idx ON items (name);
COMMIT;
""",
        "db/migrations/003_no_tx.sql": """CREATE INDEX items_kind_idx ON items (kind);  -- hit
""",
        "db/sqlite/001_init.sql": """CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id));
CREATE INDEX logs_user_idx ON logs (user_id);
""",
    }, "DATA011")
    res = _scan(tmp_path, {
        "db/migrations/001_pg.sql": """CREATE TABLE users (id bigserial PRIMARY KEY);
CREATE TABLE items (
  id bigserial PRIMARY KEY,
  user_id bigint REFERENCES users(id)
);
ALTER TABLE items ADD CONSTRAINT items_user_uniq UNIQUE (user_id);
CREATE TABLE orders (
  id bigserial PRIMARY KEY,
  customer_id bigint REFERENCES users(id)
);
""",
        "db/sqlite/001_init.sql": """CREATE TABLE logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id)
);
""",
    })
    data012 = [(f.file, f.line) for f in res.findings if f.rule_id == "DATA012"]
    assert data012 == [("db/migrations/001_pg.sql", 9)]


def test_data001_small_loops_and_seeds_vs_real_n_plus_one(tmp_path: Path):
    _check(tmp_path, {
        "seeds/populate.py": """def seed(users, cursor):
    for u in users:
        cursor.execute('INSERT INTO users VALUES (?)', (u,))
""",
        "service.py": """ROLES = ('admin', 'user')
def load(cursor, user_ids):
    for r in ROLES:
        cursor.execute('SELECT * FROM roles WHERE name = ?', (r,))
    for uid in user_ids:
        cursor.execute('SELECT * FROM orders WHERE user_id = ?', (uid,))  # hit
""",
        "worker.ts": """async function run(ids: string[], prisma: any) {
  for (const x of ['a', 'b']) {
    await prisma.role.findUnique({ where: { name: x } });
  }
  for (const id of ids) {
    await prisma.order.findMany({ where: { userId: id } });  // hit
  }
}
""",
    }, "DATA001")


def test_cfg013_helm_multiline_and_with_blocks_vs_missing_limits(tmp_path: Path):
    _check(tmp_path, {
        "charts/app/templates/deploy-multiline.yaml": """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: web
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
""",
        "charts/app/templates/deploy-with.yaml": """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: web
          {{- with .Values.resources }}
          resources:
            {{- toYaml . | nindent 12 }}
          {{- end }}
""",
        "k8s/bare.yaml": """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:  # hit
        - name: web
          image: nginx:1.25.0
""",
    }, "CFG013")
