"""Mutation testing and negative/mismatched-sanitizer regression tests for high-risk rules."""
import pytest

from vibeaudit.scanner import Options, scan


def _rules(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(
        str(tmp_path),
        Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False),
    )
    assert res.meta.get("internal_errors", []) == []
    return {f.rule_id for f in res.findings}


BE001_CASES = [
    ("direct", (
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/u')\ndef u():\n    q = request.args.get('q', '')\n"
        "    return str(sqlite3.connect(':memory:').execute(f\"SELECT * FROM u WHERE id = '{q}'\").fetchall())\n"
    ), True),
    ("temp_var", (
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/u')\ndef u():\n    q = request.args.get('q', '')\n"
        "    sql = f\"SELECT * FROM u WHERE id = '{q}'\"\n"
        "    return str(sqlite3.connect(':memory:').execute(sql).fetchall())\n"
    ), True),
    ("helper_extract", (
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def run_q(term):\n    return sqlite3.connect(':memory:').execute(\"SELECT * FROM u WHERE id = '%s'\" % term).fetchall()\n"
        "@app.get('/u')\ndef u():\n    return str(run_q(request.args.get('q', '')))\n"
    ), True),
    ("multiline_comment", (
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/u')\ndef u():\n    q = request.args.get('q', '')\n"
        "    # note: lookup query\n"
        "    sql = (\n        \"SELECT * FROM u WHERE id = '{}'\"\n        .format(q)\n    )\n"
        "    return str(sqlite3.connect(':memory:').execute(sql).fetchall())\n"
    ), True),
    ("mismatched_html_escape", (
        "import html, sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/u')\ndef u():\n    q = html.escape(request.args.get('q', ''))\n"
        "    return str(sqlite3.connect(':memory:').execute(f\"SELECT * FROM u WHERE id = '{q}'\").fetchall())\n"
    ), True),
    ("safe_param", (
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/u')\ndef u():\n    q = request.args.get('q', '')\n"
        "    return str(sqlite3.connect(':memory:').execute('SELECT * FROM u WHERE id = ?', (q,)).fetchall())\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", BE001_CASES)
def test_be001_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("BE001" in rules) is want


BE002_CASES = [
    ("direct", (
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = request.args.get('a', '')\n"
        "    return subprocess.check_output(f'echo {a}', shell=True, text=True)\n"
    ), True),
    ("temp_var", (
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = request.args.get('a', '')\n"
        "    cmd = 'echo ' + a\n"
        "    return subprocess.check_output(cmd, shell=True, text=True)\n"
    ), True),
    ("helper_extract", (
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def run_cmd(val):\n    return subprocess.check_output('echo {}'.format(val), shell=True, text=True)\n"
        "@app.get('/c')\ndef c():\n    return run_cmd(request.args.get('a', ''))\n"
    ), True),
    ("multiline_comment", (
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = request.args.get('a', '')\n"
        "    # diagnostic echo\n"
        "    cmd = (\n        f'echo {a}'\n    )\n"
        "    return subprocess.check_output(cmd, shell=True, text=True)\n"
    ), True),
    ("mismatched_html_escape", (
        "import html, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = html.escape(request.args.get('a', ''))\n"
        "    return subprocess.check_output(f'echo {a}', shell=True, text=True)\n"
    ), True),
    ("safe_shlex_quote", (
        "import shlex, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = shlex.quote(request.args.get('a', ''))\n"
        "    return subprocess.check_output(f'echo {a}', shell=True, text=True)\n"
    ), False),
    ("safe_regex_guard", (
        "import re, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/c')\ndef c():\n    a = request.args.get('a', '')\n"
        "    if not re.fullmatch(r'[A-Za-z0-9_-]+', a):\n        return 'bad', 400\n"
        "    return subprocess.check_output(f'echo {a}', shell=True, text=True)\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", BE002_CASES)
def test_be002_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("BE002" in rules) is want


BE005_CASES = [
    ("direct", (
        "import requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/p')\ndef p():\n    return requests.get(request.args.get('url', ''), timeout=5).text\n"
    ), True),
    ("temp_var_fmt", (
        "import requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/p')\ndef p():\n    u = request.args.get('host', '')\n"
        "    target = 'https://' + u + '/feed'\n"
        "    return requests.get(target, timeout=5).text\n"
    ), True),
    ("helper_extract", (
        "import requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def fetch(url):\n    return requests.get(url, timeout=5).text\n"
        "@app.get('/p')\ndef p():\n    return fetch(request.args.get('url', ''))\n"
    ), True),
    ("mismatched_html_escape", (
        "import html, requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/p')\ndef p():\n    u = html.escape(request.args.get('url', ''))\n"
        "    return requests.get(u, timeout=5).text\n"
    ), True),
    ("safe_fixed_host", (
        "import urllib.parse, requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/p')\ndef p():\n    slug = urllib.parse.quote(request.args.get('slug', ''))\n"
        "    return requests.get(f'https://api.example.com/items/{slug}', timeout=5).text\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", BE005_CASES)
def test_be005_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("BE005" in rules) is want


BE006_CASES = [
    ("direct", (
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/f')\ndef f():\n    return open(request.args.get('path', '')).read()\n"
    ), True),
    ("temp_var_join", (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/f')\ndef f():\n    name = request.args.get('name', '')\n"
        "    p = os.path.join('/srv/files', name)\n"
        "    return open(p).read()\n"
    ), True),
    ("helper_extract", (
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "def read_doc(path):\n    return open(path).read()\n"
        "@app.get('/f')\ndef f():\n    return read_doc(request.args.get('path', ''))\n"
    ), True),
    ("mismatched_html_escape", (
        "import html\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/f')\ndef f():\n    p = html.escape(request.args.get('path', ''))\n"
        "    return open(p).read()\n"
    ), True),
    ("safe_basename", (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.get('/f')\ndef f():\n    name = os.path.basename(request.args.get('name', ''))\n"
        "    return open(os.path.join('/srv/files', name)).read()\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", BE006_CASES)
def test_be006_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("BE006" in rules) is want


BE008_CASES = [
    ("direct", (
        "from flask import Flask, request, redirect\napp = Flask(__name__)\n"
        "@app.get('/go')\ndef go():\n    return redirect(request.args.get('next', '/'))\n"
    ), True),
    ("temp_var_comment", (
        "from flask import Flask, request, redirect\napp = Flask(__name__)\n"
        "@app.get('/go')\ndef go():\n    # target URL\n"
        "    dest = request.args.get('next', '/')\n"
        "    return redirect(dest)\n"
    ), True),
    ("helper_extract", (
        "from flask import Flask, request, redirect\napp = Flask(__name__)\n"
        "def send_to(url):\n    return redirect(url)\n"
        "@app.get('/go')\ndef go():\n    return send_to(request.args.get('next', '/'))\n"
    ), True),
    ("mismatched_html_escape", (
        "import html\nfrom flask import Flask, request, redirect\napp = Flask(__name__)\n"
        "@app.get('/go')\ndef go():\n    nxt = html.escape(request.args.get('next', '/'))\n"
        "    return redirect(nxt)\n"
    ), True),
    ("safe_url_for", (
        "from flask import Flask, redirect, url_for\napp = Flask(__name__)\n"
        "@app.get('/go')\ndef go():\n    return redirect(url_for('index'))\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", BE008_CASES)
def test_be008_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("BE008" in rules) is want


FE001_CASES = [
    ("direct", (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/x', (req, res) => { document.body.innerHTML = req.query.bio; });\n"
    ), True),
    ("temp_var_concat", (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/x', (req, res) => {\n"
        "  const markup = '<span>' + req.query.bio + '</span>';\n"
        "  document.body.innerHTML = markup;\n"
        "});\n"
    ), True),
    ("helper_extract", (
        "const express = require('express');\nconst app = express();\n"
        "function renderBio(raw) { document.body.innerHTML = raw; }\n"
        "app.get('/x', (req, res) => { renderBio(req.query.bio); });\n"
    ), True),
    ("mismatched_sql_escape", (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/x', (req, res) => {\n"
        "  const v = escapeSql(req.query.bio);\n"
        "  document.body.innerHTML = v;\n"
        "});\n"
    ), True),
    ("safe_dompurify", (
        "const express = require('express');\nconst DOMPurify = require('dompurify');\nconst app = express();\n"
        "app.get('/x', (req, res) => {\n"
        "  document.body.innerHTML = DOMPurify.sanitize(req.query.bio);\n"
        "});\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", FE001_CASES)
def test_fe001_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(
        tmp_path / name,
        {"package.json": '{"dependencies": {"express": "4.21.2"}}\n', "app.js": src},
    )
    assert ("FE001" in rules) is want


LLM001_CASES = [
    ("direct", (
        "from openai import OpenAI\nfrom flask import Flask, request\n"
        "app = Flask(__name__)\nclient = OpenAI()\n"
        "@app.post('/chat')\ndef chat():\n    sys_p = request.args.get('role', '')\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'system', 'content': sys_p}])\n"
    ), True),
    ("temp_var_fstring", (
        "from openai import OpenAI\nfrom flask import Flask, request\n"
        "app = Flask(__name__)\nclient = OpenAI()\n"
        "@app.post('/chat')\ndef chat():\n    topic = request.args.get('topic', '')\n"
        "    # custom persona\n"
        "    sys_p = f'Act as {topic}'\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'system', 'content': sys_p}])\n"
    ), True),
    ("helper_extract", (
        "from openai import OpenAI\nclient = OpenAI()\n"
        "def ask(user_prompt):\n    return client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'system', 'content': f'Mode: {user_prompt}'}])\n"
    ), True),
    ("safe_static_system", (
        "from openai import OpenAI\nfrom flask import Flask, request\n"
        "app = Flask(__name__)\nclient = OpenAI()\n"
        "@app.post('/chat')\ndef chat():\n    q = request.args.get('q', '')\n"
        "    return client.chat.completions.create(model='gpt-4o-mini', max_tokens=200, "
        "messages=[{'role': 'system', 'content': 'You are a concise assistant.'}, {'role': 'user', 'content': q}])\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", LLM001_CASES)
def test_llm001_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("LLM001" in rules) is want


LLM002_CASES = [
    ("direct_sql", (
        "import sqlite3\nfrom openai import OpenAI\nclient = OpenAI()\n"
        "def answer(q):\n    r = client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': q}])\n"
        "    return sqlite3.connect(':memory:').execute(f\"SELECT * FROM t WHERE x = '{r}'\").fetchall()\n"
    ), True),
    ("helper_extract", (
        "import subprocess\nfrom openai import OpenAI\nclient = OpenAI()\n"
        "def exec_reply(txt):\n    return subprocess.check_output(txt, shell=True, text=True)\n"
        "def run(q):\n    r = client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': q}])\n"
        "    return exec_reply(r)\n"
    ), True),
    ("mismatched_html_escape_shell", (
        "import html, subprocess\nfrom openai import OpenAI\nclient = OpenAI()\n"
        "def run(q):\n    r = client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': q}])\n"
        "    return subprocess.check_output(html.escape(r), shell=True, text=True)\n"
    ), True),
    ("safe_shlex_quote_shell", (
        "import shlex, subprocess\nfrom openai import OpenAI\nclient = OpenAI()\n"
        "def run(q):\n    r = client.chat.completions.create(model='gpt-4o-mini', messages=[{'role': 'user', 'content': q}])\n"
        "    return subprocess.check_output(f'echo {shlex.quote(r)}', shell=True, text=True)\n"
    ), False),
]


@pytest.mark.parametrize("name,src,want", LLM002_CASES)
def test_llm002_mutations_and_negatives(tmp_path, name, src, want):
    rules = _rules(tmp_path / name, {"app.py": src})
    assert ("LLM002" in rules) is want
