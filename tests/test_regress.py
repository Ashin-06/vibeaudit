"""`vibeaudit regress` / MCP `regression_test`: findings become runnable security regression tests."""
import shutil
import subprocess
import sys

import pytest

from vibeaudit import mcp_server, regress
from vibeaudit.cli import main
from vibeaudit.scanner import Options, scan

FLASK_APP = '''import sqlite3
import urllib.request
from functools import wraps

from flask import Flask, abort, g, request, jsonify

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("create table notes (id integer primary key, owner text, body text)")
db.execute("insert into notes values (1, 'bob', 'secret')")


def login_required(fn):
    @wraps(fn)
    def inner(*a, **kw):
        g.user = request.headers.get("X-User")
        if not g.user:
            abort(401)
        return fn(*a, **kw)
    return inner


@app.route("/notes/<int:note_id>", methods=["PUT"])
@login_required
def update_note(note_id):
{owner_check}    db.execute("update notes set body = 'x' where id = ?", (note_id,))
    db.commit()
    return "ok"


@app.route("/search")
def search():
    q = request.args.get("q", "")
{search}    return jsonify(rows=[r[0] for r in rows])


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
{ssrf_check}    return urllib.request.urlopen(url, timeout=2).read()
'''
VULN = {"owner_check": "", "ssrf_check": "",
        "search": "    rows = db.execute(f\"select body from notes where body like '%{q}%'\").fetchall()\n"}
FIXED = {"owner_check": "    row = db.execute(\"select owner from notes where id = ?\", (note_id,)).fetchone()\n"
                        "    if not row or row[0] != g.user:\n        abort(404)\n",
         "ssrf_check": "    if not url.startswith(\"https://api.example.com/\"):\n        abort(400)\n",
         "search": "    rows = db.execute(\"select body from notes where body like ?\", (f\"%{q}%\",)).fetchall()\n"}
SKIP = '    pytest.skip("INCOMPLETE: implement login_as() so the request is made by a signed-in user")'
LOGIN = '    client.environ_base["HTTP_X_USER"] = "alice"'


def _scan(path):
    return scan(str(path), Options(offline=True, external="none", include_preview=True, min_severity="info"))


def _run(tests):
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tests)],
                          capture_output=True, text=True, timeout=120)


def test_flask_regression_tests_fail_while_vulnerable_and_pass_once_fixed(tmp_path):
    pytest.importorskip("flask")
    app = tmp_path / "app.py"
    app.write_text(FLASK_APP.format(**VULN), encoding="utf-8")
    assert main(["regress", str(tmp_path), "--rule", "AUTH003,BE001,BE005", "--out", str(tmp_path / "tests")]) == 0
    test_file = tmp_path / "tests" / regress.PY_FILE
    text = test_file.read_text(encoding="utf-8")
    fps = {f.rule_id: f.fingerprint for f in _scan(tmp_path).findings}
    assert all(fps[r] in text for r in ("AUTH003", "BE001", "BE005")) and "TODO" in text
    # untouched, the IDOR test cannot pass: it is skipped as INCOMPLETE, the other two fail on the vulnerable app
    out = _run(test_file)
    assert "2 failed" in out.stdout and "1 skipped" in out.stdout, out.stdout + out.stderr
    # the user fills the marked TODOs: alice is signed in, note 1 belongs to bob
    assert SKIP in text and "OTHER_USER_RECORD_ID = None" in text
    test_file.write_text(text.replace(SKIP, LOGIN).replace("OTHER_USER_RECORD_ID = None", 'OTHER_USER_RECORD_ID = "1"'))

    out = _run(test_file)
    assert out.returncode != 0 and "3 failed" in out.stdout, out.stdout + out.stderr

    app.write_text(FLASK_APP.format(**FIXED), encoding="utf-8")
    out = _run(test_file)
    assert out.returncode == 0 and "3 passed" in out.stdout, out.stdout + out.stderr


def test_fastapi_and_express_targets(tmp_path):
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI\nimport subprocess\napp = FastAPI()\n\n"
        "@app.get('/ping')\ndef ping(host: str):\n    return subprocess.run('ping ' + host, shell=True)\n")
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4.18.0"}}')
    (tmp_path / "server.js").write_text(
        "const express = require('express');\nconst app = express();\n"
        "app.get('/search', (req, res) => {\n"
        "  db.query(\"SELECT * FROM t WHERE name = '\" + req.query.name + \"'\", (e, r) => res.json(r));\n});\n"
        "app.listen(3000);\n")
    res = _scan(tmp_path)
    files = regress.build(str(tmp_path), res.findings, res.routes)
    py, js = files[regress.PY_FILE], files[regress.JS_FILE]
    compile(py, regress.PY_FILE, "exec")
    assert "_client('fastapi', 'api', 'app')" in py and "QUERY = {k: PAYLOAD for k in ['host']}" in py
    assert 'import { test } from "node:test"' in js and "test(\"vibeaudit BE001" in js and '["name"]' in js
    node = shutil.which("node")
    if node:
        (tmp_path / regress.JS_FILE).write_text(js)
        assert subprocess.run([node, "--check", str(tmp_path / regress.JS_FILE)], capture_output=True).returncode == 0


def test_mcp_regression_test_tool(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text(FLASK_APP.format(**VULN), encoding="utf-8")
    fp = next(f.fingerprint for f in _scan(tmp_path).findings if f.rule_id == "BE001")
    out = mcp_server.tool_regression_test({"path": str(tmp_path), "fingerprint": fp})
    assert out["file"] == "tests/" + regress.PY_FILE and fp in out["test"] and "def test_be001_" in out["test"]
    with pytest.raises(mcp_server.ToolError):
        mcp_server.tool_regression_test({"path": str(tmp_path), "fingerprint": "0" * 32})


def test_app_is_the_one_serving_the_finding_never_a_guess(tmp_path):
    for svc in ("billing", "admin"):
        (tmp_path / svc).mkdir()
        (tmp_path / svc / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
    (tmp_path / "admin" / "views.py").write_text("x = 1\n", encoding="utf-8")
    assert regress._py_app(tmp_path, {"file": "admin/views.py"}, "flask") == ("admin.app", "app")
    (tmp_path / "shared.py").write_text("y = 1\n", encoding="utf-8")
    assert regress._py_app(tmp_path, {"file": "shared.py"}, "flask") == ("", "")  # two equally close: INCOMPLETE
