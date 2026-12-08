import json
import shutil
import subprocess
import sys

import pytest

from vibeaudit import impact

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

BASE = '''from flask import Flask, request
from flask_login import login_required, current_user
from flask_limiter import Limiter

app = Flask(__name__)
limiter = Limiter(app)


@app.route("/notes/<int:nid>", methods=["DELETE"])
@login_required
def delete_note(nid):
    note = Note.query.filter_by(id=nid, owner_id=current_user.id).first_or_404()
    db.session.delete(note)
    db.session.commit()
    return "", 204


@app.route("/login", methods=["POST"])
@limiter.limit("5/minute")
def login():
    return check(request.form)


def helper(x):
    return x + 1
'''

HEAD = '''from flask import Flask, request
import requests

app = Flask(__name__)


@app.route("/notes/<int:nid>", methods=["DELETE"])
def delete_note(nid):
    note = Note.query.filter_by(id=nid).first_or_404()
    db.session.delete(note)
    db.session.commit()
    return "", 204


@app.route("/login", methods=["POST"])
def login():
    return check(request.form)


def helper(x):
    return requests.post("https://example.com/hook", json={"x": x})
'''


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, check=True, capture_output=True)


def _repo(tmp_path, base, head, name="app.py"):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / name).write_text(base, encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    (tmp_path / name).write_text(head, encoding="utf-8")
    return tmp_path


def test_removed_controls_name_the_function_and_the_prior_line(tmp_path):
    rep = impact.build(str(_repo(tmp_path, BASE, HEAD)), "main")
    lost = {(c["function"], c["category"]) for c in rep["controls_weakened"]}
    assert ("delete_note", "authentication") in lost
    assert ("delete_note", "owner or tenant filter") in lost
    assert ("login", "rate limit") in lost
    auth = next(c for c in rep["controls_weakened"] if c["function"] == "delete_note" and c["category"] == "authentication")
    assert auth["code"] == "@login_required" and auth["line"] == 10
    assert [r["path"] for r in rep["routes_weakened"]] == ["/notes/<int:nid>"]
    assert ("helper", "network call") in {(c["function"], c["category"]) for c in rep["new_capabilities"]}
    md = impact.to_markdown(rep)
    assert "### Security controls weakened" in md and "`delete_note` in app.py" in md
    assert impact.weakened(rep) >= 3


def test_moved_control_is_not_reported(tmp_path):
    # the same check moved into another function of a changed file: nothing was lost
    base = "def a(request):\n    verify_token(request)\n    return 1\n\n\ndef b():\n    return 2\n"
    head = "def a(request):\n    return 1\n\n\ndef b(request):\n    verify_token(request)\n    return 2\n"
    rep = impact.build(str(_repo(tmp_path, base, head)), "main")
    assert rep["controls_weakened"] == []


def test_unchanged_tree_reports_nothing(tmp_path):
    rep = impact.build(str(_repo(tmp_path, BASE, BASE)), "main")
    assert rep["controls_weakened"] == rep["new_capabilities"] == rep["new_findings"] == rep["resolved_findings"] == rep["new_attack_paths"] == []


def test_js_route_scope_and_cli_json(tmp_path):
    base = ("const app = require('express')();\n"
            "app.post('/admin/users', requireAuth, requireRole('admin'), async (req, res) => {\n"
            "  res.json(await db.user.create({ data: req.body }));\n});\n")
    head = ("const app = require('express')();\n"
            "app.post('/admin/users', async (req, res) => {\n"
            "  res.json(await db.user.create({ data: req.body }));\n});\n")
    root = _repo(tmp_path, base, head, "server.js")
    out = subprocess.run([sys.executable, "-m", "vibeaudit", "impact", str(root), "--base", "main", "--format", "json",
                          "--fail-on-weakened"], capture_output=True, text=True)
    assert out.returncode == 1, out.stderr
    rep = json.loads(out.stdout)
    funcs = {(c["function"], c["category"]) for c in rep["controls_weakened"]}
    assert ("POST /admin/users", "authentication") in funcs
    assert ("POST /admin/users", "authorization") in funcs


def test_bad_revision_is_an_error(tmp_path):
    root = _repo(tmp_path, BASE, BASE)
    out = subprocess.run([sys.executable, "-m", "vibeaudit", "impact", str(root), "--base", "--output=x"],
                         capture_output=True, text=True)
    assert out.returncode == 2
