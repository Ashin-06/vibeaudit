"""The per-route authorization model (AUTH030, AUTH031, AUTH032) and flow traces on data-flow findings.

vuln_authzmodel marks each flaw with `expect:` across FastAPI, Flask, Django, Express, Next.js route handlers and Go
(Gin + GORM); fixed_authzmodel is the same app with each one fixed."""
import json
import sys
from pathlib import Path

import pytest

from helpers import expected, materialize
from vibeaudit import routematrix
from vibeaudit.files import Project
from vibeaudit.model import flow_trace
from vibeaudit.report import render_html, render_json, render_sarif
from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan
from vibeaudit.tracing import backward_slice

NEW = ("AUTH030", "AUTH031", "AUTH032")


def _scan(root):
    res = scan(str(root), Options(offline=True, external="none", min_severity="info", cache=False))
    assert res.meta.get("internal_errors", []) == []
    return res


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("authz")
    return _scan(materialize("vuln_authzmodel", tmp)), _scan(materialize("fixed_authzmodel", tmp))


def test_rules_are_experimental_and_mapped():
    from vibeaudit.compliance import mapping

    for r in NEW:
        assert RULES[r].preview and RULES[r].maturity == "experimental", r
        assert {"dpdp", "cert-in", "rbi", "sebi-cscrf"} <= set(mapping()["rules"][r]), r


@pytest.mark.parametrize("rule", NEW)
def test_vulnerable_fixture(rule, results):
    want = {e for e in expected("vuln_authzmodel") if e[2] == rule}
    got = {(f.file, f.line, f.rule_id) for f in results[0].findings if f.rule_id == rule}
    assert want and got == want


def test_each_framework_is_covered():
    frameworks = {e[0].split("/")[0] for e in expected("vuln_authzmodel") if e[2] in NEW}
    assert frameworks == {"django_app", "express_app", "fastapi_app", "flask_app", "go_app", "next_app"}


def test_fixed_fixture_is_quiet(results):
    assert [f for f in results[1].findings if f.rule_id in NEW] == []


def test_findings_carry_evidence_lines(results):
    for f in results[0].findings:
        if f.rule_id in NEW:
            assert f.evidence["authorization"] == f.rule_id and len(f.evidence["lines"]) >= 2


def test_route_matrix_has_the_model(tmp_path):
    root = materialize("vuln_authzmodel", tmp_path)
    res = _scan(root)
    rows = {(d["file"], d["line"]): d for d in routematrix.build(res.routes, Project(root))}
    share = rows[("next_app/app/api/invoices/[id]/share/route.ts", 5)]["authz"]
    assert [(x["model"], x["op"]) for x in share["resources"]] == [("invoice", "read"), ("payment", "write")]
    assert share["owner_checks"] and share["resources"][0]["checked_line"] == 9
    assert rows[("express_app/server.js", 27)]["authz"]["roles"]


def test_sibling_without_scope_needs_a_scoped_sibling(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n\n\n@app.route('/a/<int:a_id>')\ndef show(a_id):\n"
        "    return Article.query.get_or_404(a_id)\n")
    assert [f for f in _scan(tmp_path).findings if f.rule_id in NEW] == []


# ------------------------------------------------------------------------------------------------ flow traces
APP = """from flask import Flask, request
import sqlite3
app = Flask(__name__)


def run(q):
    conn = sqlite3.connect("x")
    return conn.execute(q)


@app.route("/s")
def s():
    name = request.args.get("name")
    cleaned = name.strip()
    q = "SELECT * FROM t WHERE n = '" + cleaned + "'"
    return run(q)
"""


def test_python_trace_json_sarif_html(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    res = _scan(tmp_path)
    f = next(f for f in res.findings if f.rule_id == "BE001")
    trace = f.to_dict()["trace"]
    assert [(t["kind"], t["line"]) for t in trace] == [("source", 13), ("step", 14), ("step", 15), ("step", 16), ("sink", 8)]
    out = json.loads(render_json(res))
    assert any(x.get("trace") == trace for x in out["findings"])
    flows = [r["codeFlows"] for r in json.loads(render_sarif(res))["runs"][0]["results"] if r.get("codeFlows")]
    locs = flows[0][0]["threadFlows"][0]["locations"]
    assert [loc["location"]["physicalLocation"]["region"]["startLine"] for loc in locs] == [13, 14, 15, 16, 8]
    assert locs[0]["kinds"] == ["source"] and locs[-1]["kinds"] == ["sink"]
    assert '<ol class="trace">' in render_html(res)


def test_regex_engines_get_a_trace(tmp_path):
    (tmp_path / "main.go").write_text(
        'package main\n\nimport (\n\t"database/sql"\n\t"fmt"\n\t"net/http"\n)\n\n'
        "func handler(db *sql.DB) http.HandlerFunc {\n\treturn func(w http.ResponseWriter, r *http.Request) {\n"
        '\t\tname := r.URL.Query().Get("name")\n\t\tclean := name\n'
        "\t\tq := fmt.Sprintf(\"SELECT * FROM t WHERE n = '%s'\", clean)\n\t\tdb.Query(q)\n\t}\n}\n")
    (tmp_path / "a.php").write_text("<?php\n$id = $_GET['id'];\n$q = \"SELECT * FROM t WHERE id = \" . $id;\n"
                                    "mysqli_query($conn, $q);\n")
    res = _scan(tmp_path)
    got = {f.file: [(t["kind"], t["line"]) for t in flow_trace(f.evidence)] for f in res.findings if f.rule_id == "BE001"}
    assert got["main.go"] == [("source", 11), ("step", 12), ("step", 13), ("sink", 14)]
    assert got["a.php"] == [("source", 2), ("step", 3), ("sink", 4)]


def test_backward_slice_stops_at_the_function():
    lines = ["x = request.args['x']", "def f(a):", "    b = a + 1", "    run(b)"]
    assert backward_slice(lines, 4) == ([(2, "parameter a"), (3, "assigned to b")], None)


def test_benchmark_trace_hit():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import bench_report

    g = {"file": "a.py", "lines": [10, 10], "rules": ["BE001"]}
    sink_only = {"rule": "BE001", "file": "a.py", "line": 40, "trace": []}
    on_trace = dict(sink_only, trace=[("a.py", 11), ("a.py", 40)])
    assert not bench_report.trace_hit([sink_only], g)
    assert bench_report.trace_hit([on_trace], g)
    assert not bench_report.trace_hit([dict(on_trace, rule="BE002")], g)


def test_near_misses_from_real_code_stay_quiet(tmp_path):
    """Shapes from the clean corpus and tuning repositories: a role dependency named for the role, the user model, a
    read by slug, a record checked by a method that takes the caller, a query filtered through an access helper."""
    (tmp_path / "api.py").write_text(
        "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n"
        "@router.get('/items/{item_id}')\ndef read_item(item_id: int, session=None, user=Depends(get_current_user)):\n"
        "    return session.query(Item).filter(Item.id == item_id, Item.owner_id == user.id).first()\n\n\n"
        "@router.delete('/users/{user_id}', dependencies=[Depends(get_current_active_superuser)])\n"
        "def delete_user(user_id: int, session=None):\n"
        "    session.query(Item).filter(Item.owner_id == user_id).delete()\n"
        "    session.delete(session.get(User, user_id))\n")
    (tmp_path / "views.py").write_text(
        "def show_list(request, name):\n    return get_object_or_404(Item, slug__iexact=name)\n\n\n"
        "def post_html(request):\n    post = Item.objects.get(id=request.GET['post_id'])\n"
        "    post.assert_is_visible_to(request.user)\n    return post.html\n\n\n"
        "def notify(request):\n    return Item.objects.filter_access(request.user).get(pk=request.GET['c'])\n")
    assert [(f.file, f.line, f.rule_id) for f in _scan(tmp_path).findings if f.rule_id in NEW] == []


def test_named_guards_count_as_auth_in_the_route_model(tmp_path):
    (tmp_path / "api.py").write_text(
        "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n\n"
        "@router.post('/a')\ndef a(member=Depends(require_member)):\n    return 1\n\n\n"
        "@router.post('/b')\ndef b(x=Depends(validate_payload)):\n    return 1\n")
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^4"}}')
    (tmp_path / "server.js").write_text(
        "const express = require('express');\nconst app = express();\n"
        "app.post('/c', [validatedRequest, flexUserRoleValid], (req, res) => res.end());\n"
        "app.post('/d', requireWorkspace, (req, res) => res.end());\n"
        "app.post('/e', express.json(), (req, res) => res.end());\napp.listen(3000);\n")
    got = {r.path: r.has_auth for r in _scan(tmp_path).routes}
    assert got == {"/a": True, "/b": False, "/c": True, "/d": True, "/e": False}
