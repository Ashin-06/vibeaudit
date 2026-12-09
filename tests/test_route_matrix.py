"""The route authorization matrix: segment-boundary public paths, the four control states, owner-check evidence,
and guards that come from routers, middleware, decorators, `Depends` and imported helpers."""
import json

from vibeaudit import cli
from vibeaudit.routematrix import canonical, covers, guard_kinds, owner_evidence, public_path


def matrix(tmp_path, capsys, files, *extra):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    assert cli.main(["routes", str(tmp_path), "--format", "json", *extra]) == 0
    return {(tuple(r["methods"]), r["path"]): r for r in json.loads(capsys.readouterr().out)}


def test_public_paths_match_whole_segments():
    assert canonical("//api//users/<int:id>/") == "/api/users/{}" and canonical("/a/./b/../c") == "/a/c"
    assert covers("/public", "/public") and covers("/public/", "/public/x") and covers("/PUBLIC", "/public/x")
    assert not covers("/public", "/public-admin") and not covers("/public", "/publicity")
    assert covers("/files/{id}", "/files/:fid/raw") and not covers("/files/{id}/raw", "/files/1")
    assert covers("/docs/*", "/docs/a") and covers("/docs/**", "/docs") and not covers("", "/x")
    assert public_path("/login") and public_path("/api/auth/callback") and public_path("/webhooks/stripe")
    assert not public_path("/public-admin") and not public_path("/auth/admin-users") and not public_path("/reports")


def test_configured_public_path_does_not_cover_a_longer_segment(tmp_path, capsys):
    app = ('from flask import Flask\napp = Flask(__name__)\n\n@app.route("/public", methods=["POST"])\n'
           'def pub():\n    db.session.delete(u)\n\n@app.route("/public-admin", methods=["POST"])\ndef adm():\n    db.session.delete(u)\n')
    (tmp_path / ".vibeaudit.toml").write_text('public_paths = ["/public"]\n')
    rows = matrix(tmp_path, capsys, {"app.py": app})
    assert rows[(("POST",), "/public")]["public"] and rows[(("POST",), "/public")]["auth"] == "n/a"
    admin = rows[(("POST",), "/public-admin")]
    assert not admin["public"] and admin["auth"] == "missing"
    assert any("writes data" in a for a in admin["anomalies"])


def test_unrecognised_guard_is_unknown_not_missing(tmp_path, capsys):
    app = ('from flask import Flask\napp = Flask(__name__)\n\n@app.route("/docs/<doc_id>", methods=["POST"])\n'
           '@team_guard\ndef edit(doc_id):\n    db.update(doc_id, 1)\n')
    row = matrix(tmp_path, capsys, {"app.py": app})[(("POST",), "/docs/<doc_id>")]
    assert row["auth"] == "unknown" and "team_guard" in row["controls"]["auth"]["via"]
    assert row["owner_check"] == "unknown" and row["anomalies"] == []  # no "no auth guard" claim
    assert guard_kinds("ensureMember") == {"owner_check"} and guard_kinds("rateLimitByIp") == {"rate_limit"}
    assert guard_kinds("requireThing") == {"auth", "owner_check"} and guard_kinds("render") == set()


def test_imported_guard_resolves_through_its_body(tmp_path, capsys):
    guards = ('def team_guard(fn):\n    def inner(*a, **k):\n        if not get_current_user():\n'
              '            abort(401)\n        return fn(*a, **k)\n    return inner\n\n'
              'def assert_doc_owner(doc, user):\n    if doc.owner_id != user.id:\n        abort(403)\n')
    app = ('from flask import Flask\nfrom guards import team_guard, assert_doc_owner\napp = Flask(__name__)\n\n'
           '@app.route("/docs/<doc_id>", methods=["DELETE"])\n@team_guard\ndef drop(doc_id):\n'
           '    doc = Doc.get(doc_id)\n    assert_doc_owner(doc, g.me)\n    db.delete(doc)\n')
    row = matrix(tmp_path, capsys, {"guards.py": guards, "app.py": app})[(("DELETE",), "/docs/<doc_id>")]
    assert row["auth"] == "present" and row["controls"]["auth"]["via"].startswith("helper team_guard (guards.py)")
    owner = row["controls"]["owner_check"]
    assert row["owner_check"] == "present" and owner["via"].startswith("helper assert_doc_owner")
    assert owner["evidence"]["field"] == "owner_id" and owner["evidence"]["identity"] == "user.id"
    assert owner["evidence"]["restricts"] is True


def test_owner_evidence_scoped_query_and_a_comparison_that_restricts_nothing(tmp_path, capsys):
    app = ('from fastapi import FastAPI, Depends\napp = FastAPI()\n\n'
           '@app.get("/notes/{note_id}")\ndef read(note_id: int, user=Depends(get_current_user)):\n'
           '    return db.query(N).filter(N.id == note_id, N.owner_id == user.id).first()\n\n'
           '@app.delete("/notes/{note_id}")\ndef drop(note_id: int, user=Depends(get_current_user)):\n'
           '    n = db.get(note_id)\n    mine = n.owner_id == user.id\n    log(mine)\n    db.delete(n)\n')
    rows = matrix(tmp_path, capsys, {"app.py": app})
    read = rows[(("GET",), "/notes/{note_id}")]
    ev = read["controls"]["owner_check"]["evidence"]
    assert read["owner_check"] == "present" and read["controls"]["auth"]["via"] == "dependency"
    assert (ev["identity"], ev["resource"], ev["field"], ev["restricts"]) == ("user.id", "note_id", "owner_id", True)
    drop = rows[(("DELETE",), "/notes/{note_id}")]
    assert drop["owner_check"] == "conflicting" and drop["controls"]["owner_check"]["evidence"]["restricts"] is False
    assert any(a.startswith("conflicting owner check") for a in drop["anomalies"])
    assert owner_evidence("if (doc.userId !== req.user.id) return res.status(403).end()", ["id"])["restricts"] is True
    assert owner_evidence("x = 1", []) is None


def test_conflicting_auth_and_validation(tmp_path, capsys):
    app = ('from fastapi import FastAPI, Depends\napp = FastAPI()\n\n'
           '@app.post("/items")\n@Public()\ndef create(item: Item, user=Depends(get_current_user)):\n    db.add(item)\n')
    js = ("const express = require('express');\nconst app = express();\n"
          "app.post('/api/posts', requireAuth, async (req, res) => {\n  schema.parse(req.body);\n"
          "  await db.post.create({ data: { title: req.body.title } });\n  res.json({});\n});\n")
    rows = matrix(tmp_path, capsys, {"app.py": app, "server.js": js})
    assert rows[(("POST",), "/items")]["auth"] == "conflicting"
    post = rows[(("POST",), "/api/posts")]
    assert post["auth"] == "present" and post["controls"]["auth"]["via"] == "middleware"
    assert post["validation"] == "conflicting" and "req.body.t" in post["controls"]["validation"]["evidence"]


def test_express_nested_router_inherits_mounted_auth(tmp_path, capsys):
    files = {
        "server.js": ("const express = require('express');\nconst app = express();\nconst api = require('./api');\n"
                      "app.use('/api', requireAuth, api);\napp.listen(3000);\n"),
        "api.js": ("const express = require('express');\nconst router = express.Router();\nconst users = require('./users');\n"
                   "router.use('/users', users);\nmodule.exports = router;\n"),
        "users.js": ("const express = require('express');\nconst router = express.Router();\n"
                     "router.delete('/:id', async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); });\n"
                     "module.exports = router;\n"),
    }
    rows = matrix(tmp_path, capsys, files)
    row = rows[(("DELETE",), "/api/users/:id")]
    assert row["auth"] == "present" and row["controls"]["auth"]["via"].startswith("inherited")
    assert row["owner_check"] == "missing"


def test_fastapi_router_dependencies_and_flask_before_request(tmp_path, capsys):
    fast = ('from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix="/orgs", dependencies=[Depends(verify_token)])\n\n'
            '@router.post("/{org_id}/invite")\ndef invite(org_id: str):\n    db.add(org_id)\n')
    flask = ('from flask import Blueprint\nbp = Blueprint("admin", __name__)\n\n@bp.before_request\ndef guard():\n'
             '    if not session.get("user"):\n        abort(401)\n\n@bp.route("/stats")\ndef stats():\n    return "ok"\n')
    rows = matrix(tmp_path, capsys, {"orgs.py": fast, "admin.py": flask})
    assert next(r for (m, p), r in rows.items() if p.endswith("/{org_id}/invite"))["auth"] == "present"
    assert rows[(("GET",), "/stats")]["auth"] == "present"


def test_nextjs_middleware_matcher_inheritance(tmp_path, capsys):
    files = {
        "middleware.ts": ("import { withAuth } from 'next-auth/middleware';\nexport default withAuth({});\n"
                          "export const config = { matcher: ['/dashboard/:path*', '/api/projects/:path*'] };\n"),
        "app/api/projects/[id]/route.ts": ("export async function DELETE(req: Request, { params }) {\n"
                                           "  await prisma.project.delete({ where: { id: params.id } });\n  return Response.json({});\n}\n"),
        "app/api/billing/route.ts": "export async function POST(req: Request) {\n  await prisma.invoice.create({ data: {} });\n  return Response.json({});\n}\n",
    }
    rows = matrix(tmp_path, capsys, files)
    proj = next(r for (m, p), r in rows.items() if p.startswith("/api/projects"))
    assert proj["auth"] == "present" and proj["controls"]["auth"]["via"] == "Next.js middleware"
    assert rows[(("POST",), "/api/billing")]["auth"] == "missing"


def test_text_and_markdown_show_states_and_evidence(tmp_path, capsys):
    (tmp_path / "app.py").write_text('from flask import Flask\napp = Flask(__name__)\n\n@app.route("/x/<i>", methods=["POST"])\n'
                                     '@rate_guard\ndef x(i):\n    db.add(i)\n')
    assert cli.main(["routes", str(tmp_path), "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert "| missing |" in out and "unknown (custom helper rate_guard" in out
