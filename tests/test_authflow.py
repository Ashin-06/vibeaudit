"""Authorization-flow rules AUTH027, AUTH028, AUTH029, MCP007: the vuln_authflow fixture marks each flaw with `expect:`,
fixed_authflow is the same app with each one fixed, plus near-misses."""
import pytest

from helpers import actual, expected, materialize
from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan

NEW = ("AUTH027", "AUTH028", "AUTH029", "MCP007")


def _scan(root):
    res = scan(str(root), Options(offline=True, external="none", min_severity="info", cache=False))
    assert res.meta.get("internal_errors", []) == []
    return res


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("authflow")
    return actual(_scan(materialize("vuln_authflow", tmp))), actual(_scan(materialize("fixed_authflow", tmp)))


def found(tmp_path, files, rules=NEW):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return sorted((f.file, f.line, f.rule_id) for f in _scan(tmp_path).findings if f.rule_id in rules)


def test_rules_are_experimental():
    for r in NEW:
        assert RULES[r].preview and RULES[r].preview_reason and RULES[r].maturity == "experimental", r


@pytest.mark.parametrize("rule", NEW)
def test_vulnerable_fixture(rule, fixtures):
    want = {e for e in expected("vuln_authflow") if e[2] == rule}
    assert want, f"vuln_authflow marks no {rule} case"
    assert {e for e in fixtures[0] if e[2] == rule} == want


@pytest.mark.parametrize("rule", NEW)
def test_fixed_fixture(rule, fixtures):
    assert [e for e in fixtures[1] if e[2] == rule] == []


JS_SCOPED = '''import express from 'express';
import { prisma } from './db';
const router = express.Router();
router.get('/invites', async (req, res) => {
  res.json(await prisma.invite.findMany({ where: { userId: req.user.id } }));
});
'''


def test_capability_lookup_and_admin_route_are_not_idor(tmp_path):
    app = JS_SCOPED + '''router.post('/invites/accept', async (req, res) => {
  const { inviteCode } = req.body;
  res.json(await prisma.invite.findFirst({ where: { code: inviteCode } }));
});
router.delete('/admin/invites/:inviteId', requireAdmin, async (req, res) => {
  const { inviteId } = req.params;
  res.json(await prisma.invite.delete({ where: { id: Number(inviteId) } }));
});
export default router;
'''
    assert found(tmp_path, {"package.json": '{"dependencies": {"express": "4.21.2"}}', "routes.js": app}) == []


PY_APP = '''from fastapi import Depends, FastAPI, HTTPException
from .models import Note, Article
app = FastAPI()


def current_user():
    return None


@app.get("/notes")
def notes(user=Depends(current_user), db=Depends(current_user)):
    return db.query(Note).filter(Note.user_id == user.id).all()
'''


def test_owner_compared_after_load_is_not_idor(tmp_path):
    app = PY_APP + '''

@app.get("/notes/{note_id}")
def note(note_id: int, user=Depends(current_user), db=Depends(current_user)):
    n = db.query(Note).filter(Note.id == note_id).first()
    if n.user_id != user.id:
        raise HTTPException(404)
    return n
'''
    assert found(tmp_path, {"requirements.txt": "fastapi==0.115.6\n", "api/__init__.py": "", "api/main.py": app}) == []


def test_unowned_model_is_not_reported(tmp_path):
    app = PY_APP + '''

@app.get("/articles/{article_id}")
def article(article_id: int, user=Depends(current_user), db=Depends(current_user)):
    return db.query(Article).filter(Article.id == article_id).first()
'''
    assert found(tmp_path, {"requirements.txt": "fastapi==0.115.6\n", "api/__init__.py": "", "api/main.py": app}) == []
