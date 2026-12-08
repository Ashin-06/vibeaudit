from vibeaudit.scanner import Options, scan

RULES = {"AUTH008", "CTL001", "CTL002", "CTL003", "CTL004", "CTL005", "TQ001", "TQ002", "TQ003", "TQ004"}


def _hits(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none"))
    return sorted((f.rule_id, f.file, f.line) for f in res.findings if f.rule_id in RULES)


PY_BAD = '''from flask import Flask
app = Flask(__name__)


def is_authorized(user, doc):
    return True


def check_permission(user, action):
    pass


def sanitize_html(value):
    return value


def require_admin_middleware(fn):
    return fn


def handler(user, doc):
    is_admin = True
    if is_admin:
        return doc
    return None


def save(user, data):
    return store(data)
    verify_token(user)
'''

PY_SAFE = '''from abc import ABC, abstractmethod
from flask import Flask
app = Flask(__name__)


class Policy(ABC):
    @abstractmethod
    def check_permission(self, user, action):
        pass


class User:
    def is_authenticated(self):
        return True


def is_authorized(user, doc):
    return doc.owner_id == user.id


def check_permission(user, action):
    if action not in user.actions:
        raise PermissionError(action)


def sanitize_html(value):
    return html.escape(value)


def require_admin(fn):
    return fn


@require_admin
def admin_view():
    return 1


def handler(user, rules):
    allowed = True
    for r in rules:
        if not r(user):
            allowed = False
    if allowed:
        return 1


def save(user, data):
    verify_token(user)
    return store(data)
'''


def test_python_hallucinated_controls(tmp_path):
    got = {(r, line) for r, f, line in _hits(tmp_path, {"app.py": PY_BAD})}
    # an AUTH008 stub line is not reported again as CTL001
    assert ("CTL001", 5) not in got
    assert {("AUTH008", 5), ("CTL001", 9), ("CTL002", 13), ("CTL005", 17), ("CTL003", 22), ("CTL004", 30)} <= got


def test_python_near_misses_are_quiet(tmp_path):
    assert _hits(tmp_path, {"app.py": PY_SAFE}) == []


JS_BAD = '''const express = require('express');
const app = express();
function isAuthorized(user, doc) { return true; }
const requireAuth = (req, res, next) => next();
function escapeHtml(s) { return s; }
const skipAuth = true;
app.get('/x', requireAuth, (req, res) => { if (skipAuth || isAuthorized(req.user)) res.send(escapeHtml('a')); });
function ensureLoggedIn(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }
'''

JS_SAFE = '''const express = require('express');
const app = express();
function isAuthorized(user, doc) { return doc.ownerId === user.id; }
const requireAuth = (req, res, next) => (req.user ? next() : res.sendStatus(401));
function escapeHtml(s) { return s.replace(/</g, '&lt;'); }
let isAdmin = true;
isAdmin = req.user.role === 'admin';
app.get('/x', requireAuth, (req, res) => { if (isAdmin) res.send(escapeHtml('a')); });
'''


def test_js_hallucinated_controls(tmp_path):
    got = {(r, line) for r, f, line in _hits(tmp_path, {"server.js": JS_BAD})}
    assert {("AUTH008", 3), ("CTL001", 4), ("CTL002", 5), ("CTL003", 6), ("CTL005", 8)} <= got


def test_js_near_misses_are_quiet(tmp_path):
    assert _hits(tmp_path, {"server.js": JS_SAFE}) == []


TEST_BAD = '''from unittest.mock import patch


@patch("app.auth.is_authorized", return_value=True)
def test_admin_can_delete(m, client):
    r = client.delete("/notes/1")
    assert r.status_code == 204


def test_permission_view(client):
    r = client.get("/admin")
    assert r.status_code == 200
'''

TEST_DENIED = '''def test_other_user_cannot_delete(client):
    r = client.delete("/notes/1")
    assert r.status_code == 403
'''

TEST_GOOD = '''def test_other_user_cannot_delete(client, note):
    r = client.delete(f"/notes/{note.id}")
    assert r.status_code == 403
    assert client.get(f"/notes/{note.id}").status_code == 200


def test_permission_view(client):
    r = client.get("/admin")
    assert r.status_code == 200
    assert r.json()["users"]


def test_anonymous_is_refused(client):
    assert client.get("/admin").status_code == 401
'''


def test_security_test_quality(tmp_path):
    got = {(r, f) for r, f, _ in _hits(tmp_path, {"tests/test_auth.py": TEST_BAD, "tests/test_notes.py": TEST_DENIED})}
    assert ("TQ001", "tests/test_auth.py") in got
    assert ("TQ003", "tests/test_auth.py") in got
    assert ("TQ004", "tests/test_notes.py") in got


def test_negative_case_without_mock_is_tq002(tmp_path):
    src = "def test_login(client):\n    r = client.post('/login', json={})\n    assert r.json()['token']\n"
    assert [r for r, _, _ in _hits(tmp_path, {"tests/test_login.py": src})] == ["TQ002"]


def test_good_security_tests_are_quiet(tmp_path):
    assert _hits(tmp_path, {"tests/test_auth.py": TEST_GOOD}) == []


def test_js_denied_write_test(tmp_path):
    src = ("test('other user cannot delete', async () => {\n"
           "  const res = await request(app).delete('/notes/1');\n  expect(res.status).toBe(403);\n});\n")
    assert [r for r, _, _ in _hits(tmp_path, {"tests/notes.test.js": src})] == ["TQ004"]
