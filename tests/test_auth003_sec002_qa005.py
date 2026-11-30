"""AUTH003 reads `current_user().id` as an owner check, SEC002 skips test fixtures, QA005 skips methods."""
from __future__ import annotations

from vibeaudit.scanner import Options, scan

KEY = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n" * 3


def _rules(tmp_path, rule):
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True))
    return sorted((f.file, f.line) for f in res.findings if f.rule_id == rule)


def test_auth003_owner_check_on_attribute_named_like_the_param(tmp_path):
    route = ("from flask import Flask, abort\nfrom flask_login import login_required, current_user\napp = Flask(__name__)\n\n"
             "@app.route('/users/<int:id>', methods=['PUT'])\n@login_required\ndef update_user(id):\n{check}"
             "    user = User.query.get(id)\n    user.update(name='x')\n    db.session.commit()\n")
    (tmp_path / "app.py").write_text(route.format(check="    if current_user.id != id:\n        abort(403)\n"))
    assert _rules(tmp_path, "AUTH003") == []
    (tmp_path / "app.py").write_text(route.format(check=""))
    assert _rules(tmp_path, "AUTH003") == [("app.py", 7)]


def test_sec002_skips_test_fixtures(tmp_path):
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "server.key").write_text(KEY)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "fixture.pem").write_text(KEY)
    (tmp_path / "lib.rs").write_text('fn main() {}\n#[cfg(test)]\nmod tests {\n    const K: &str = "' + KEY + '";\n}\n')
    assert _rules(tmp_path, "SEC002") == [("deploy/server.key", 1)]


def test_qa005_skips_unsupported_methods(tmp_path):
    (tmp_path / "a.py").write_text(
        "class Store(Adapter):\n    def write(self):\n        raise NotImplementedError\n\n"
        "def refund(order_id):\n    raise NotImplementedError\n")
    assert _rules(tmp_path, "QA005") == [("a.py", 5)]
