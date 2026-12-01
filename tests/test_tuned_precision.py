"""False positives fixed for BE001, BE005, CFG009, FE002, SEC005 and SEC010 on the tuned benchmark split."""
from vibeaudit import Options, scan


def run(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False,
                                      min_severity="low", include_preview=True))
    return {(f.rule_id, f.file) for f in res.findings}


def test_be001_fixed_names_and_literal_fragments(tmp_path):
    found = run(tmp_path, {
        "app.py": (
            "import sqlite3\n"
            "def clean(c, starts, task_id, status):\n"
            "    for tab, col in ((\"a_scores\", \"start_at\"),\n"
            "                     (\"b_scores\", \"start_at\")):\n"
            "        c.execute(\"DELETE FROM %s WHERE %s IN (?,?)\" % (tab, col), (1, 2))\n"
            "    qmarks = \",\".join(\"?\" * len(starts))\n"
            "    for tab in (\"a_scores\", \"b_scores\"):\n"
            "        c.execute(\"DELETE FROM %s WHERE x IN (%s)\" % (tab, qmarks), starts)\n"
            "    sets = []\n"
            "    if status:\n"
            "        sets.append(\"status = ?\")\n"
            "    c.execute(\"UPDATE tasks SET %s WHERE id = ?\" % \", \".join(sets), (status, task_id))\n"
        ),
        "bad.py": (
            "def f(c, col):\n"
            "    sets = []\n"
            "    sets.append(col + \" = ?\")\n"
            "    c.execute(\"UPDATE tasks SET %s WHERE id = 1\" % \", \".join(sets))\n"
        ),
    })
    assert ("BE001", "app.py") not in found
    assert ("BE001", "bad.py") in found


def test_be001_php_table_prefix(tmp_path):
    found = run(tmp_path, {"Search.php": (
        "<?php\nclass S {\n  function f() {\n"
        "    $commentsTable = DB::getTablePrefix() . 'comments';\n"
        "    return DB::raw('(SELECT c1.id FROM ' . $commentsTable . ' c1)');\n"
        "  }\n"
        "  function g($request) {\n"
        "    $t = $request->input('t');\n"
        "    return DB::raw('(SELECT id FROM ' . $t . ')');\n"
        "  }\n}\n")})
    hits = [r for r in found if r[0] == "BE001"]
    assert len(hits) == 1


def test_sec005_password_with_at_sign_on_loopback(tmp_path):
    found = run(tmp_path, {"README.md": "- `postgres://user:myAwEsOm3pa55@w0rd@127.0.0.1:5432/db`\n",
                           "cfg.txt": "postgres://user:Xk9vQ2mPz7@db.prod.example.com:5432/app\n"})
    assert ("SEC005", "README.md") not in found
    assert ("SEC005", "cfg.txt") in found


def test_sec010_lock_token_and_passwd_fields(tmp_path):
    found = run(tmp_path, {"lock.py": (
        "import logging\n_logger = logging.getLogger(__name__)\n"
        "def get(token, passwd):\n"
        "    _logger.debug(f\"Lock purged dangling: {token}\")\n"
        "    _logger.debug(f\"uid:gid = {passwd.pw_uid}:{passwd.pw_gid}\")\n"),
        "leak.py": (
            "import logging\n_logger = logging.getLogger(__name__)\n"
            "def get(token):\n    _logger.info(f\"auth with {token}\")\n")})
    assert ("SEC010", "lock.py") not in found
    assert ("SEC010", "leak.py") in found


def test_cfg009_env_without_secrets(tmp_path):
    found = run(tmp_path, {"a/Dockerfile": "FROM node:22\nCOPY . ./\n", "a/.env.production": "APP_NAME=Monica\nAPP_KEY=\n",
                           "b/Dockerfile": "FROM node:22\nCOPY . ./\n", "b/.env": "API_KEY=sk_live_abc123def\n"})
    assert ("CFG009", "a/Dockerfile") not in found
    assert ("CFG009", "b/Dockerfile") in found


def test_fe002_form_default_and_prototype(tmp_path):
    found = run(tmp_path, {
        "package.json": '{"dependencies": {"vite": "5.0.0"}}', "package-lock.json": "{}",
        "web/src/Modal.tsx": "export const f = (form) => ({ apiUrl: form.apiUrl || 'https://api.openai.com/v1' });\n",
        "docs/prototype/page.html": "<script>fetch('https://api.openai.com/v1/chat/completions')</script>\n",
        "web/src/Chat.tsx": "export const g = () => fetch('https://api.openai.com/v1/chat/completions', {method: 'POST'});\n",
    })
    fe = {f for r, f in found if r == "FE002"}
    assert "web/src/Modal.tsx" not in fe and "docs/prototype/page.html" not in fe
    assert "web/src/Chat.tsx" in fe


def test_be001_allowlisted_columns_and_counter(tmp_path):
    found = run(tmp_path, {
        "cfg.py": ("async def upd(self, config_id, **kwargs):\n    allowed = {'name', 'active'}\n    updates, values = [], []\n"
                   "    n = 1\n    for key, value in kwargs.items():\n        if key in allowed:\n"
                   "            updates.append(f\"{key} = ${n}\")\n            values.append(value)\n            n += 1\n"
                   "    await self.conn.execute(f\"UPDATE cfg SET {', '.join(updates)} WHERE id = ${n}\", *values)\n"),
        "bad.py": ("async def f(conn, cols):\n    updates = []\n    for c in cols:\n        updates.append(f\"{c} = 1\")\n"
                   "    await conn.execute(f\"UPDATE t SET {', '.join(updates)} WHERE id = 1\")\n"),
    })
    assert ("BE001", "cfg.py") not in found and ("BE001", "bad.py") in found
