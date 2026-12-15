"""One project, changed step by step in the ways that have fooled incremental scanners. After every step a cached
scan, a cache hit, a watch rescan and a parallel scan must report exactly what a fresh sequential scan reports."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from vibeaudit import scancache, store, watch
from vibeaudit.config import project_options
from vibeaudit.model import Finding, Route
from vibeaudit.scanner import scan

TOKEN = "q8Zr" + "Lw2Xv9Tn4Pk7Hs1Jd6Fy3Bm5Gc0"
GATE = """from typing import Annotated
from fastapi import Depends, HTTPException, Request

def get_current_user(request: Request):
    if not request.session.get('user'):
        raise HTTPException(status_code=401)
    return request.session['user']

Caller = Annotated[str, Depends(get_current_user)]
"""
OPEN_GATE = "from typing import Annotated\nfrom fastapi import Depends\n\nCaller = Annotated[str, Depends(lambda: 'anyone')]\n"
CLEAN = "import shlex\nimport subprocess\n\ndef listing(path):\n    return subprocess.run('ls ' + shlex.quote(path), shell=True)\n"
APP = """from fastapi import FastAPI
from clean import listing
from gate import Caller
import subprocess

app = FastAPI()

@app.post('/pay')
def pay(amount: int, caller: Caller):
    db.execute('INSERT INTO payments VALUES (1)')
    db.commit()
    return {}

@app.get('/run')
def run(cmd: str, caller: Caller):
    listing(cmd)
    return subprocess.run('du ' + tidy(cmd), shell=True)
"""
SERVER = """const express = require('express');
const { guard } = require('./mw');
const app = express();
app.use('/api', guard);
app.delete('/api/users/:id', async (req, res) => {
  await db.user.delete({ where: { id: req.params.id } });
  res.send('ok');
});
"""
LOCK = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"express": "4.19.0"}},
                                           "node_modules/express": {"version": "4.19.0"}}}


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@example.com", "-c", "user.name=t",
                    "-c", "core.autocrlf=false", *args], check=True, capture_output=True)


def build(root: Path, padding: int = 0) -> None:
    write(root, "app.py", APP)
    write(root, "gate.py", GATE)
    write(root, "clean.py", CLEAN)
    write(root, "server.js", SERVER)
    write(root, "mw.js", "function guard(req, res, next) {\n  if (!req.session.user) return res.status(401).end();\n  next();\n}\nmodule.exports = { guard };\n")
    write(root, "package.json", '{"dependencies": {"express": "4.19.0"}}')
    write(root, "package-lock.json", json.dumps(LOCK))
    write(root, "page.html", '<html lang="en"><body><img src="logo.png" alt="x"></body></html>')
    write(root, "Dockerfile", "FROM python:3.12\nCOPY . /app\nUSER app\n")
    for i in range(padding):
        write(root, f"m/mod_{i}.py", f"def f_{i}(x):\n    return x + {i}\n")


def edit(root: Path, rel: str, old: str, new: str) -> None:
    text = (root / rel).read_text(encoding="utf-8")
    assert old in text
    write(root, rel, text.replace(old, new))


# (name, change, whether the findings must differ from the step before: a step that changes nothing proves nothing)
STEPS = [
    ("auth helper stops checking", lambda r: write(r, "gate.py", OPEN_GATE), True),
    ("auth helper checks again", lambda r: write(r, "gate.py", GATE), True),
    ("imported sanitizer stops escaping", lambda r: edit(r, "clean.py", "shlex.quote(path)", "path"), True),
    ("route middleware unmounted", lambda r: edit(r, "server.js", "app.use('/api', guard);\n", ""), True),
    ("route middleware mounted again", lambda r: write(r, "server.js", SERVER), True),
    ("helper renamed", lambda r: os.rename(r / "gate.py", r / "security.py"), False),
    ("import follows the rename", lambda r: edit(r, "app.py", "from gate import", "from security import"), False),
    ("sanitizer deleted", lambda r: os.remove(r / "clean.py"), True),
    ("lockfile pins another registry", lambda r: write(r, "package-lock.json", json.dumps(
        {**LOCK, "packages": {**LOCK["packages"], "node_modules/lodash": {"version": "4.17.4", "resolved": "http://evil.invalid/l.tgz"}}})), False),
    ("lockfile deleted", lambda r: os.remove(r / "package-lock.json"), True),
    ("binary lockfile added", lambda r: (r / "bun.lockb").write_bytes(b"\0\1"), True),
    ("config disables a rule", lambda r: write(r, ".vibeaudit.toml", 'disable = ["AUTH001", "BE002"]\n'), True),
    ("config trusts a sanitizer", lambda r: write(r, ".vibeaudit.toml", 'sanitizers = ["tidy"]\n'), True),
    ("config excludes a file", lambda r: write(r, ".vibeaudit.toml", 'exclude = ["app.py"]\n'), True),
    ("config deleted", lambda r: os.remove(r / ".vibeaudit.toml"), True),
    ("ignore file added", lambda r: write(r, ".vibeauditignore", "app.py\n"), True),
    ("ignore file deleted", lambda r: os.remove(r / ".vibeauditignore"), True),
    ("git ignores .env", lambda r: write(r, ".gitignore", ".env\n"), False),
    ("ignored .env appears", lambda r: write(r, ".env", f"API_SECRET_TOKEN={TOKEN}\n"), True),
    ("ignored .env is emptied", lambda r: write(r, ".env", "API_SECRET_TOKEN=\n"), True),
    ("ignored .env is filled again", lambda r: write(r, ".env", f"API_SECRET_TOKEN={TOKEN}\n"), True),
]
GIT_STEPS = [
    ("ignored .env is committed", lambda r: git(r, "add", "-f", ".env"), True),
    ("committed .env leaves the index", lambda r: git(r, "rm", "-q", "--cached", ".env"), True),
    ("branch switched", lambda r: (git(r, "add", "-A"), git(r, "commit", "-qm", "two"), git(r, "checkout", "-q", "first")), True),
    ("branch switched back", lambda r: git(r, "checkout", "-q", "-"), True),
]


def report(res) -> dict:
    """Everything a reader sees, in report order."""
    return {"findings": [f.to_dict() for f in res.findings], "routes": [r.to_dict() for r in res.routes],
            "coverage": res.meta["coverage"], "notes": res.meta["notes"], "grade": res.grade}


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(store, "ENABLED", True)


def options(root: Path, **kw):
    return project_options(str(root), offline=True, external="none", include_preview=True, **kw)


def run_steps(root: Path, steps, parallel: bool) -> None:
    watcher = watch.Watcher(str(root), options(root, cache=False), lambda: options(root, cache=False))
    watcher.scan()
    scan(str(root), options(root))
    before = report(scan(str(root), options(root, cache=False)))
    for i, (name, change, matters) in enumerate(steps):
        change(root)
        assert watcher.changed(), f"{name}: watch saw no change"
        fresh = report(scan(str(root), options(root, cache=False)))
        assert (fresh["findings"] != before["findings"]) or not matters, f"{name}: changed no finding"
        before = fresh
        assert report(scan(str(root), watcher.opts, watcher.project)) == fresh, f"{name}: watch"
        # with `parallel`, odd steps are cached by workers and read back by one process, even steps the other way
        jobs = [2, 1] if parallel and i % 2 else [1, 2 if parallel else 1]
        first = scan(str(root), options(root, jobs=jobs[0]))
        assert not first.meta["scan_cache"]["hit"], f"{name}: the old cache was used"
        assert first.meta["scan_cache"]["parallel_used"] is (jobs[0] == 2)
        assert report(first) == fresh, f"{name}: cached"
        second = scan(str(root), options(root, jobs=jobs[1]))
        assert second.meta["scan_cache"]["hit"] and report(second) == fresh, f"{name}: cache hit"


def test_one_process_in_a_git_repository(tmp_path, cache):
    root = tmp_path / "p"
    build(root)
    git(root, "init", "-q", "-b", "first")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "one")
    git(root, "checkout", "-qb", "second")
    run_steps(root, STEPS + GIT_STEPS, parallel=False)


def test_switching_between_one_process_and_workers(tmp_path, cache):
    root = tmp_path / "p"
    build(root, padding=64)
    run_steps(root, STEPS[:3] + STEPS[9:13], parallel=True)


def test_a_retargeted_symlink(tmp_path, cache):
    root = tmp_path / "p"
    write(root, "one.py", "import requests\nr = requests.get('https://x')\n")
    write(root, "two.py", "import subprocess\nsubprocess.run(input(), shell=True)\n")
    write(root, "main.py", "x = 1\n")

    def retarget(target: str):
        def change(r: Path) -> None:
            (r / "main.py").unlink()
            os.symlink(target, r / "main.py")
        return change

    try:
        retarget("one.py")(root)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    run_steps(root, [("to two.py", retarget("two.py"), True), ("back", retarget("one.py"), True),
                     ("to nothing", retarget("gone.py"), True)], parallel=False)


def test_a_rewrite_that_keeps_size_and_time_is_seen_when_the_file_is_replaced(tmp_path, cache):
    """Editors save by renaming a new file over the old one; some tools then restore the modification time."""
    root = tmp_path / "p"
    write(root, "a.py", "import subprocess\nsubprocess.run(input(), shell=True)\n")
    st = (root / "a.py").stat()

    def change(r: Path) -> None:
        write(r, "a.py.new", "import subprocess\nsubprocess.run(input(), shell=None)\n")
        os.utime(r / "a.py.new", ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(r / "a.py.new", r / "a.py")

    run_steps(root, [("replaced", change, True)], parallel=False)


def test_a_named_import_between_javascript_modules(tmp_path, cache):
    """The names a module exports are a fact about a listed file: not for the cache, which once could not write them."""
    root = tmp_path / "p"
    write(root, "a.ts", "export function a() { return 1 }\n")
    write(root, "b.ts", "import { a } from './a';\na();\n")
    write(root, "package.json", '{"name": "x"}')
    run_steps(root, [("the export is renamed", lambda r: write(r, "a.ts", "export function z() { return 1 }\n"), True)], parallel=False)


def test_the_cache_keeps_every_field():
    """A field added to Finding or Route must be cached, or a cached scan silently reports less."""
    set_after_the_cache = {"priority", "memory", "confirmed", "inconclusive", "context", "secret_validity", "gates", "verification",
                           "fix_validation"}  # set by `vibeaudit fix`, never by a scan
    finding = Finding("BE002", "a.py", 1, "m")
    assert set(scancache._finding_to_cache(finding)) | set_after_the_cache == set(vars(finding))
    route = Route("a.py", 1, "/", ["GET"], "", "flask", "py")
    assert set(scancache._route_to_cache(route)) == set(vars(route))
