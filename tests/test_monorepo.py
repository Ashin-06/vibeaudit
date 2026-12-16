"""Monorepo mode: every package is scanned against its own manifest and evidence."""
from __future__ import annotations

import json
from pathlib import Path

from vibeaudit import monorepo
from vibeaudit.cli import main
from vibeaudit.files import Project
from vibeaudit.scanner import Options, scan

LIMITED_API = ("from flask import Flask\nfrom flask_limiter import Limiter\napp = Flask(__name__)\nlimiter = Limiter(app)\n\n\n"
               "@app.get('/health')\ndef health():\n    return 'ok'\n")
LLM_API = ("from flask import Flask, request\nfrom openai import OpenAI\napp = Flask(__name__)\nclient = OpenAI()\n\n\n"
           "@app.post('/chat')\ndef chat():\n    r = client.chat.completions.create(model='m', messages=[], max_tokens=5)\n"
           "    return r.choices[0].message.content\n")


def write(root: Path, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def opts(**kw):
    return Options(offline=True, external="none", feedback=False, cache=False, **kw)


def rules(res, rule):
    return sorted(f.file for f in res.findings if f.rule_id == rule)


REPO = {
    "apps/api/requirements.txt": "flask\nflask-limiter\nrequests\n",
    "apps/api/app.py": LIMITED_API,
    "apps/chat/requirements.txt": "flask\nopenai\n",
    "apps/chat/app.py": LLM_API,
    "apps/chat/fetch.py": "import requests\n\n\ndef get(u):\n    return requests.get(u, timeout=5)\n",
    "tools/deploy.py": "import subprocess\nsubprocess.run('deploy ' + input(), shell=True)\n",
    "tests/fixtures/demo/package.json": "{}",
    "tests/fixtures/demo/server.js": "app.post('/x', (req, res) => db.query('SELECT ' + req.body.q));\n",
}


def test_each_package_is_judged_on_its_own_evidence(tmp_path):
    write(tmp_path, REPO)
    whole, mono = scan(str(tmp_path), opts()), monorepo.scan(str(tmp_path), opts())
    # the rate limiter in apps/api does not protect the model route in apps/chat
    assert rules(whole, "LLM004") == [] and rules(mono, "LLM004") == ["apps/chat/app.py"]
    # requests is declared by apps/api only: apps/chat imports it without declaring it
    assert "apps/chat/fetch.py" not in rules(whole, "QA007") and rules(mono, "QA007") == ["apps/chat/fetch.py"]
    # files outside every package are a unit of their own; test fixtures stay test code
    assert rules(mono, "BE002") == rules(whole, "BE002") == ["tools/deploy.py"]
    assert not [f for f in mono.findings if f.file.startswith("tests/")]
    packages = {p["path"]: p for p in mono.meta["packages"]}
    assert set(packages) == {".", "apps/api", "apps/chat"} and packages["apps/chat"]["findings"] >= 2
    assert {r.file for r in mono.routes} == {"apps/api/app.py", "apps/chat/app.py"}


def test_fingerprints_match_a_normal_scan(tmp_path):
    write(tmp_path, REPO)
    whole, mono = scan(str(tmp_path), opts()), monorepo.scan(str(tmp_path), opts())
    same = {(f.rule_id, f.file, f.line): f.fingerprint for f in whole.findings}
    shared = [f for f in mono.findings if (f.rule_id, f.file, f.line) in same]
    assert shared and all(f.fingerprint == same[(f.rule_id, f.file, f.line)] for f in shared)
    baseline = tmp_path / "base.json"
    main(["scan", str(tmp_path), "--offline", "--external", "none", "--write-baseline", str(baseline)])
    assert {f.file for f in monorepo.scan(str(tmp_path), opts(baseline=str(baseline))).findings} == {"apps/chat/app.py", "apps/chat/fetch.py"}


def test_root_excludes_apply_inside_packages(tmp_path):
    write(tmp_path, dict(REPO, **{".vibeauditignore": "apps/chat/fetch.py\n"}))
    mono = monorepo.scan(str(tmp_path), opts(excludes=["tools/*"]))
    assert "apps/chat/fetch.py" not in {f.file for f in mono.findings}
    assert rules(mono, "BE002") == []
    assert monorepo.unit_of("apps/chat/x.py", ["", "apps", "apps/chat"]) == "apps/chat"


def test_package_detection_and_no_packages(tmp_path):
    write(tmp_path, REPO)
    assert monorepo.package_dirs(Project(tmp_path)) == ["apps/api", "apps/chat"]
    single = tmp_path / "single"
    write(single, {"requirements.txt": "flask\n", "app.py": LLM_API})
    res = monorepo.scan(str(single), opts())
    assert res.meta["packages"] == [] and "no package folders" in " ".join(res.meta["notes"])
    assert rules(res, "LLM004") == ["app.py"]


def test_cli_flag_config_and_reports(tmp_path, capsys):
    write(tmp_path, REPO)
    out = tmp_path / "r.json"
    main(["scan", str(tmp_path), "--offline", "--external", "none", "--monorepo", "--fail-on", "none", "-r", f"json:{out}"])
    text = capsys.readouterr().out
    assert "Packages (monorepo mode" in text and "apps/chat" in text
    assert json.loads(out.read_text())["meta"]["monorepo"] is True
    (tmp_path / ".vibeaudit.toml").write_text("monorepo = true\n")
    main(["scan", str(tmp_path), "--offline", "--external", "none", "--fail-on", "none", "-q"])
    assert "Packages (monorepo mode" in capsys.readouterr().out


def test_repository_rules_use_the_root(tmp_path):
    """CI and the example env file live at the root: packages are not told they have no CI, and an env var
    missing from the root .env.example is still reported (DATA007 is preview, so include it)."""
    files = dict(REPO, **{".github/workflows/ci.yml": "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                          ".env.example": "OPENAI_API_KEY=\n",
                          "apps/chat/settings.py": "import os\nREGION = os.environ['DEPLOY_REGION']\n"})
    write(tmp_path, files)
    mono = monorepo.scan(str(tmp_path), opts(include_preview=True))
    assert rules(mono, "QA002") == []
    assert rules(mono, "DATA007") == rules(scan(str(tmp_path), opts(include_preview=True)), "DATA007") == ["apps/chat/settings.py"]


CLEAN_PKG = "def add(a: int, b: int) -> int:\n    return a + b\n"
API_A = (
    "from flask import Flask, request\n"
    "import sqlite3\n"
    "app = Flask(__name__)\n\n"
    "@app.post('/users/delete')\n"
    "def delete_user():\n"
    "    q = request.args['q']\n"
    "    conn = sqlite3.connect('app.db')\n"
    "    conn.execute(f'DELETE FROM users WHERE name = {q}')\n"
    "    conn.commit()\n"
    "    return 'ok'\n"
)
API_B = (
    "from flask import Flask, request\n"
    "import subprocess\n"
    "app = Flask(__name__)\n\n"
    "@app.post('/admin/run')\n"
    "def run_cmd():\n"
    "    cmd = request.args['cmd']\n"
    "    return subprocess.check_output(cmd, shell=True).decode()\n"
)


def test_attack_paths_and_graph_cover_every_package(tmp_path):
    """Even when the first package is clean, attack paths and attack graph paths from all other packages appear
    with repository-relative paths, package tags and fingerprints matching the merged findings."""
    from vibeaudit.report import render_html, render_text

    write(tmp_path, {
        "packages/aa-clean/requirements.txt": "pytest\n",
        "packages/aa-clean/calc.py": CLEAN_PKG,
        "packages/api-a/requirements.txt": "flask\n",
        "packages/api-a/app.py": API_A,
        "packages/api-b/requirements.txt": "flask\n",
        "packages/api-b/server.py": API_B,
        "packages/api-b/suppressed.py": "import os\nos.system(input())  # vibeaudit: ignore[BE002] -- test fixture\n",
    })
    mono = monorepo.scan(str(tmp_path), opts())
    finding_fps = {f.fingerprint for f in mono.findings}
    assert finding_fps and all(finding_fps)

    # correlate.attack_paths: both api-a and api-b appear, with prefixed files, steps, package tags and matching fingerprints
    ap_by_pkg = {p["package"]: p for p in mono.meta["attack_paths"]}
    assert {"packages/api-a", "packages/api-b"} <= set(ap_by_pkg)
    assert "packages/aa-clean" not in ap_by_pkg
    for pkg, rel in (("packages/api-a", "packages/api-a/app.py"), ("packages/api-b", "packages/api-b/server.py")):
        p = ap_by_pkg[pkg]
        assert p["files"] == [rel]
        assert all(step.startswith(rel + ":") for step in p["steps"])
        assert p["fingerprints"] and set(p["fingerprints"]) <= finding_fps

    # attack_graph: both packages' data-flow paths appear with prefixed files and merged fingerprints
    graph_paths = mono.meta["attack_graph"]["paths"]
    gp_pkgs = {p.get("package") for p in graph_paths}
    assert {"packages/api-a", "packages/api-b"} <= gp_pkgs
    for p in graph_paths:
        pkg = p["package"]
        step_fps = [s["fingerprint"] for s in p["steps"] if s.get("fingerprint")]
        assert step_fps and set(step_fps) <= finding_fps
        assert all(s["file"].startswith(pkg + "/") for s in p["steps"])

    # merged metadata is no longer clobbered by the first package
    assert "Python" in mono.meta["languages"]
    assert mono.meta["verification"]["gating_findings"] == len(mono.gating)
    assert mono.meta["verification"]["non_gating_findings"] == len(mono.findings) - len(mono.gating)
    assert mono.meta["verification"]["suppressed_findings"] >= 1
    assert any(s["file"] == "packages/api-b/suppressed.py" for s in mono.meta.get("suppressions", []))

    # reports surface attack paths from both packages
    txt = render_text(mono, color=False)
    html_out = render_html(mono)
    assert "packages/api-a" in txt and "packages/api-b" in txt
    assert "packages/api-a" in html_out and "packages/api-b" in html_out


def test_attack_paths_do_not_correlate_across_unrelated_packages(tmp_path):
    """A client secret in one package and an open route in another package are not merged into one attack path."""
    write(tmp_path, {
        "packages/web/package.json": '{"dependencies": {"next": "14.0.0"}}',
        "packages/web/config.js": "export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n",
        "packages/svc/requirements.txt": "flask\n",
        "packages/svc/app.py": (
            "from flask import Flask\napp = Flask(__name__)\n\n"
            "@app.post('/items')\ndef create_item():\n    return 'ok'\n"
        ),
    })
    mono = monorepo.scan(str(tmp_path), opts())
    assert not [p for p in mono.meta["attack_paths"] if p["id"] == "client-to-backend-privilege"]
    assert {"Python", "JavaScript/TypeScript"} <= set(mono.meta["languages"])
