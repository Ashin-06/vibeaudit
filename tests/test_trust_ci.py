"""Fail-closed CI (`scan --base REV --fail-on-config-drift`) and the route authorization matrix (`vibeaudit routes`)."""
import json
import subprocess

import pytest

from vibeaudit import cli

APP = '''from fastapi import FastAPI, Depends
from pydantic import BaseModel
app = FastAPI()

class Note(BaseModel):
    text: str

@app.post("/notes")
def create(note: Note, user=Depends(get_current_user)):
    db.add(note); db.commit()

@app.put("/notes/{note_id}")
def update(note_id: int, note: Note, user=Depends(get_current_user)):
    n = db.get(note_id)
    if n.owner_id != user.id: raise X
    db.commit()

@app.delete("/notes/{note_id}")
def delete(note_id: int, user=Depends(get_current_user)):
    n = db.get(note_id)
    if n.owner_id != user.id: raise X
    db.delete(n); db.commit()

@app.delete("/notes/{note_id}/force")
def force(note_id: int):
    db.query(N).filter(N.id == note_id).delete(); db.commit()
'''


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t", *args], check=True,
                   capture_output=True)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app.py").write_text("import os\nos.system(input())\n")
    (tmp_path / ".vibeaudit.toml").write_text('fail_on = "high"\n')
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def scan(root, *extra):
    return cli.main(["scan", str(root), "--offline", "--external", "none", "--no-cache", "-q", *extra])


def test_no_drift_passes_and_drift_fails(repo, capsys):
    assert scan(repo, "--base", "main", "--fail-on-config-drift", "--fail-on", "none") == 0
    (repo / ".vibeaudit.toml").write_text('fail_on = "none"\nexclude = ["app.py"]\ndisable = ["BE002"]\n')
    (repo / "two.py").write_text("import os\nos.system(input())  # vibeaudit: ignore[BE002] -- trust me\n")
    capsys.readouterr()
    assert scan(repo, "--base", "main", "--fail-on-config-drift", "-r", "json:-") == 1
    out = capsys.readouterr()
    assert "exclude adds 'app.py'" in out.err and "disable adds 'BE002'" in out.err
    assert "fail_on changes 'high' -> 'none'" in out.err and "new suppression at two.py:2" in out.err
    report = json.loads(out.out)
    drift = report["meta"]["config_drift"]
    assert drift["base"] == "main" and len(drift["suppressions"]) == 1
    # the scan used the base branch's settings: the PR's exclude, disable and fail_on did not apply
    assert any(f["file"] == "app.py" for f in report["findings"])


def test_base_isolates_ignore_and_feedback_and_surfaces_in_reports(repo, capsys):
    # PR tries to hide app.py via .vibeauditignore and suppress findings via .vibeaudit/feedback.json
    (repo / ".vibeauditignore").write_text("app.py\n")
    (repo / ".vibeaudit").mkdir(exist_ok=True)
    # Grab fingerprint from base scan first
    assert scan(repo, "--base", "main", "--fail-on", "none", "-r", "json:-") == 0
    base_findings = json.loads(capsys.readouterr().out)["findings"]
    fp = next(f["fingerprint"] for f in base_findings if f["file"] == "app.py")
    (repo / ".vibeaudit" / "feedback.json").write_text(
        json.dumps({"version": 1, "entries": [{"fingerprint": fp, "rule": "BE002", "file": "app.py", "line": 2, "verdict": "false-positive"}]}),
        encoding="utf-8",
    )
    capsys.readouterr()
    assert scan(repo, "--base", "main", "--fail-on-config-drift", "-r", "sarif:-") == 1
    sarif_text = capsys.readouterr().out
    sarif = json.loads(sarif_text)
    run = sarif["runs"][0]
    assert any(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py" for r in run["results"])
    policy = run["properties"]["policy"]
    assert policy["config_drift"]["base"] == "main"
    notifs = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert any(".vibeauditignore" in t and "app.py" in t for t in notifs)
    assert any("feedback.json" in t for t in notifs)

    html_out = repo / "report.html"
    md_out = repo / "report.md"
    assert scan(repo, "--base", "main", "--fail-on", "none", "-r", f"html:{html_out}", "-r", f"md:{md_out}") == 0
    capsys.readouterr()
    html_txt = html_out.read_text(encoding="utf-8")
    md_txt = md_out.read_text(encoding="utf-8")
    assert 'class="policy-alert"' in html_txt and ".vibeauditignore" in html_txt
    assert "> [!WARNING]" in md_txt and ".vibeauditignore" in md_txt


def test_review_base_and_drift_enforcement(repo, capsys):
    (repo / "new.py").write_text("import os\nos.system(input())  # vibeaudit: ignore[BE002] -- skip\n")
    (repo / ".vibeaudit.toml").write_text('disable = ["BE002"]\n')
    capsys.readouterr()
    rc = cli.main(["review", str(repo), "--diff", "main", "--base", "main", "--fail-on-config-drift"])
    out = capsys.readouterr()
    assert rc == 1
    payload = json.loads(out.out)
    assert "Configuration & Suppression Drift" in payload["body"]
    assert "BE002" in payload["body"] and "new.py:2" in payload["body"]


def test_base_without_drift_flag_only_reports(repo, capsys):
    (repo / ".vibeauditignore").write_text("app.py\n")
    assert scan(repo, "--base", "main", "--fail-on", "none") == 0
    assert ".vibeauditignore adds 'app.py'" in capsys.readouterr().err


def test_base_errors(repo, capsys):
    assert scan(repo, "--fail-on-config-drift") == 2
    assert scan(repo, "--base", "no-such-branch") == 2
    assert scan(repo, "--base=--output=x") == 2
    assert scan(repo, "--base", "main", "--config", str(repo / ".vibeaudit.toml")) == 2
    assert "needs --base" in capsys.readouterr().err


def test_routes_matrix_flags_the_route_missing_guards(tmp_path, capsys):
    (tmp_path / "app.py").write_text(APP)
    assert cli.main(["routes", str(tmp_path), "--format", "json"]) == 0
    rows = {(tuple(r["methods"]), r["path"]): r for r in json.loads(capsys.readouterr().out)}
    ok, force = rows[(("PUT",), "/notes/{note_id}")], rows[(("DELETE",), "/notes/{note_id}/force")]
    assert (ok["validation"], ok["owner_check"], ok["anomalies"]) == ("present", "present", [])
    assert ok["controls"]["owner_check"]["evidence"]["restricts"] is True
    assert rows[(("DELETE",), "/notes/{note_id}")]["validation"] == "n/a"  # no body to validate
    assert force["owner_check"] == "missing" and force["rate_limit"] == "missing" and force["auth"] == "missing"
    assert any("sibling routes" in a and "auth guard" in a for a in force["anomalies"])
    assert any("owner check" in a for a in force["anomalies"])
    assert cli.main(["routes", str(tmp_path), "--fail-on-anomaly"]) == 1
    assert "1 with anomalies" in capsys.readouterr().out
    assert cli.main(["routes", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and len(run["properties"]["routes"]) == 4
    assert {r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in run["results"]} == {25}


def test_owner_check_ignores_the_path_parameter_itself(tmp_path, capsys):
    (tmp_path / "app.py").write_text('from flask import Flask\napp = Flask(__name__)\n\n'
                                     '@app.route("/users/<user_id>", methods=["DELETE"])\n'
                                     'def drop(user_id):\n    db.execute("DELETE FROM users WHERE id=?", user_id)\n')
    assert cli.main(["routes", str(tmp_path), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["owner_check"] == "missing"


def test_reports_link_the_limitations_page(tmp_path, capsys):
    from pathlib import Path

    from vibeaudit.report import LIMITATIONS_URL

    (tmp_path / "app.py").write_text("x = 1\n")
    assert LIMITATIONS_URL.endswith("/docs/LIMITATIONS.md")
    for fmt in ("md", "html"):
        out = tmp_path / f"r.{fmt}"
        assert scan(tmp_path, "-r", f"{fmt}:{out}") == 0
        assert LIMITATIONS_URL in out.read_text(encoding="utf-8")
    docs = Path(__file__).resolve().parent.parent / "docs"
    limits = (docs / "LIMITATIONS.md").read_text(encoding="utf-8").lower()
    for topic in ("runtime and deployed configuration", "saas", "business logic", "obfuscated", "secrets outside",
                  "new vulnerability classes", "people and process", "not a certification"):
        assert topic in limits, topic
    assert "--allow-exec" in (docs / "THREAT_MODEL.md").read_text(encoding="utf-8")
