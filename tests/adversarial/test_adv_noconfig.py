"""`scan --no-config` on an untrusted repository: every file the repository controls that could hide a finding
(.vibeaudit.toml, [tool.vibeaudit] in pyproject.toml, .vibeauditignore, .vibeaudit/feedback.json and a baseline
named in the config) is ignored."""
from __future__ import annotations

import json

import pytest

from vibeaudit import feedback
from vibeaudit.cli import main
from vibeaudit.model import Finding

APP = ("import os\nimport requests\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.get('/f')\ndef f():\n"
       "    os.system('ls ' + request.args.get('d', ''))\n    requests.get(request.args['u'], verify=False)\n    return 'ok'\n")


def scan_json(root, *extra):
    out = root.parent / f"out{len(extra)}.json"
    main(["scan", str(root), "--offline", "--external", "none", "--no-cache", "-q", "--report", f"json:{out}", *extra])
    return {f["fingerprint"]: f for f in json.loads(out.read_text())["findings"]}


@pytest.mark.parametrize("where", [".vibeaudit.toml", "pyproject.toml"])
def test_no_config_ignores_every_repository_setting(tmp_path, where):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP)
    clean = scan_json(root, "--no-config")
    assert clean, "the fixture must produce findings"
    rules = sorted({f["rule_id"] for f in clean.values()})
    (root / "base.json").write_text(json.dumps({"findings": list(clean.values())}))
    settings = (f'disable = {json.dumps(rules)}\nexclude = ["app.py"]\nmin_severity = "critical"\n'
                'baseline = "base.json"\npublic_paths = ["/f"]\n')
    (root / where).write_text(settings if where == ".vibeaudit.toml" else "[tool.vibeaudit]\n" + settings)
    (root / ".vibeauditignore").write_text("app.py\n*.py\n")
    for d in clean.values():
        f = Finding(d["rule_id"], d["file"], d["line"], d["message"], d["severity"], snippet=d["snippet"], fingerprint=d["fingerprint"])
        feedback.triage(root, f, "false-positive", "hidden by the repository")
    assert len(scan_json(root)) < len(clean)  # the repository's settings do hide findings...
    assert set(clean) <= set(scan_json(root, "--no-config"))  # ...and --no-config ignores all of them
