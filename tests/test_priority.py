"""P0..P3: severe findings anyone can reach come first."""
from vibeaudit import Options, scan


def test_public_route_injection_is_p0_and_sorted_first(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
        "def helper(c):\n    os.system('ls ' + c)\n\n"
        "@app.get('/run')\ndef run():\n    os.system(request.args['c'])\n    return 'ok'\n", encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", cache=False))
    be002 = {f.line: f.priority for f in res.findings if f.rule_id == "BE002"}
    assert be002[10] == "P0" and be002[6] in ("P1", "P2")
    order = [f.priority for f in res.findings]
    assert order == sorted(order) and res.findings[0].to_dict()["priority"] == "P0"
