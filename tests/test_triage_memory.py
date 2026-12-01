"""A false positive marked in one repository is remembered for the same code shape in another."""
from vibeaudit import Options, scan
from vibeaudit.feedback import _shape, triage

CODE = "import os\ndef run(cmd):\n    os.system('ls ' + cmd)\n"


def test_memory_marks_the_same_shape_in_another_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_MEMORY", str(tmp_path / "memory.json"))
    a, b = tmp_path / "repo-a", tmp_path / "repo-b"
    for d in (a, b):
        d.mkdir()
        (d / "app.py").write_text(CODE, encoding="utf-8")
    opts = dict(offline=True, external="none", cache=False)
    fa = next(f for f in scan(str(a), Options(**opts)).findings if f.rule_id == "BE002")
    triage(a, fa, "false-positive", note="cmd is a constant from our CLI table")
    assert not any(f.rule_id == "BE002" for f in scan(str(a), Options(**opts)).findings)  # hidden where it was marked
    res = scan(str(b), Options(**opts))
    fb = next(f for f in res.findings if f.rule_id == "BE002")  # kept elsewhere, at low confidence, with the reason
    assert fb.confidence == "low" and "repo-a" in fb.memory and "constant from our CLI" in fb.to_dict()["memory"]
    assert not any(f.memory for f in scan(str(b), Options(feedback=False, **opts)).findings)


def test_shape_ignores_literals():
    assert _shape("os.system('ls ' + cmd)  ") == _shape('os.system("cat " + cmd)')
    assert _shape("x = 10") == _shape("x = 42")
