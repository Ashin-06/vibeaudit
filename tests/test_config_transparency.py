"""A project's config and ignore comments can hide findings: every scan says how much they hid."""
from vibeaudit import Options, scan
from vibeaudit.config import project_options


def test_scan_reports_excluded_files_disabled_rules_and_suppressions(tmp_path):
    (tmp_path / "app.py").write_text("import os\ndef f(c):\n    os.system('ls ' + c)\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("import os\ndef g(c):\n    os.system('ls ' + c)  # vibeaudit: ignore[BE002] -- test\n",
                                   encoding="utf-8")
    (tmp_path / ".vibeaudit.toml").write_text('exclude = ["app.py"]\ndisable = ["QA001"]\n', encoding="utf-8")
    res = scan(str(tmp_path), project_options(str(tmp_path), offline=True, external="none"))
    note = next(n for n in res.meta["notes"] if n.startswith("Config:"))
    assert "excluded 1 files" in note and "disabled 1 rules" in note and "1 inline suppressions" in note


def test_no_note_without_config_or_suppressions(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", cache=False))
    assert not any(n.startswith("Config:") for n in res.meta.get("notes", []))


def test_action_uses_base_branch_config_on_pull_requests():
    from pathlib import Path
    action = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    assert 'git show "$base:.vibeaudit.toml"' in action and "--require-ignore-reason" in action
    assert "trust-pr-config" in action
