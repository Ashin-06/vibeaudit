"""Files that change, vanish or are swapped while they are scanned, workers that die, scans that are cancelled,
stale baselines and broken plugins: the report is right or says it is incomplete."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vibeaudit import parallel, plugins, scanner, store, watch
from vibeaudit.files import Project
from vibeaudit.model import Finding
from vibeaudit.report import render_json, render_markdown, render_text
from vibeaudit.scanner import Options, scan

SHELL = "import subprocess\nfrom flask import request\nsubprocess.run(request.args['c'], shell=True)\n"
run_task = parallel._run_wave_task  # the real one, before a test puts its own in place


def opts(**kw) -> Options:
    return Options(**{"offline": True, "external": "none", "feedback": False, "cache": False, **kw})  # type: ignore[arg-type]


def keys(res):
    return [(f.rule_id, f.file, f.line, f.severity, f.message, f.fingerprint) for f in res.findings]


def big(root: Path) -> Path:
    root.mkdir(exist_ok=True)
    (root / "a.py").write_text(SHELL)
    for i in range(70):
        (root / f"m{i}.py").write_text(f"def f{i}():\n    return {i}\n")
    return root


def link_dir(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        if os.name != "nt" or subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True).returncode:
            pytest.skip("directory links are not available here")


# ------------------------------------------------------------ files that move under the scan
def test_a_file_deleted_mid_scan_makes_the_scan_incomplete(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text(SHELL)
    project = Project(tmp_path)
    (tmp_path / "b.py").unlink()
    res = scan(str(tmp_path), opts(), project)
    summary = res.meta["coverage"]["summary"]
    assert not summary["complete"] and summary["percent_analyzed"] == 50.0 and summary["unreadable_files"] == 1
    assert res.meta["coverage"]["overall_status"] == "partial"


def test_a_file_edited_mid_scan_is_reported_in_one_version_and_again_on_the_next_watch(tmp_path):
    (tmp_path / "a.py").write_text(SHELL)
    w = watch.Watcher(str(tmp_path), opts())
    (tmp_path / "a.py").write_text("x = 1\n" + SHELL)  # after discovery, before the scan reads it
    w.scan()
    assert [f.line for f in w.findings.values() if f.rule_id == "BE002"] == [4]
    assert w.changed() == ["a.py"]
    w.scan()
    assert sorted(w.findings) == sorted(f.fingerprint for f in scan(str(tmp_path), opts()).findings)


def test_a_folder_swapped_for_a_link_is_not_followed_out_of_the_project(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "p"
    (root / "pkg").mkdir(parents=True)
    outside.mkdir()
    (root / "main.py").write_text("x = 1\n")
    (root / "pkg" / "a.py").write_text("y = 2\n")
    (outside / "a.py").write_text(SHELL + "# OUTSIDE\n")
    project = Project(root)
    shutil.rmtree(root / "pkg")
    link_dir(outside, root / "pkg")
    res = scan(str(root), opts(), project)
    assert not [f for f in res.findings if f.file == "pkg/a.py"] and "OUTSIDE" not in render_json(res)
    assert not res.meta["coverage"]["summary"]["complete"]
    again = scan(str(root), opts())  # and when the link was there from the start
    assert "pkg/a.py" not in render_json(again) and "OUTSIDE" not in render_json(again)


def test_git_files_behind_a_folder_link_are_left_out_and_counted(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "p"
    (root / "pkg").mkdir(parents=True)
    outside.mkdir()
    (root / "main.py").write_text("x = 1\n")
    (root / "pkg" / "a.py").write_text("y = 2\n")
    (outside / "a.py").write_text(SHELL)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    shutil.rmtree(root / "pkg")
    link_dir(outside, root / "pkg")
    res = scan(str(root), opts())  # git still lists pkg/a.py
    assert not [f for f in res.findings if f.file.startswith("pkg/")]
    assert res.meta["coverage"]["summary"]["links_out_of_project"] >= 1


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0, reason="needs POSIX permissions")
def test_a_folder_that_cannot_be_listed_makes_the_scan_incomplete(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "b.py").write_text(SHELL)
    locked.chmod(0)
    try:
        res = scan(str(tmp_path), opts())
    finally:
        locked.chmod(0o700)
    assert {"file": "locked", "reason": "read_error"} in res.meta["coverage"]["unknown_surface"]["files"]
    assert res.meta["coverage"]["overall_status"] == "partial"


@pytest.mark.skipif(sys.platform != "linux", reason="needs file names that are not UTF-8")
def test_a_file_name_that_is_not_utf8_is_scanned_and_reported(tmp_path):
    with open(os.fsencode(tmp_path) + b"/caf\xe9.py", "wb") as fh:
        fh.write(SHELL.encode())
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    res = scan(str(tmp_path), opts())
    assert "BE002" in {f.rule_id for f in res.findings}
    json.loads(render_json(res)).__str__().encode("utf-8")
    render_text(res, False).encode("utf-8")


def test_rapid_edits_end_in_the_state_of_the_last_one(tmp_path):
    (tmp_path / "a.py").write_text(SHELL)
    w = watch.Watcher(str(tmp_path), opts())
    w.scan()
    for i in range(12):
        for _ in range(3):  # several saves between two polls
            (tmp_path / "a.py").write_text(("# " + "x" * i + "\n") + (SHELL if i % 2 else SHELL.replace("True", "None")))
        (tmp_path / f"n{i}.py").write_text(SHELL)
        if i:
            (tmp_path / f"n{i - 1}.py").unlink()
        w.changed()
        w.scan()
        fresh = scan(str(tmp_path), opts())
        assert sorted(w.findings) == sorted(f.fingerprint for f in fresh.findings), i


# ------------------------------------------------------------ workers
def crash(task, root, worker_opts, routes=None):
    if task == "secrets":
        os._exit(3)
    return run_task(task, root, worker_opts, routes)


def edit_then_run(task, root, worker_opts, routes=None):
    if task == "project":
        (Path(root) / "a.py").write_text("x = 1\n" + SHELL)
    return run_task(task, root, worker_opts, routes)


def interrupt(task, root, worker_opts, routes=None):
    raise KeyboardInterrupt


def test_a_killed_worker_falls_back_to_one_process(tmp_path, monkeypatch):
    root = big(tmp_path / "p")
    want = keys(scan(str(root), opts()))
    monkeypatch.setattr(parallel, "_run_wave_task", crash)
    res = scan(str(root), opts(jobs=2))
    assert keys(res) == want and res.meta["scan_cache"]["parallel_fallback"]["reason"] in ("worker_error", "pool_error")


def test_a_file_edited_between_two_workers_is_scanned_again_in_one_process(tmp_path, monkeypatch):
    root = big(tmp_path / "p")
    monkeypatch.setattr(parallel, "_run_wave_task", edit_then_run)
    res = scan(str(root), opts(jobs=2))
    assert res.meta["scan_cache"]["parallel_fallback"]["reason"] == "files_changed"
    assert keys(res) == keys(scan(str(root), opts()))


@pytest.mark.parametrize("jobs", [1, 2])
def test_a_cancelled_scan_stops_and_leaves_nothing_behind(tmp_path, monkeypatch, jobs):
    monkeypatch.setattr(store, "ENABLED", True)
    root = big(tmp_path / "p")
    with monkeypatch.context() as m:
        m.setattr(parallel, "_run_wave_task", interrupt)
        if jobs == 1:
            m.setattr(scanner.SecretScanner, "run", lambda self: interrupt(None, None, None))
        with pytest.raises(KeyboardInterrupt):
            scan(str(root), opts(jobs=jobs, cache=True))
    after = scan(str(root), opts(cache=True))
    assert not after.meta["scan_cache"]["hit"] and keys(after) == keys(scan(str(root), opts()))


def test_watch_cancelled_during_its_first_scan_ends_quietly(tmp_path, monkeypatch):
    monkeypatch.setattr(watch, "scan", interrupt)
    assert watch.run(str(tmp_path), opts(), sys.stderr) == 0


# ------------------------------------------------------------ order
def test_the_report_does_not_depend_on_hash_order(tmp_path):
    fixtures = Path(__file__).parents[1] / "fixtures"
    code = ("import json, sys\nfrom pathlib import Path\nfrom vibeaudit.scanner import Options, scan\n"
            "for d in sorted(p for p in Path(sys.argv[1]).iterdir() if p.is_dir()):\n"
            "    r = scan(str(d), Options(offline=True, external='none', cache=False, feedback=False, include_preview=True))\n"
            "    m = {k: v for k, v in r.meta.items() if k not in ('duration_seconds', 'scan_cache')}\n"
            "    print(json.dumps([[f.to_dict() for f in r.findings], [x.to_dict() for x in r.routes], m]))\n")
    outs = [subprocess.run([sys.executable, "-c", code, str(fixtures)], capture_output=True, text=True, check=True, encoding="utf-8",
                           env={**os.environ, "PYTHONHASHSEED": seed, "VIBEAUDIT_CACHE_DIR": str(tmp_path), "PYTHONIOENCODING": "utf-8"}
                           ).stdout.splitlines() for seed in ("1", "2", "3")]
    assert len(outs[0]) > 3
    for a, b, c in zip(*outs, strict=True):
        assert a == b == c


# ------------------------------------------------------------ baselines
def test_a_baseline_follows_moved_code_and_hides_nothing_else(tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.py").write_text(SHELL)
    base = tmp_path / "base.json"
    base.write_text(render_json(scan(str(root), opts())))

    def rules() -> list:
        return [(f.rule_id, f.file, f.line) for f in scan(str(root), opts(baseline=str(base))).findings if f.rule_id == "BE002"]

    assert rules() == []
    (root / "a.py").write_text("# a comment\n\n" + SHELL)  # the line moved
    assert rules() == []
    (root / "a.py").write_text(SHELL + "subprocess.run(request.args['c'], shell=True)\n")  # the same line twice
    assert rules() == [("BE002", "a.py", 4)]
    (root / "a.py").write_text("x = 1\n")  # the entry is stale now: it must not hide the same code elsewhere
    (root / "b.py").write_text(SHELL)
    assert rules() == [("BE002", "b.py", 3)]


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"findings": 5}', '{"findings": [5]}',
                                  '{"findings": [{"fingerprint": []}]}', '{"findings": [{"fingerprint": null}]}'])
def test_a_broken_baseline_hides_nothing(tmp_path, text):
    (tmp_path / "a.py").write_text(SHELL)
    base = tmp_path / "base.json"
    base.write_text(text)
    assert "BE002" in {f.rule_id for f in scan(str(tmp_path), opts(baseline=str(base))).findings}


# ------------------------------------------------------------ plugins
GOOD = ("a.py", 1, "good finding")


@pytest.fixture()
def plugin():
    def register(fn):
        plugins.rule("ORGX1", "Test rule", severity="high")(fn)
    yield register
    plugins.unregister("ORGX1")


@pytest.mark.parametrize("bad", [
    None, 5, "text", ("a.py", 1), ("a.py", "x", "m"), ("a.py", -1, "m"), ("../../etc/passwd", 1, "m"), ("C:\\x.py", 1, "m"), ("", 1, "m"),
    {"file": "a.py", "line": None, "message": "m"}, {"file": "a.py", "line": 1, "message": "m", "severity": "catastrophic"},
    Finding("X", "a.py", 1, None), Finding("X", "a.py", "1", "m"), Finding("X", None, 1, "m"), Finding("X", "a.py", 1, "m", "HIGH"),  # type: ignore[arg-type]
    Finding("X", "a.py", 1, "m", confidence="sure"), Finding("X", "a.py", 1, "m", evidence=[1]), Finding("X", "a.py", 1, "\ud800"),  # type: ignore[arg-type]
])
def test_a_malformed_plugin_finding_is_dropped_and_reported(tmp_path, plugin, bad):
    (tmp_path / "a.py").write_text("x = 1\n")
    plugin(lambda ctx: [GOOD, bad, ("a.py", 1, "another good one")])
    res = scan(str(tmp_path), opts())
    assert [f.message for f in res.findings if f.rule_id == "ORGX1"] == ["another good one", "good finding"]
    assert any("ORGX1" in e and "finding 2 is malformed" in e for e in res.meta["internal_errors"])
    assert not res.meta["coverage"]["summary"]["complete"]
    for render in (render_json, render_markdown):
        assert render(res)


@pytest.mark.parametrize("exc", [RuntimeError("boom"), SystemExit(0), RecursionError(), MemoryError()])
def test_a_plugin_that_raises_keeps_the_other_findings_and_makes_the_scan_incomplete(tmp_path, plugin, exc):
    (tmp_path / "a.py").write_text(SHELL)

    def check(ctx):
        yield GOOD
        raise exc

    plugin(check)
    res = scan(str(tmp_path), opts())
    assert {"ORGX1", "BE002"} <= {f.rule_id for f in res.findings}
    assert res.meta["coverage"]["overall_status"] == "partial" and not res.meta["coverage"]["summary"]["complete"]
