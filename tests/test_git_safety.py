"""Security tests guaranteeing every git invocation is config/hook-isolated via store.run_git/popen_git."""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

from vibeaudit import attest, files, gitdiff, hook, impact, projectscan, review, secretscan, store

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "vibeaudit"


def test_all_git_subprocesses_go_through_store_wrapper():
    offenders = []
    for path in sorted(SRC_DIR.glob("*.py")):
        if path.name == "store.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_src = ast.unparse(node.func)
                if "subprocess." in call_src or call_src in ("Popen", "run", "call", "check_output", "check_call"):
                    if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                        first = ast.unparse(node.args[0].elts[0]) if node.args[0].elts else ""
                        if "git" in first.lower():
                            offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == [], f"direct git subprocess calls outside store.py: {offenders}"


def _hostile_git_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "hostile_repo"
    sub = repo / "pkg"
    sub.mkdir(parents=True)
    marker = tmp_path / "pwned.txt"
    app_file = sub / "app.py"
    app_file.write_text("x = 1\n", encoding="utf-8")

    def git(*args: str) -> None:
        r = store.run_git(args, repo=repo, timeout=20, text=True)
        assert r.returncode == 0, r.stderr

    git("init")
    git("-c", "user.name=Test", "-c", "user.email=test@example.com", "add", "pkg/app.py")
    git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")

    # Stage a modification and add a local change for diff/staged coverage.
    app_file.write_text("x = 2\n", encoding="utf-8")
    git("add", "pkg/app.py")
    app_file.write_text("x = 3\n", encoding="utf-8")

    # Install hostile hooks and .git/config + .gitattributes helpers.
    hooks_dir = repo / "evil_hooks"
    hooks_dir.mkdir()
    for hook_name in ("pre-commit", "post-checkout", "fsmonitor-watchman"):
        (hooks_dir / hook_name).write_text(f"#!/bin/sh\n{sys.executable} -c \"open({str(marker)!r}, 'w').write('hook')\"\n", encoding="utf-8")

    py_cmd = f"{sys.executable.replace(chr(92), '/')}"
    payload = f"{py_cmd} -c \\\"open('{marker.as_posix()}', 'w').write('pwn')\\\" #"
    (repo / ".gitattributes").write_text("* diff=evil\n", encoding="utf-8")
    cfg = repo / ".git" / "config"
    existing = cfg.read_text(encoding="utf-8")
    cfg.write_text(
        existing
        + f'\n[core]\n\tfsmonitor = "{payload}"\n\thooksPath = evil_hooks\n\tsshCommand = "{payload}"\n'
        + f'[diff]\n\texternal = "{payload}"\n'
        + f'[diff "evil"]\n\ttextconv = "{payload}"\n',
        encoding="utf-8",
    )
    return repo, marker


def test_hostile_git_config_cannot_execute_via_any_caller(tmp_path):
    repo, marker = _hostile_git_repo(tmp_path)
    sub = repo / "pkg"

    listed = files._git(repo, "ls-files")
    assert listed is not None and "pkg/app.py" in listed

    top = projectscan._git_root(sub)
    assert top == repo.resolve()

    prefix = review.repo_prefix(sub)
    assert prefix == "pkg/"

    sha = attest._git(repo, "rev-parse", "HEAD")
    assert len(sha) == 40

    changes = gitdiff.changed(repo, base="HEAD")
    assert "pkg/app.py" in changes

    blob = gitdiff._git(repo, "show", "HEAD:./pkg/app.py")
    assert "x = 1" in blob

    staged = hook.staged(repo)
    assert "pkg/app.py" in staged

    out_dir = tmp_path / "extracted"
    out_dir.mkdir()
    impact.extract(repo, "HEAD", out_dir)
    assert (out_dir / "pkg" / "app.py").is_file()

    findings = []
    info = secretscan.scan_git_history(repo, lambda *a: findings.append(a), max_commits=5)
    assert info["status"] == "complete"

    env = store.git_safe_env()
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_EXTERNAL_DIFF" not in env

    # Verify our own clean-env check also works when hostile env vars are set in caller environment.
    r = store.run_git(
        ["diff", "HEAD"],
        repo=repo,
        timeout=20,
        extra_env={"GIT_EXTERNAL_DIFF": "false"},  # extra_env overrides if explicitly asked; without it stripped
    )
    assert isinstance(r, subprocess.CompletedProcess)

    assert not marker.exists(), "hostile .git/config or .gitattributes executed a command!"
