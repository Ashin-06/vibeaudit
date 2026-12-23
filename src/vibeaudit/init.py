"""`vibeaudit init`: create starter configuration, pre-commit hook and CI workflow in one step."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .files import Project
from .scanner import _languages, _stack
from .store import read_confined_bytes, verify_confined_path, write_atomic

STARTER_CONFIG = """# vibeaudit configuration (see docs/USAGE.md#configuration)
fail-on = "high"
min-severity = "low"
exclude = ["dist/**", "build/**", "vendor/**"]
disable = []

# Project conventions (examples):
# auth-helpers = ["require_org_member", "withWorkspaceAuth"]
# sanitizers = ["clean_sql_input"]
# public-paths = ["/api/health", "/api/public/*"]
"""


def _precommit_yaml(version: str) -> str:
    return (
        "repos:\n"
        "  - repo: https://github.com/Ashin-06/vibeaudit\n"
        f"    rev: v{version}\n"
        "    hooks:\n"
        "      - id: vibeaudit\n"
    )


def _github_workflow(version: str) -> str:
    return (
        "name: vibeaudit\n"
        "on: [push, pull_request]\n"
        "permissions:\n"
        "  contents: read\n"
        "  security-events: write\n"
        "jobs:\n"
        "  audit:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v5\n"
        # from PyPI, where a version cannot change, so the file passes our own CFG010 (actions pinned to a commit)
        f"      - run: pipx run vibeaudit=={version} scan . --fail-on high --no-color --report sarif:vibeaudit.sarif\n"
        "      - uses: github/codeql-action/upload-sarif@v3\n"
        "        if: always()\n"
        "        with:\n"
        "          sarif_file: vibeaudit.sarif\n"
    )


def _gitlab_ci(version: str) -> str:
    return (
        "include:\n"
        f"  - remote: https://raw.githubusercontent.com/Ashin-06/vibeaudit/v{version}/ci/gitlab-ci.yml\n"
    )


def _circleci_config(version: str) -> str:
    return (
        "version: 2.1\n"
        "jobs:\n"
        "  vibeaudit:\n"
        "    docker:\n"
        "      - image: cimg/python:3.12\n"
        "    steps:\n"
        "      - checkout\n"
        "      - run:\n"
        "          name: Install and scan with vibeaudit\n"
        "          command: |\n"
        f'            python -m pip install --quiet "vibeaudit @ git+https://github.com/Ashin-06/vibeaudit.git@v{version}"\n'
        "            vibeaudit scan . --fail-on high --no-color\n"
        "workflows:\n"
        "  audit:\n"
        "    jobs:\n"
        "      - vibeaudit\n"
    )


def _mcp_json() -> str:
    return json.dumps({"mcpServers": {"vibeaudit": {"command": "vibeaudit", "args": ["mcp"]}}}, indent=2) + "\n"


def _vscode_mcp_json() -> str:
    return json.dumps({"servers": {"vibeaudit": {"type": "stdio", "command": "vibeaudit", "args": ["mcp"]}}}, indent=2) + "\n"


def _claude_hooks_json() -> str:
    # Check each written/edited file automatically without suppressing permissions or using broad grants.
    cmd = (
        'python -c "import json,subprocess,sys; d=json.load(sys.stdin); '
        'p=(d.get(\'tool_input\') or {}).get(\'file_path\'); '
        'sys.exit(subprocess.call([\'vibeaudit\',\'scan\',p,\'--offline\',\'--external\',\'none\',\'--fail-on\',\'high\',\'-q\']) if p else 0)"'
    )
    return json.dumps({
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Write|Edit",
                    "hooks": [{"type": "command", "command": cmd}],
                }
            ]
        }
    }, indent=2) + "\n"


def _write_init_target(
    root: Path, rel: str, content: str, force: bool
) -> Tuple[Optional[str], Optional[Dict[str, str]]]:
    """Write one starter file atomically after confirming it stays confined inside `root` without symlinks."""
    try:
        verify_confined_path(root, Path(rel), must_be_file=False)
    except (PermissionError, OSError):
        return None, {"file": rel, "reason": "refused symlink or path outside project root"}
    dest = root / rel
    if dest.exists() and not force:
        reason = "already exists"
        try:
            if rel == ".pre-commit-config.yaml":
                existing = read_confined_bytes(root, Path(rel), 1 * 1024 * 1024).decode("utf-8", errors="replace")
                if "vibeaudit" in existing:
                    reason = "already configures vibeaudit"
        except (OSError, PermissionError, ValueError):
            pass
        return None, {"file": rel, "reason": reason}
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not write_atomic(dest, content.encode("utf-8"), respect_umask=True):
        return None, {"file": rel, "reason": "cannot write file"}
    return rel, None


def run(root: Path, ci: str = "github", hook: bool = True, force: bool = False,
        mcp: bool = False, agent_hooks: bool = False, profile: str | None = None) -> Dict[str, Any]:
    """Write starter `.vibeaudit.toml`, pre-commit hook, CI template, and optional MCP/agent configs."""
    project = Project(root)
    stack = _stack(project)
    languages = _languages(project)
    ai_markers = ("OpenAI SDK", "Anthropic SDK", "Google GenAI SDK", "LangChain", "LlamaIndex", "LiteLLM", "CrewAI", "MCP", "Vercel AI SDK")
    recommended_profile = "ai-agent" if any(m in stack for m in ai_markers) else "vibe-web"
    # the detected stack picks the profile unless one was asked for
    cfg_text = f'profile = "{profile or recommended_profile}"\n' + STARTER_CONFIG
    targets: List[tuple] = [(".vibeaudit.toml", cfg_text)]
    if hook:
        targets.append((".pre-commit-config.yaml", _precommit_yaml(__version__)))
    if ci == "github":
        targets.append((".github/workflows/vibeaudit.yml", _github_workflow(__version__)))
    elif ci == "gitlab":
        targets.append((".gitlab-ci.yml", _gitlab_ci(__version__)))
    elif ci == "circleci":
        targets.append((".circleci/config.yml", _circleci_config(__version__)))
    if mcp:
        targets.append((".mcp.json", _mcp_json()))
        if (root / ".cursor").is_dir():
            targets.append((".cursor/mcp.json", _mcp_json()))
        if (root / ".vscode").is_dir():
            targets.append((".vscode/mcp.json", _vscode_mcp_json()))
    if agent_hooks:
        targets.append((".claude/settings.json", _claude_hooks_json()))

    created: List[str] = []
    skipped: List[Dict[str, str]] = []
    for rel, content in targets:
        added, skipped_item = _write_init_target(root, rel, content, force)
        if added is not None:
            created.append(added)
        if skipped_item is not None:
            skipped.append(skipped_item)
    return {
        "root": str(root),
        "stack": stack,
        "languages": languages,
        "recommended_profile": recommended_profile,
        "created": created,
        "skipped": skipped,
    }
