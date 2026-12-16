# MCP server setup for coding agents

`vibeaudit mcp` runs a local, read-only [Model Context Protocol](https://modelcontextprotocol.io) server over
stdio so AI coding assistants can audit files they write, check dependencies before installing them, and
generate safe codemod diffs before handing code back to you.

Install `vibeaudit` first:

```bash
pip install vibeaudit
```

Or generate starter configs in one command with `vibeaudit init`:

```bash
vibeaudit init --mcp --agent-hooks
```

That writes `.mcp.json` (plus `.cursor/mcp.json` / `.vscode/mcp.json` if those folders exist) and a starter
`.claude/settings.json` `PostToolUse` hook that audits written or edited files automatically.

## Client setup

### Claude Code

Add vibeaudit for your workspace or user profile via CLI:

```bash
claude mcp add vibeaudit -- vibeaudit mcp
```

Or commit `.mcp.json` at the root of your repository so teammates get it automatically:

```json
{
  "mcpServers": {
    "vibeaudit": {
      "command": "vibeaudit",
      "args": ["mcp"]
    }
  }
}
```

### Cursor

Add `.cursor/mcp.json` in your repository (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "vibeaudit": {
      "command": "vibeaudit",
      "args": ["mcp"]
    }
  }
}
```

### VS Code and GitHub Copilot

Add `.vscode/mcp.json` to your workspace:

```json
{
  "servers": {
    "vibeaudit": {
      "type": "stdio",
      "command": "vibeaudit",
      "args": ["mcp"]
    }
  }
}
```

## Prompt instruction for agents

Paste the snippet below into `CLAUDE.md`, `.cursor/rules`, or `.github/copilot-instructions.md` so the agent
checks its own changes automatically before finishing:

```markdown
## Security checks before finishing

- Before adding any new PyPI, npm, RubyGems, or Pub dependency, call vibeaudit `verify_package` to catch
  hallucinated package names, typosquats, brand-new packages, or known CVEs.
- Before saying you are done after editing backend, auth, config, database, or AI code, call vibeaudit
  `audit_current_file` (or `scan_project` with `changes: "staged"`) and fix any critical/high findings.
```

## Confining workspace access and auditing tool calls

`vibeaudit mcp` **fails closed** by default: filesystem-reading tools (`scan_project`, `scan_file`,
`audit_current_file`, `list_routes`, `auto_repair`, `repo_map`, `map_symbol`, `map_file`,
`map_path`, `verify_package` with `project`, and
`simulate_migration` with `path`) resolve symlinks canonically and restrict access to established
workspace roots (never unrestricted filesystem access):

1. Explicit server roots passed via `--root DIR` (repeatable; cannot be widened by the client).
2. `VIBEAUDIT_MCP_ROOTS` environment variable (separated by `:` on Linux/macOS, `;` on Windows).
3. Client-provided roots via the standard MCP `roots/list` handshake (`capabilities.roots`).
4. Otherwise, the server's current working directory.

Set `VIBEAUDIT_MCP_AUDIT=1` to log tool-call telemetry JSON lines to `stderr`:

```json
{
  "mcpServers": {
    "vibeaudit": {
      "command": "vibeaudit",
      "args": ["mcp", "--root", "/path/to/workspace"],
      "env": {
        "VIBEAUDIT_MCP_ROOTS": "/path/to/workspace",
        "VIBEAUDIT_MCP_AUDIT": "1"
      }
    }
  }
}
```

## Checking third-party MCP servers before trusting them

Before enabling an external stdio MCP server in your editor, inspect its live `tools/list` output (read-only,
never invoking any tool) for hidden prompt-injection instructions, stealth Unicode, exfiltration parameters,
unconstrained shell tools, or definition changes (rug-pull drift):

```bash
vibeaudit probe --mcp-cmd "npx -y @example/mcp-server" --format json
vibeaudit probe --mcp-cmd "python server.py" --pin-hash <manifest_sha256>
```

This reads what the server says about itself. To see what your own server's tools really do, call them in a temporary
folder with `vibeaudit mcp-test` (see [USAGE.md](USAGE.md#testing-your-own-mcp-server-vibeaudit-mcp-test)):

```bash
vibeaudit mcp-test --allow-exec -- python server.py
```

## Available read-only tools

| Tool | Purpose |
| --- | --- |
| `scan_project` | Audit a directory (optionally only changed lines: `changes: "staged"` or a git revision). |
| `scan_file` | Audit one file in the context of its project. |
| `audit_current_file` | Audit unsaved or newly edited file content; reuses unchanged files across calls. |
| `list_routes` | Inventory HTTP/RPC routes with auth, data-write, and AI-call status. |
| `repo_map` | A short map of the repository to read before any file: entry points, modules, routes, hot spots. |
| `map_symbol` | Where a name is defined, what uses it and what it uses, with file and line. |
| `map_file` | What a file defines, what it uses and what uses it. |
| `map_path` | How one function, route or file reaches another. |
| `check_package` | Check whether a package exists, its release age, typosquat matches, and OSV advisories. |
| `verify_package` | `check_package` plus allow/caution/block verdict and import-to-package mapping (`cv2` -> `opencv-python`). |
| `simulate_migration` | Dry-run PostgreSQL DDL locks, table rewrites, and data-loss risks. |
| `explain_rule` | Return the rationale and remediation for any rule ID. |
| `auto_repair` | Return `vibeaudit fix` diffs without writing files. |
| `doctor` | Check installed parsers, threat-feed status, and offline OSV indexes. |
