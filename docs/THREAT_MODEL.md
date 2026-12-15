# Threat model: scanning a repository you do not trust

vibeaudit is often pointed at code nobody has reviewed yet: a pull request from a stranger, a cloned
template, an AI-generated app, a dependency. This page says what such a repository can try to do to the
person or CI job running the scan, what vibeaudit does about it, and what is left to you. The per-mechanism
table of mitigations is in [SECURITY.md](../SECURITY.md#threat-model-for-scanning-untrusted-repositories);
what the scan itself does not look for is in [LIMITATIONS.md](LIMITATIONS.md).

## What is at stake

- **The machine running the scan**: a developer laptop or a CI runner, with its files, network access and
  environment (cloud credentials, registry tokens, `GITHUB_TOKEN`, LLM API keys).
- **The verdict**: a reviewer or a CI gate trusts the scan's result. A repository that can hide its own
  findings, or turn a red build green, defeats the point of running it.
- **The code and its secrets**: reports, caches and LLM requests must not leak them further than the user
  chose.

## Who the attacker is

The author of the repository, or of one pull request to it. They control every file in the tree: source,
configuration, git history, file names, symlinks, sizes and encodings. They do not control the vibeaudit
command line, the CI workflow on the base branch or the machine.

## Trust boundaries

| Input | Trusted? | Why |
| --- | --- | --- |
| The vibeaudit command line and flags | yes | typed by the user or set in the base branch's workflow |
| `--config FILE` given on the command line | yes | the user chose that file |
| The repository's `.vibeaudit.toml`, `[tool.vibeaudit]`, `.vibeauditignore`, `.vibeaudit/feedback.json`, baseline | **no** | written by the repository's author |
| Inline `vibeaudit: ignore` comments | **no** | written by the repository's author |
| `.mcp.json`, `claude_desktop_config.json`, `mcp-manifest.lock.json` in the repository | **no** | their commands are the repository's code |
| `--plugin` modules | yes, and they run | the user's own code; never loaded from repository config |
| LLM responses (`--llm`) | **no** | model output is parsed strictly and never executed |

## Threats and what vibeaudit does

**1. Running the repository's code.** vibeaudit reads files and never imports, builds or executes the
scanned code. The exceptions are explicit commands that exist to run something: `probe` and `verify` send
requests to an app you started, `regress` writes tests you run yourself, and `mcp-pin` / `mcp-diff` start MCP
servers. For those, a command that comes from a file in the repository (`mcp-pin --config`, `mcp-diff`,
`mcp-pin --check`) is printed first and started only with `--allow-exec` or a `y` typed at a terminal; without
a terminal (CI, a pipe) vibeaudit refuses and exits 2. Use `--container` to start a server you have not read in
a container without network access. `mcp-test` goes further and calls the server's tools, so it always asks or needs
`--allow-exec`, and it is not a sandbox: the server runs as you, in a temporary folder with fake secrets.

**2. Hiding findings through configuration.** The repository's settings can exclude files, disable rules,
declare auth helpers and sanitizers, mark paths public, raise `fail_on` and record false-positive verdicts.

- `--no-config` ignores all of it, and isolates external scanners from their repository-local configs. Use
  it for code you do not trust at all.
- In CI, `scan --base origin/main` reads the settings from the base branch, so a pull request cannot loosen
  its own scan, and reports the drift the pull request adds: new excludes, disabled rules and other
  weakening settings, `.vibeauditignore` lines, feedback verdicts and inline ignore comments on changed lines.
  `--fail-on-config-drift` turns any drift into a failed build, so a reviewer approves each one. The GitHub
  Action does this on pull requests by default (`trust-pr-config: false`; `fail-on-config-drift: true` to
  fail).
- Every scan prints how many files were excluded, how many rules the project config disabled and how many
  inline suppressions applied, so a quiet report with a long exclude list is visible.
- Unknown configuration keys and wrong types are errors, not ignored, so a typo cannot silently weaken a scan.

**3. Inline suppressions.** An `ignore` comment hides a finding at that line. `--require-ignore-reason` refuses
suppressions without a reason, expired suppressions (`expires=`) stop hiding findings, and `--base` lists the
new ones. A suppression added in a pull request is code review's job; the scan makes each one visible.

**4. Exhausting the scanner.** Huge files, deeply nested code, pathological regex input, symlink loops and
enormous git histories are bounded by `--max-file-size`, per-file and whole-scan timeouts, recursion guards,
linear-time patterns tested with adversarial input and streaming history limits. Anything skipped is reported
in `meta.coverage`, and `--fail-on-partial` fails a scan that did not cover everything.

**5. Escaping the repository.** Symlinks that point outside the root are not followed; `fix --apply` never
writes through a symlink; the MCP server confines file tools to its workspace roots and refuses UNC, device and
remote paths.

**6. Attacking the reader of the report.** File names, code excerpts and messages are escaped in HTML,
Markdown, SARIF, JUnit and Word reports, and Studio renders repository text as text only, behind a token, on
127.0.0.1 only.

**7. Leaking secrets.** Secrets are masked in findings. With `--llm`, code excerpts are redacted before they
are sent, and only to the provider you chose; a repository's config cannot turn LLM calls on for the MCP
server, the language server or `watch`. `--privacy-report` shows exactly what would be sent.

**8. Poisoned MCP servers.** `mcp-pin` records a hash of every tool definition and the server's provenance;
`mcp-diff` fails on any change. A pin proves only that nothing changed since you pinned it, not that the
server is benign. The probe treats the server as hostile: output is bounded in size and time, every page of the tool
list and every field of a tool is searched, escape sequences are never printed raw, and the whole process tree is
ended afterwards, as far as the platform shows it (see the limits of `mcp-test` in USAGE.md).

**9. A hostile client of `vibeaudit mcp`.** Malformed JSON, invalid UTF-8, oversized messages and impossible paths or
roots get an error reply and do not end the server; paths stay inside the configured roots.

## What is left to you

- Read an MCP server's code, or run it in a container, before you pass `--allow-exec`.
- Use `--no-config`, or `--base` with `--fail-on-config-drift`, wherever the repository's author is not the
  person relying on the result.
- Review every suppression and config change a pull request adds; vibeaudit shows them but cannot judge them.
- Load only `--plugin` code you wrote or reviewed.
- A clean scan is not a security sign-off: see [LIMITATIONS.md](LIMITATIONS.md).
