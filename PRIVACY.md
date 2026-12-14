# Privacy

The short version. The full data-handling policy, mode by mode, is [docs/PRIVACY.md](docs/PRIVACY.md).

## What is not collected

- **No telemetry.** vibeaudit has no telemetry, usage analytics, crash reporting or "phone home" code, opt-in or
  otherwise. Nothing about you, your machine or your scans is sent to the maintainers.
- **Your code stays on your machine.** Scanning is local. Source files, file paths, findings and secrets are never
  uploaded by a scan.
- **Feedback is local.** Verdicts you record with `vibeaudit feedback` are written to `.vibeaudit/feedback.json` in
  your repository, for your team to commit or not. They are never sent anywhere.

## What leaves your machine, and only when

| When | What is sent | To |
| --- | --- | --- |
| A scan without `--offline` | package names and versions from your manifests and lockfiles | PyPI, npm, pub.dev, RubyGems, OSV |
| `vibeaudit update` | nothing about you; it downloads the signed threat feed and package lists | this GitHub repository |
| `--llm PROVIDER` or `--llm-review` (off by default, your own API key) | the flagged snippets, with secrets redacted first | the provider you chose |
| `vibeaudit probe` / `verify` / `test-exploit` | test requests | the target you name (loopback only unless you opt in) |

`vibeaudit scan . --offline` makes no network connection at all, and `--privacy-report` shows exactly what an LLM
run would send, without sending it.

## Local files

A cache of registry and OSV answers (24 hours) and LLM verdicts lives in your user cache directory; `--no-cache`
turns it off. Details and locations: [docs/PRIVACY.md](docs/PRIVACY.md#6-local-cache-and-temporary-files).
