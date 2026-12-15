# Compatibility

What you can build on, how it changes, and where vibeaudit runs. The policy for single rules (preview, promotion,
demotion) is in [STABILITY.md](../STABILITY.md); this page covers the interface around them.

vibeaudit is in `0.x` (beta). The promises below are kept from release to release, and a test guards them, but the
interface is not frozen: the [v1.0 criteria](../STABILITY.md#v10-readiness-criteria-and-compatibility-contract) are not
met yet. Pin a version in CI.

## What is stable

| Interface | Promise |
| --- | --- |
| Commands and flags | A command or flag of a release keeps its name and meaning. New ones can appear in any release. |
| Exit codes | `0`: nothing at the `--fail-on` level. `1`: findings at that level, a failed gate (`--fail-on-partial`, `--fail-on-regression`, `--fail-on-config-drift`) or zero files scanned. `2`: wrong usage, configuration or path. Other commands use the same three; [USAGE.md](USAGE.md#commands) says what `1` means for each. |
| Rule IDs | An ID never changes meaning, is never reused and never disappears from the [catalogue](RULES.md). A retired rule stops reporting and keeps its entry. |
| JSON report | The fields of [`report.schema.json`](../src/vibeaudit/data/report.schema.json) and of every finding and route keep their names and types. New fields can appear, so ignore the ones you do not know. The timings and reasons inside `meta.scan_cache` are diagnostics and can change. |
| SARIF report | SARIF 2.1.0. `ruleId`, `level`, locations and `partialFingerprints["vibeaudit/v1"]` are stable. |
| Report format names | `json`, `sarif`, `md`, `html` and the others keep their names. |
| Configuration keys | Keys of `.vibeaudit.toml` keep their names and types. An unknown key is an error, so a typo is never ignored. |
| Finding fingerprints | Survive a finding moving to another line, so baselines and feedback keep matching. |

## What can change in any release

- Which findings are reported. Rules get more precise and new ones are added (always as preview first); severities can
  change with a CHANGELOG entry. Use `--baseline` if a new finding must not fail your build.
- The text, Markdown, HTML, PDF and Word reports. They are for people. Parse JSON or SARIF instead.
- Scores. The formula has a name (`summary.score_model`); a new formula gets a new name, and `--score-model` selects
  an older one.
- Python modules other than the [documented API](USAGE.md#custom-rules-and-the-python-api), and anything marked
  experimental or preview in [USAGE.md](USAGE.md).

## How something is removed

1. A release announces it in the [CHANGELOG](../CHANGELOG.md) under "Deprecated", with what to use instead. The old name
   keeps working, and a flag or configuration key prints a warning on stderr.
2. It works for at least one more minor release. From 1.0 on, removal also needs a new major version.
3. The removal is listed first in that release's CHANGELOG entry.

Nothing is deprecated today. Accidental removal fails CI: `tests/public_contract.json` records the commands, flags, rule
IDs, report formats, configuration keys and JSON fields of the last release, and `tests/test_public_contract.py` compares
the code with it. `python tools/public_contract.py --write` adds what is new, as part of every release. It never removes
an entry, so a removal is always a visible edit of that file.

## Supported versions

| | Supported | How it is checked |
| --- | --- | --- |
| Python | 3.11, 3.12, 3.13, 3.14 (CPython) | the fast test suite on every push, on all three systems |
| Windows | `windows-latest` on GitHub Actions, x64 | test suite, and an install from the wheel, the sdist and the npm wrapper |
| macOS | `macos-latest` on GitHub Actions, Apple silicon | the same |
| Linux | `ubuntu-latest` on GitHub Actions, x64 | the same, and the container image |
| Node.js (npm wrapper) | 18 or newer is declared; 22 is tested | install from the packed package |

Other systems (Alpine, Windows on Arm, Intel Macs, PyPy) may work, since vibeaudit is pure Python without dependencies,
but nothing checks them. A Python version is dropped in a minor release after it stops getting security fixes upstream,
with a CHANGELOG entry one release earlier. Only the latest release of vibeaudit gets fixes.
