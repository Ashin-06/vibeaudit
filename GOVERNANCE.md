# Governance

## Roles

- **Maintainer**: [@Ashin-06](https://github.com/Ashin-06) owns the project, reviews and merges changes, cuts
  releases and handles security reports. Code owners are listed in [.github/CODEOWNERS](.github/CODEOWNERS).
- **Contributors**: anyone who opens an issue or a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md).

## How decisions are made

- Day-to-day changes are decided in pull requests. A change merges when CI passes (tests on every supported OS
  and Python version, the benchmark gate, the self-scan) and the maintainer approves it.
- Rule changes follow evidence, not opinion: a rule becomes stable only when its held-out precision meets the bar
  in [STABILITY.md](STABILITY.md), and a precision drop on the labelled corpus fails CI.
- Breaking changes (rule IDs, report schema, CLI flags, exit codes) follow the deprecation policy in
  [STABILITY.md](STABILITY.md) and are announced in the [changelog](CHANGELOG.md).
- Larger direction is tracked in the [roadmap](ROADMAP.md); propose changes to it in an issue.

## Releases

Releases are cut from `main` by the maintainer, following [docs/PUBLISHING.md](docs/PUBLISHING.md). The release
workflow refuses to publish a tag whose test suite fails or whose held-out precision, tuned-split recall or
clean-corpus false positives regress against the committed baseline.

## Code of conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Changes to this document

Proposed in a pull request, like any other change.
