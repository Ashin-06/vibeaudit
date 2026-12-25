# Release readiness

The checklist for calling vibeaudit ready, with the evidence for each item. Status as of 2026-12-25, version 0.32.0.

**Short answer:** vibeaudit can be installed, trusted to run safely and used as one layer of review today. It is beta
software, not a 1.0. Three things stand in the way: nobody outside the project has checked the accuracy labels, no
outside users have reported how it works for them, and it misses most real vulnerabilities in the held-out advisory sets.

*done*: evidence exists and is checked automatically. *partly*: something named in the row is missing. *open*: not done.

## Product

| Item | Status | Evidence, or what is missing |
| --- | --- | --- |
| Written requirements, each with evidence or a named gap | done | [SRS.md](SRS.md), `test_srs.py::test_every_requirement_is_traced_once` |
| A first scan shows what matters, what was not covered and the next command | done | `test_first_run.py::test_scan_ends_with_what_matters_what_was_not_covered_and_one_command` |
| Documentation matches the code | done | `test_docs.py::test_every_flag_in_the_docs_exists`, `ci.yml#docs` |
| Stable interface written down and guarded | done | [COMPATIBILITY.md](COMPATIBILITY.md), `test_public_contract.py::test_no_flag_rule_format_config_key_or_json_field_was_removed` |
| What it does not check is stated in every report | done | [LIMITATIONS.md](LIMITATIONS.md), `test_trust_ci.py::test_reports_link_the_limitations_page` |
| Outside users | **open** | No one outside the project has filed an issue or been observed using it. Wanted: a few people who follow the README on their own project and report where they got stuck. |

## Installation

| Item | Status | Evidence, or what is missing |
| --- | --- | --- |
| Wheel and sdist install into an empty environment on Windows, macOS and Linux | done | `ci.yml#clean-install` |
| npm wrapper, with uvx or pipx and without | done | `ci.yml#clean-install` |
| Container image, non-root and read-only | done | `ci.yml#package` |
| Published packages are installed and tried after a release | done | `publish.yml#verify-pypi`, `release.yml#verify-docker`, `release.yml#verify-npm` |
| The current version is published | done | [v0.32.0](https://github.com/Ashin-06/vibeaudit/releases/tag/v0.32.0) is tagged and published on GitHub, matching the `v0.32.0` pins in README, GitHub Action, pre-commit, GitLab and CircleCI templates |

## Security and privacy

| Item | Status | Evidence, or what is missing |
| --- | --- | --- |
| Threat model for untrusted repositories, tested | done | [THREAT_MODEL.md](THREAT_MODEL.md), `tests/test_security_invariants.py` (gated in `ci.yml#lint-and-typecheck`), `tests/test_differential_security.py`, `tests/test_fs_toctou.py`, `tests/test_ssrf_hardening.py` (DNS-rebinding IP pinning), `tests/test_resource_exhaustion.py` |
| No network with `--offline`, no telemetry | done | [PRIVACY.md](PRIVACY.md), `test_offline.py::test_offline_commands_make_no_network_connection` |
| Signed provenance and an SBOM for each release | done | `release.yml#release`, [verifying a release](USAGE.md#verifying-a-release) |
| Vulnerability reporting process | done | [SECURITY.md](../SECURITY.md) |
| Independent security review | **open** | All audits so far are the project's own ([AUDIT-0.9.0.md](AUDIT-0.9.0.md)) |

## Accuracy

| Item | Status | Evidence, or what is missing |
| --- | --- | --- |
| Precision measured on held-out repositories | done | [BENCHMARK.md](BENCHMARK.md), `ci.yml#benchmark` |
| MCP security rules covered by labelled regression corpus | done | `tests/test_mcp_corpus_benchmark.py` (positive and negative cases for MCP001-MCP008) |
| A less accurate release is stopped | done | `release.yml#go-no-go` |
| Every stable rule meets the 90% bar on its own held-out findings | partly | Most stable rules are still on [legacy evidence](../STABILITY.md#legacy-evidence) |
| Independent labels | **open** | Every label is the maintainers' own. The blind sample and instructions are ready ([LABELLING.md](LABELLING.md), [issue 50](https://github.com/Ashin-06/vibeaudit/issues/50)); no answers yet. 1.0 needs two labellers |
| Finds most real vulnerabilities | **open** | Held-out advisory recall is very low; [BENCHMARK.md](BENCHMARK.md) lists the numbers and the misses |

## Operations

| Item | Status | Evidence, or what is missing |
| --- | --- | --- |
| Tests on every supported Python and system | done | `ci.yml#test` |
| Scan time has a budget | done | `ci.yml#perf-budget` |
| Fuzzing, hostile input and large repositories | done | `ci.yml#stress`, `nightly.yml#slow-and-fuzz` |
| Data updates can be stopped and rolled back | done | [SELF_UPDATE.md](SELF_UPDATE.md), `test_self_update.py::test_rollback_restores_previous_and_freezes` |
| Support and governance written down | done | [SUPPORT.md](../SUPPORT.md), [GOVERNANCE.md](../GOVERNANCE.md) |
| More than one maintainer | **open** | One person can release and answer reports |
| Editor, GitLab and CircleCI integrations validated | partly | Automated schema, artifact, manifest and end-to-end LSP JSON-RPC checks pass in `tests/test_integrations_validation.py`; live third-party SaaS GitLab/CircleCI execution has not yet been run |

## For each release

1. CI is green on the release commit (including `ci.yml#clean-install` and `ci.yml#benchmark`).
2. The version is bumped everywhere and recorded: `python tools/public_contract.py --write`. The tests fail until it is.
3. The CHANGELOG lists removals and behaviour changes first.
4. This page and the gaps in [SRS.md](SRS.md#traceability) are current.
5. Tag the version. `release.yml#go-no-go` runs the full suite and the accuracy gate before anything is built.
6. After publishing, `publish.yml#verify-pypi`, `release.yml#verify-docker` and `release.yml#verify-npm` automatically pull and smoke-test the published PyPI, GHCR and npm releases.
