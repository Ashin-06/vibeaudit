# Software requirements specification

What vibeaudit has to do, and the evidence that it does. Each requirement has an ID; the
[traceability table](#traceability) names the test or CI job behind it, or says **not yet verified**. A test fails when
a requirement has no row or a named test or job no longer exists.

## Purpose

vibeaudit reads the source of a web application, LLM application, agent or MCP server and reports security and
production-readiness problems that AI coding assistants commonly leave behind, each with a location, a reason and a fix.
It is one layer of review. It does not certify anything.

## Users

| User | Needs |
| --- | --- |
| Someone building an app with an AI assistant, often without a security background | one command, a short list of what matters, plain explanations, the next step |
| A developer or reviewer on a team | findings on changed lines, few false alarms, suppressions with reasons |
| A CI or platform maintainer | stable exit codes and formats, pinned releases, predictable run time |
| A security reviewer looking at code they do not trust | no execution of that code, no settings taken from it, a list of what was not covered |
| A coding agent (through MCP or the language server) | structured findings, fixes and validation |

## Scope and non-goals

In scope: static analysis of a directory or file, dependency lookups, reports, deterministic fixes, regression tests for
findings, and opt-in checks against an app or MCP server the user runs.

Not goals:

- Proving that an application is secure, or certifying compliance.
- Finding every vulnerability. Recall on real advisories is low (see [Accuracy](#accuracy)); a clean scan means no rule
  matched.
- Testing systems the user does not own.
- Replacing dependency auditors, secret scanners or general SAST tools. vibeaudit runs some of them when installed.
- Judging business rules nobody wrote down. The full list is in [LIMITATIONS.md](LIMITATIONS.md).

## Functional requirements

### Scanning

- **FR-01** `scan PATH` analyzes a directory or a single file and lists each finding with rule, severity, location,
  reason and fix.
- **FR-02** `scan` exits 0, 1 or 2 as [COMPATIBILITY.md](COMPATIBILITY.md#what-is-stable) says. A scan of zero files
  fails unless `--allow-empty` is given.
- **FR-03** A scan in the terminal ends with what matters most, what was not covered and one command to run next, and
  that command works as printed.
- **FR-04** `--diff` and `--staged` report only findings on changed lines, while still using the whole project as context.
- **FR-05** `--baseline`, `--write-baseline` and `--fail-on-regression` compare a scan with an earlier one.
- **FR-06** Settings come from `.vibeaudit.toml` or `pyproject.toml`; the command line overrides them; an invalid setting
  is an error.
- **FR-07** An inline `vibeaudit: ignore` comment suppresses a finding, can require a reason and can expire; the report
  counts suppressions.
- **FR-08** Dependencies are checked for packages that do not exist, likely typosquats and known vulnerabilities. A
  registry that cannot be reached is never reported as a missing package.
- **FR-09** Files that were not analyzed (unsupported language, too large, timed out, unparsable) are listed in the report.
- **FR-10** `--monorepo` judges each package against its own manifest.
- **FR-11** `--history` finds provider keys in recent git history.
- **FR-12** `--verify-secrets` asks a provider whether a committed key is active, only when given on the command line.
- **FR-13** `--plugin` loads the user's own rules, and only from the command line.
- **FR-14** Lockfiles, install scripts and workflow pins are checked for signs of tampering without running anything;
  publisher and provenance risk signals need `--risk-signals` and are never called vulnerabilities.

### Reports

- **FR-20** JSON reports match `src/vibeaudit/data/report.schema.json`.
- **FR-21** SARIF reports have the structure GitHub code scanning reads: rules, results, locations and fingerprints.
- **FR-22** Markdown, HTML, text, Word, PDF, fix-brief, badge, JUnit, Code Climate and AI-BOM reports are well-formed
  files of their type.
- **FR-23** Compliance reports map findings to a framework and state that they are not a certification.

### Other commands

- **FR-30** `fix` prints a diff and writes it only with `--apply`; a fix that breaks the file is not kept.
- **FR-31** `fix --prove` writes a fix only when a regression test fails before it and passes after it.
- **FR-32** `regress` writes tests that fail while a finding is exploitable and pass once it is fixed.
- **FR-33** `routes` lists every HTTP entry point with its auth, rate limit, validation and owner check, and says
  `unknown` instead of guessing.
- **FR-34** `agents` lists agent tools, what each can do, and the paths from untrusted content to a dangerous tool.
- **FR-35** `explain` explains a rule, or a finding with its data flow.
- **FR-36** `review` builds pull request comments with suggested fixes and posts only with `--post`.
- **FR-37** `impact` reports security controls that a change removed.
- **FR-38** `watch` re-scans after an edit and prints the same findings a fresh scan would.
- **FR-39** `claims` compares security claims in the documentation with the code.
- **FR-40** `probe` and `verify` send requests to a running app, on localhost unless another host is allowed, and record
  whether a finding was confirmed, refuted or inconclusive.
- **FR-41** `test-exploit` builds a request for one finding and sends it only with `--send`, only to localhost.
- **FR-42** `mcp` serves scans, fixes and validation to coding agents over stdio.
- **FR-43** `mcp-pin` and `mcp-diff` record MCP tool definitions and fail when they change; a command read from a file is
  started only with consent.
- **FR-44** `lsp` gives editors diagnostics and fixes, including for unsaved files.
- **FR-45** `studio` shows one project in a local web page.
- **FR-46** `attest` writes a statement about a scan, can sign it, and detects a changed report.
- **FR-47** `init` writes a configuration, a pre-commit hook and a CI workflow, keeps files that exist, and creates
  nothing that vibeaudit itself would report.
- **FR-48** `doctor` shows the version, rules, data and optional tools in use.
- **FR-49** `update` refreshes package lists and the signed threat feed, can be frozen and rolled back, and can carry data
  to a machine without network.
- **FR-50** `feedback` records a verdict on a finding, and cannot hide a critical one.
- **FR-51** `rules` lists every rule with its maturity and limitations, and the published catalogue matches it.
- **FR-52** `sbom` lists direct and transitive dependencies as valid CycloneDX or SPDX JSON, the same bytes for the same
  files, marks a version it cannot resolve, and names vulnerabilities only when OSV was asked.
- **FR-53** `sbom diff` reports what changed between two SBOMs and exits 1 on the kinds of change asked for.
- **FR-54** `cbom` lists algorithms, protocols, certificates and crypto libraries with file and line, and never writes
  key material.
- **FR-55** `map` describes a repository within the token budget asked for and says what it left out, answers questions
  about one name, file or path with file and line, marks every link as resolved or a guess, gives the same output for the
  same files, and never prints a secret value, a comment or a docstring of the repository.

### Packaging and integrations

- **FR-60** The wheel and the sdist install into an empty environment without other packages, and work on Windows, macOS
  and Linux.
- **FR-61** The npm wrapper runs the matching release through uvx, pipx or its own virtual environment.
- **FR-62** The container image runs as a non-root user with a read-only root filesystem.
- **FR-63** The GitHub Action and the pre-commit hook pass on a clean project and fail on a vulnerable one.
- **FR-64** The GitLab CI and CircleCI templates run and use real flags.
- **FR-65** The VS Code extension builds, and works inside an editor.
- **FR-66** What users can download from PyPI, npm and the container registry works after a release.

## Non-functional requirements

### Security

- **NFR-01** A scan never runs, imports or builds the scanned code, and does not follow links out of the project.
- **NFR-02** `--no-config` ignores every setting the scanned repository controls.
- **NFR-03** Hostile input (huge files, deep nesting, loops, regex bait, broken encodings) cannot crash or hang a scan.
- **NFR-04** Text from the repository is escaped in every report and in Studio.
- **NFR-05** The threat feed is used only with a valid signature, and cannot be rolled back or expired unnoticed.
- **NFR-06** Releases carry build provenance and an SBOM.

### Privacy

- **NFR-10** With `--offline` there is no network connection.
- **NFR-11** Nothing is sent to an LLM unless asked; secrets are redacted first; `--privacy-report` shows what would go.
- **NFR-12** Secrets are masked in findings and reports.

### Performance

- **NFR-20** A generated 4,000-file repository scans within the budget in `tools/perf_budget.py` on a GitHub runner.
- **NFR-21** A generated 10,000-file repository scans in bounded time and memory.
- **NFR-22** The pre-commit hook stays within its latency budget on a typical commit.

### Reliability

- **NFR-30** Parallel and cached scans report the same findings as a single-process, uncached one.
- **NFR-31** A worker, analyzer, network or cache failure never drops findings silently: the report says what is missing.
- **NFR-32** An error message says what to do next.

### Compatibility

- **NFR-40** Supported: Python 3.11 to 3.14 on Windows, macOS and Linux, without runtime dependencies.
- **NFR-41** No flag, rule ID, report format, configuration key or JSON field disappears by accident.
- **NFR-42** The documentation matches the code: flags, commands, counts, examples and links.

### Accuracy

- **NFR-50** Each release is at least as accurate as the one before on the labelled corpus: precision, recall on the tuned
  advisories and false positives on well-maintained code.
- **NFR-51** A new rule starts as preview and becomes stable only at 90% precision on at least 5 held-out findings.
- **NFR-52** Published accuracy numbers come from the stored results, and include recall on held-out advisories.
- **NFR-53** People other than the maintainers have checked the labels.
- **NFR-54** vibeaudit finds most real vulnerabilities of the classes it covers.

NFR-54 is a goal that is **not met**. On advisories never used for tuning (the heldout2 and heldout3 sets), vibeaudit
reports only a small minority of the known vulnerable locations. [BENCHMARK.md](BENCHMARK.md) has the current numbers and
the misses.

### Usability

- **NFR-60** A person who has never seen vibeaudit gets a first useful result within five minutes, from the README alone.

## Constraints

- Python 3.11 or newer, standard library only at run time. tree-sitter, gitleaks, bandit, semgrep and osv-scanner are
  optional.
- Analysis is static and bounded in depth, so some flows are missed ([USAGE.md](USAGE.md#limits-and-what-is-not-covered)).
- Known-vulnerability data is only as current as OSV.
- One maintainer; support is best effort ([SUPPORT.md](../SUPPORT.md)).
- The project is beta (`0.x`). The bar for 1.0 is in
  [STABILITY.md](../STABILITY.md#v10-readiness-criteria-and-compatibility-contract).

## Acceptance criteria

A release is acceptable when:

1. every CI job passes on the release commit, and the release workflow's go/no-go job passes;
2. every requirement below is *verified*, or its gap is listed here and in [READINESS.md](READINESS.md);
3. no known defect makes a scan run the scanned code, leak a secret or drop findings without saying so;
4. the CHANGELOG lists what changed, and the public contract is recorded for the version.

## Traceability

*verified*: the named checks run in CI and cover the requirement. *partly*: they cover some of it; the note says what is
missing. *not yet verified*: no automated check, or the requirement is known not to hold.

| Requirement | Status | Evidence |
| --- | --- | --- |
| FR-01 | verified | `test_single_file_scan.py::test_single_file_cli_and_api_detects_vuln_without_project_absence_noise`, `test_reports_cli.py::test_rule_catalog_is_complete`, `ci.yml#clean-install` |
| FR-02 | verified | `test_reports_cli.py::test_cli_exit_codes_and_reports`, `test_v022_hardening.py::test_empty_directory_reports_na_and_exits_1_unless_allowed`, `ci.yml#clean-install` |
| FR-03 | verified | `test_first_run.py::test_scan_ends_with_what_matters_what_was_not_covered_and_one_command`, `test_first_run.py::test_next_command_for_clean_and_empty_projects`, `ci.yml#clean-install` |
| FR-04 | verified | `test_gitdiff.py::test_staged_reports_only_staged_lines`, `test_gitdiff.py::test_a_cross_file_fact_still_counts_in_diff_mode` |
| FR-05 | verified | `test_reports_cli.py::test_cli_write_baseline_then_use_it`, `test_review.py::test_fail_on_regression_uses_the_whole_project_score` |
| FR-06 | verified | `test_config.py::test_pyproject_tool_table_and_cli_override`, `test_config.py::test_invalid_settings_are_errors` |
| FR-07 | verified | `test_engine.py::test_inline_suppression`, `test_realworld_regressions.py::test_require_ignore_reason`, `test_realworld_regressions.py::test_suppression_expiry_and_verification_meta` |
| FR-08 | verified | `test_deps_llm_external.py::test_online_checks_with_mocked_registry`, `test_network.py::test_failures_are_errors_never_missing`, `test_lock_vulns_085.py::test_npm_lockfile_transitive_vulnerabilities` |
| FR-09 | verified | `test_project_gates.py::test_unknown_surface_lists_unparsable_and_unsupported_files`, `test_perf_equivalence.py::test_a_file_over_its_time_budget_is_unknown_surface` |
| FR-10 | verified | `test_monorepo.py::test_each_package_is_judged_on_its_own_evidence` |
| FR-11 | verified | `test_v017_features.py::test_git_history_secret_scanning_finds_deleted_provider_key_and_masks_snippet` |
| FR-12 | partly | `test_verify_secrets.py::test_off_by_default_and_cli_only`, `test_verify_secrets.py::test_statuses_from_mocked_providers`; the providers are mocked, not called |
| FR-13 | verified | `test_plugins.py::test_plugin_file_via_cli`, `security/test_adversarial_security.py::test_threat_8_untrusted_repo_plugin_key_rejected_and_code_not_executed` |
| FR-14 | verified | `test_supply_chain.py::test_vulnerable_sample`, `test_supply_chain.py::test_repaired_sample_is_clean`, `test_supply_chain.py::test_risk_signals_are_opt_in_and_never_offline` |
| FR-20 | verified | `test_parallel_cache_ext.py::test_json_report_matches_shipped_schema`, `ci.yml#package` |
| FR-21 | partly | `test_reports_cli.py::test_sarif_structure`, `ci.yml#code-scanning`; not validated against the OASIS schema |
| FR-22 | verified | `ci.yml#clean-install`, `test_first_run.py::test_the_install_smoke_test_covers_every_report_format`, `test_v017_features.py::test_aibom_report_emits_valid_cyclonedx_16` |
| FR-23 | verified | `test_compliance.py::test_the_disclaimer_is_explicit`, `test_compliance.py::test_every_rule_has_a_mapping_entry` |
| FR-30 | verified | `test_fix.py::test_cli_diff_then_apply`, `test_fix_validation.py::test_tsc_failure_rolls_back_only_for_new_errors` |
| FR-31 | verified | `test_prove_claims.py::test_an_unproved_fix_is_not_written`, `test_prove_claims.py::test_every_python_template_proves_its_fix` |
| FR-32 | verified | `test_regress.py::test_flask_regression_tests_fail_while_vulnerable_and_pass_once_fixed` |
| FR-33 | verified | `test_route_matrix.py::test_unrecognised_guard_is_unknown_not_missing`, `test_routes.py::test_routes_json_for_the_express_fixture` |
| FR-34 | verified | `test_agentmap.py::test_chain_from_web_page_to_shell`, `test_agentmap.py::test_guards_and_fixed_arguments_stop_the_chain` |
| FR-35 | verified | `test_explain.py::test_cli`, `test_explain.py::test_python_flows_from_request_and_model_output` |
| FR-36 | partly | `test_review.py::test_cli_prints_the_review_and_needs_a_token_to_post`, `test_review.py::test_post_skips_comments_already_posted_by_the_bot`; the GitHub API is mocked |
| FR-37 | verified | `test_impact.py::test_removed_controls_name_the_function_and_the_prior_line` |
| FR-38 | verified | `test_watch.py::test_incremental_matches_fresh_scan_through_edits` |
| FR-39 | verified | `test_prove_claims.py::test_claims_statuses_and_clm001` |
| FR-40 | verified | `test_verify.py::test_flask_vulnerable_app_is_confirmed_with_redacted_evidence`, `test_verify.py::test_flask_safe_app_is_refuted`, `test_verify.py::test_target_safety_boundaries`, `test_probe.py::test_targets_are_limited` |
| FR-41 | verified | `test_phase5_6.py::test_phase6_test_exploit_localhost_enforcement_and_live_probe` |
| FR-42 | verified | `test_mcp.py::test_stdio_session_with_a_real_client_sequence`, `test_mcp.py::test_agent_fix_loop_fix_prompt_then_validate_fix` |
| FR-43 | verified | `test_mcp_pin.py::test_pin_then_diff_unchanged_and_changed`, `test_mcp_pin.py::test_commands_from_a_config_or_lockfile_need_consent` |
| FR-44 | verified | `test_lsp.py::test_stdio_session_end_to_end`, `test_lsp.py::test_unsaved_buffer_is_scanned_and_cleared` |
| FR-45 | partly | `test_studio.py::test_scan_data_routes_flows_and_score`, `test_studio.py::test_api_needs_the_token_and_a_local_host`; the page is not driven in a real browser |
| FR-46 | verified | `test_attest.py::test_cli_and_tamper`, `test_attest.py::test_ssh_sign_and_verify` |
| FR-47 | verified | `test_profiles_init_trend.py::test_init_writes_the_detected_profile`, `test_first_run.py::test_init_does_not_create_files_that_vibeaudit_itself_reports` |
| FR-48 | verified | `test_v013_features.py::test_doctor_cli_and_mcp`, `ci.yml#clean-install` |
| FR-49 | verified | `test_self_update.py::test_update_rejects_bad_signature_and_keeps_current`, `test_self_update.py::test_rollback_restores_previous_and_freezes`, `test_offline.py::test_cli_export_import` |
| FR-50 | verified | `test_learning_update.py::test_feedback_hides_false_positives_and_survives_line_moves`, `test_fourth_audit.py::test_va01_feedback_cannot_hide_critical_findings` |
| FR-51 | verified | `test_rule_maturity.py::test_rules_json_exposes_maturity_confidence_and_limitations`, `test_docs.py::test_rule_counts_and_catalogue_are_current` |
| FR-52 | verified | `test_sbom.py::test_lockfile_format`, `test_sbom.py::test_same_input_same_bytes`, `test_sbom.py::test_unresolved_versions_are_marked_not_guessed`, `test_sbom.py::test_vulnerabilities_only_when_osv_was_asked` |
| FR-53 | verified | `test_sbom.py::test_diff`, `test_sbom.py::test_diff_refuses_what_it_cannot_check` |
| FR-54 | verified | `test_cbom.py::test_language`, `test_cbom.py::test_certificates`, `test_cbom.py::test_no_key_material_in_the_output` |
| FR-55 | verified | `test_repomap.py::test_the_graph_follows_a_request_from_the_route_to_the_table`, `test_repomap.py::test_the_budget_holds_and_the_map_says_what_it_cut`, `test_repomap.py::test_repository_text_cannot_steer_or_leak` |
| FR-60 | verified | `ci.yml#clean-install`, `ci.yml#package` |
| FR-61 | verified | `ci.yml#clean-install`, `test_docs.py::test_npm_wrapper_matches_the_python_version` |
| FR-62 | verified | `ci.yml#package` |
| FR-63 | verified | `ci.yml#action-and-hook`, `test_hook.py::test_staged_secret_blocks_the_commit` |
| FR-64 | partly | `test_ci_templates.py::test_templates_run`, `test_ci_templates.py::test_templates_pin_this_version_and_use_real_flags_and_formats`; not run on GitLab or CircleCI |
| FR-65 | partly | `ci.yml#vscode-extension`, `test_lsp.py::test_vscode_extension_is_safe_and_versioned`; never started in a real editor by a test |
| FR-66 | not yet verified | CI tests the files it builds; nothing installs the published ones afterwards |
| NFR-01 | verified | `security/test_adversarial_security.py::test_threat_7_malicious_filenames_escaped_and_never_executed`, `security/test_adversarial_security.py::test_threat_1_malicious_symlinks_blocked` |
| NFR-02 | verified | `adversarial/test_adv_noconfig.py::test_no_config_ignores_every_repository_setting`, `test_parallel_cache_ext.py::test_semgrep_no_config_isolation_and_partial_fallback` |
| NFR-03 | verified | `adversarial/test_adv_inputs.py::test_deep_nesting`, `test_redos.py::test_pattern_is_linear_on_hostile_input`, `ci.yml#stress`, `nightly.yml#slow-and-fuzz` |
| NFR-04 | verified | `adversarial/test_adv_reports.py::test_html_escapes_everything`, `test_studio.py::test_page_never_renders_repository_text_as_html` |
| NFR-05 | verified | `test_feed.py::test_expiry_and_version_are_signed`, `test_feed.py::test_a_feed_without_a_key_is_never_trusted` |
| NFR-06 | verified | `release.yml#release` |
| NFR-10 | verified | `test_offline.py::test_offline_commands_make_no_network_connection` |
| NFR-11 | verified | `test_v016_features.py::test_scan_privacy_report_redacts_secrets_and_never_calls_network`, `test_deps_llm_external.py::test_redact_removes_secrets` |
| NFR-12 | verified | `test_verify_secrets.py::test_scan_marks_findings_dedupes_and_never_leaks`, `test_engine.py::test_looks_random_and_mask` |
| NFR-20 | verified | `ci.yml#perf-budget` |
| NFR-21 | verified | `test_performance.py::test_large_repository_scans_in_bounded_time_and_memory`, `ci.yml#stress` |
| NFR-22 | verified | `test_hook.py::test_latency_on_a_typical_commit`, `ci.yml#stress` |
| NFR-30 | verified | `test_parallel_cache_ext.py::test_parallel_scan_matches_sequential_exactly`, `adversarial/test_adv_cache.py::test_clean_cache_round_trips` |
| NFR-31 | verified | `test_parallel_cache_ext.py::test_parallel_worker_exception_falls_back_sequentially_without_partial_leak`, `test_network.py::test_osv_outage_is_a_note`, `test_v021_hardening.py::test_scan_timeout_marks_partial_coverage` |
| NFR-32 | partly | `test_first_run.py::test_errors_say_what_to_do_next`; the common first-run errors, not every message |
| NFR-40 | verified | `ci.yml#test`, `ci.yml#clean-install` |
| NFR-41 | verified | `test_public_contract.py::test_no_flag_rule_format_config_key_or_json_field_was_removed` |
| NFR-42 | verified | `test_docs.py::test_every_flag_in_the_docs_exists`, `test_first_run.py::test_every_command_vibeaudit_names_exists`, `ci.yml#docs` |
| NFR-50 | verified | `release.yml#go-no-go`, `ci.yml#benchmark` |
| NFR-51 | partly | `test_rule_maturity.py::test_stable_rules_meet_the_promotion_rule`; rules that were stable before this bar existed are still being checked ([legacy evidence](../STABILITY.md#legacy-evidence)) |
| NFR-52 | verified | `test_docs_numbers.py::test_readme_regions_match_the_generator`, `test_docs_numbers.py::test_vibeaudit_recall_is_one_stored_copy_in_every_table` |
| NFR-53 | not yet verified | no outside labeller has sent answers yet ([LABELLING.md](LABELLING.md)) |
| NFR-54 | not yet verified | measured and not met: see [BENCHMARK.md](BENCHMARK.md) |
| NFR-60 | not yet verified | no outside user has been observed |
