# VibeAudit Reproducible Benchmark & Release Artifacts

Generated offline from pinned repository snapshots for **v0.32.0** (142 corpus repositories, 46 held-out).
Checksums use LF-normalized bytes so verification produces identical digests on Linux, macOS, and Windows.

## Three-Dataset Precision Breakdown

| Dataset | Split | Repos | TP | FP | Total | Precision | FP Rate | 95% Wilson CI |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Conventional applications | heldout | 37 | 529 | 225 | 754 | 70.16% | 29.84% | [66.80%, 73.32%] |
| Conventional applications | all | 103 | 2320 | 738 | 3058 | 75.87% | 24.13% | [74.32%, 77.35%] |
| AI-generated applications | heldout | 6 | 147 | 56 | 203 | 72.41% | 27.59% | [65.89%, 78.10%] |
| AI-generated applications | all | 22 | 631 | 174 | 805 | 78.39% | 21.61% | [75.41%, 81.09%] |
| Agentic & LLM applications | heldout | 3 | 53 | 32 | 85 | 62.35% | 37.65% | [51.73%, 71.91%] |
| Agentic & LLM applications | all | 17 | 354 | 48 | 402 | 88.06% | 11.94% | [84.52%, 90.87%] |
| All corpus repositories | heldout | 46 | 729 | 313 | 1042 | 69.96% | 30.04% | [67.11%, 72.67%] |
| All corpus repositories | all | 142 | 3305 | 960 | 4265 | 77.49% | 22.51% | [76.21%, 78.72%] |

## Agentic Security Mini-Project Suite (`benchmark/agents/cases.json`)

- Total hand-labelled agent cases: **55**
- Splits: heldout: 12, heldout2: 13, heldout3: 12, tuned: 18
- Languages: js: 16, py: 39

## First-Run Advisory Recall Record (`benchmark/recall_firstrun.json`)

| Split | Measured | Repositories | Locations | Matching Rule | Any Finding |
| --- | --- | ---: | ---: | ---: | ---: |
| tuned2 | 2026-12-02 | 46 | 47 | 3 | 3 |
| heldout2 | 2026-12-02 | 41 | 42 | 1 | 1 |
| heldout3 | 2026-12-08 | 23 | 23 | 1 | 1 |

## VibeAudit 1.0 Release Gate

Status summary: **9/12** code/CI gates implemented; **3/12** external human/validation gates remaining.

| ID | Gate | Status | Evidence / Blocker |
| --- | --- | --- | --- |
| G01 | All legacy stable rules revalidated or demoted | `blocked_external` | 77/95 stable rules carry legacy evidence; queued in benchmark/validation_queue.json |
| G02 | Independent blind benchmark labelling completed | `blocked_external` | External annotator blinding kit ready (tools/labelling_kit.py, docs/LABELLING.md); Issue #50 open |
| G03 | Filesystem TOCTOU protections implemented and tested | `implemented` | Dir-FD / parent-pinned read & atomic replace (store.py, mcp_server.py, fix.py) + tests/test_fs_toctou.py |
| G04 | Parser-mode consistency verified | `implemented` | tests/test_parser_parity.py + parser_modes/parser_warnings in all reports |
| G05 | Agent attack paths distinguish capability from evidence | `implemented` | Strict data_flow_evidence / plausible_path / capability_combination separation + tests/test_agent_evidence_tiers.py |
| G06 | All critical scanners have regression and negative tests | `implemented` | test_phase1_precision, test_precision_max, test_ts_semantic_gaps, test_rule_mutations |
| G07 | Automatic fixes pass regression tests and safe rollback | `implemented` | Worktree isolation, pinned rollback_detailed(), test_phase4_fix_validation.py, test_fs_toctou.py |
| G08 | All documentation and rule counts generated from source | `implemented` | 6 doc/manifest generators enforced via --check and tests/test_docs.py |
| G09 | Linux, Windows and macOS security tests pass | `implemented` | CI matrix covers ubuntu-latest, windows-latest, macos-latest with TOCTOU & MCP confinement tests |
| G10 | Clean installation and package smoke tests pass | `implemented` | .github/workflows/release.yml + publish.yml post-release smoke verification |
| G11 | Published benchmark includes precision, recall and confidence intervals | `implemented` | 95% Wilson CIs + held-out/tuned precision + first-run recall in release_artifacts.json |
| G12 | External security review completed | `blocked_external` | Requires independent third-party security review before unconditional 1.0 release |

## Artifact Checksums (LF-normalized SHA-256)

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `benchmark/corpus.json` | 78386 | `ecb414e32a78494f3d22357c75b4b6f008461b6a38d454d6af5ca1cf60834eed` |
| `benchmark/results.json` | 187687 | `bcf8d8e00d25c315753a8549c38564299b9dce22a6ce4abe1cdb8f7b3cf3819a` |
| `benchmark/recall.json` | 86865 | `61a96a11d8bdd02bcdc94dd396e9eb3092a20a42e57cb9f17d681bc521b14adf` |
| `benchmark/recall_firstrun.json` | 2473 | `d11c4f7a2388dbc1adc0d7e44a6c0be207892ebe6d5766862d17f8af0e3152d6` |
| `benchmark/validation_queue.json` | 23041 | `948b90c4d08d3a61b3a5946e8f52581c465610ca6518c9c81809ec131ce6f58f` |
| `benchmark/precision_by_language.json` | 53541 | `6415d79ea68df7a803bc830d7d205e5285de9bb5eb32c86a17784998988e2af2` |
| `benchmark/agents/cases.json` | 10393 | `7b3359a812221e44148a713e593d7482e5826fdae6b72ad74bf377acfad87249` |
| `STABILITY.md` | 16157 | `09fd4b6404fd236ba8cd29eadcfed0864f6bb3842b41b5be6c9f1265fd8c8846` |
| `docs/RULES.md` | 205152 | `87903a58b6d30660811c88682058ae27b1f1fc697885d2dee05688d1662c6a0e` |
| `docs/PRECISION_DASHBOARD.md` | 6180 | `cd42b276c702c05c09c34e5e37e404d61a0a3c20705c6e1f2c67960d258aff29` |
| `docs/VERIFY_COVERAGE.md` | 5025 | `462203f28cb015bb3073e6c6aa4e7d6335d6b99c4d0615f2d5741abddd3f8a85` |
| `docs/PROJECT_OVERVIEW.md` | 21658 | `69770c9ca9c8ad6fb9370ca683e5c2b30dbfb995f91b7a02f930d37fe598cb7f` |

## Offline Verification Commands

```bash
python tools/gen_rules_doc.py --check
python tools/gen_verify_coverage.py --check
python tools/gen_project_overview.py --check
python tools/precision_dashboard.py --check
python tools/release_manifest.py --check
python tools/validation_programme.py --format summary
python tools/labelling_kit.py verify --input benchmark/labels
python tools/check_ascii.py
```
