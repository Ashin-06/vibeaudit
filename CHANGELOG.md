# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.33.0] - 2026-12-28

### Added
- Shared Python semantic IR (`src/vibeaudit/ir.py`) with class/instance/annotation/factory type resolution, chained attribute call resolution (`self.runtime.submit_tool_call`), and transitive route effect summaries (`database_write`, `security_state_write`, `external_network`, `filesystem_write`).
- Interprocedural taint call depth raised from 3 to 6 (`CALL_DEPTH = 6`) with resolved/unresolved call statistics (`coverage.call_graph`) and Pydantic/framework-managed request body detection (`Route.body_params`, `Route.writes_data`, `Route.effects`).
- Separate 3-part assessment reporting in terminal, JSON, SARIF, Markdown, and HTML outputs: `finding_score`, `analysis_coverage`, `verification_confidence`, and `assessment_status` (`verified`, `partial`, `provisional`, `failed`), with an explicit warning when a `100/100` finding score is not a verified security certification.
- Deterministic per-analyzer execution ledger (`coverage.analyzers`) and verification counters (`meta.verification.analyzers_executed`, `analyzers_failed`, `calls_resolved`, `calls_unresolved`).
- Three new analysis modules (`statescan.py`, `cryptoscan.py`, `racescan.py`) and a stdlib-only dynamic verification helper module (`mlverify.py`: `verify_unlearning_counterfactual`, `verify_safety_basis`, `verify_tokenizer_conformance`, `verify_voice_negation`).
- 15 new preview rules (268 total: 95 stable, 173 preview): `TRUST006` (untrusted security-context override), `TRUST007` (weak HMAC binding or authority conflation), `TRUST008` (check-then-mutate race on shared state), `CTL006` (fail-open security fallback), `CTL007` (initialized security control bypassed), `MCP009` (MCP tool fallback fabricates success), `AUTH033` (caller-controlled authorization header forwarded), `AUTH034` (capability token consumed without expiry check), `REL030` (unverified aggregate commit status), `REL031` (sibling transition skips required guards), `REL032` (DAG edge builder lacks cycle detection), `REL033` (stale recovery snapshot or alert state), `DATA028` (immutable ledger entry overwritten silently), `DATA029` (SSD overwrite-shredding claim), and `LLM039` (approximate tokenizer fallback).
- Local regression gate (`python tools/release_gate.py --local`) covering scoring/effects, Specter/PipeFence/ChannelSeal/NeuroRevoke regressions, and mutation resilience.
- `vibeaudit map` (preview): a compact map of a repository for AI assistants and people. A Markdown overview within
  `--budget` tokens, `--symbol`, `--file` and `--path A B` for one question, and the whole graph as JSON with a schema.
  Every link has a file and a line and says whether it was resolved or is a guess. The MCP server has the same as
  `repo_map`, `map_symbol`, `map_file` and `map_path`. Measurements and known misses are in `docs/USAGE.md`.
- `vibeaudit sbom`: a software bill of materials from manifests and lockfiles (npm, pnpm, Yarn, Bun, PyPI, Go, Cargo,
  Composer, RubyGems, Pub, NuGet, Gradle including `*.versions.toml` version catalogs, Maven) as CycloneDX 1.6 or SPDX 2.3 JSON, with purls, hashes, licences and the
  dependency graph where the lockfile has them. Offline and reproducible; unresolved versions are marked, not guessed.
  `--osv` adds known vulnerabilities.
- `vibeaudit sbom diff OLD NEW`: added, removed and changed components, licence changes and new vulnerabilities, with
  `--fail-on` for CI.
- `vibeaudit cbom`: a cryptography bill of materials in CycloneDX 1.6, with weak and quantum-vulnerable use marked for
  migration planning. It never contains key material.
- Supply-chain rules, experimental: DEP010 lockfile without integrity hashes, DEP011 lockfile out of step with the
  manifest, DEP012 locked package from an unexpected source, DEP013 dependency confusion, DEP014 suspicious install
  script, DEP015 unpinned workflow image or changed action pin, and DEP016 publisher and provenance risk signals (only
  with the new `scan --risk-signals`, which uses the network).
- `docs/SRS.md`: the requirements for every command and output, with the test or CI job behind each one and the gaps
  named. `docs/COMPATIBILITY.md`: what is stable, how something is deprecated, and supported Python and OS versions.
  `docs/READINESS.md`: the release checklist with evidence and open items. Tests fail when cited evidence is gone.
- CI installs the wheel, the sdist and the npm wrapper into empty environments on Windows, macOS and Linux and runs a
  first scan, every report format and the exit codes (`tools/smoke_install.py`); the container image gets the same checks.
- `tests/public_contract.json` records the public commands, flags, rule IDs, report formats, configuration keys and JSON
  fields; a test fails when one disappears. `python tools/public_contract.py --write` extends it at each release.
- One coverage summary in every report (terminal, JSON, SARIF, HTML, Markdown, prompt, JUnit, compliance, studio and MCP):
  percent of source files analyzed, unsupported file types, parser failures, time limits, unreadable files, routes whose
  handler was not found, and generated, vendored or excluded files. In JSON it is `coverage.summary`, also in the shipped
  schema. An incomplete scan never prints the same headline, "No findings" line or green badge as a complete one.
- `handler_resolved` on every route in JSON: false when the handler's code was not found.
- A source file with a NUL byte, a `package.json` or `pyproject.toml` that does not parse and a folder that cannot be
  listed are unknown surface now; they were skipped without a word. A failed external scanner makes the coverage partial.
- `vibeaudit fix` says how far each written fix was checked: `validated` (the finding is gone and code was run that shows it), `pattern-removed-only` (the scanner no longer reports it, nothing more is known) or `failed` (rolled back). It compares the findings of the whole project before and after: the finding must be gone, nothing new may appear in any file, and no other recorded path may reach the same sink. `--test` also runs before the fix.
- `vibeaudit fix --report FILE`: the result of the run as JSON (`src/vibeaudit/data/fix-report.schema.json`).
- `confidences` on every finding in JSON, SARIF, HTML and `vibeaudit explain`: detection, exploitability and remediation, each with its basis, `unknown` without evidence and never merged. `confidence` is unchanged.
- `vibeaudit compare A.json B.json`: new, fixed, moved and unchanged findings between two reports.
- `vibeaudit test-rule RULE SAMPLE`: whether one built-in or plugin rule fires on sample code.
- `vibeaudit validate`: checks the configuration, policy file, plugins and rule metadata without scanning.
- `vibeaudit policy check`: checks a project or a report against `.vibeaudit-policy.toml` (allowed severities, required rules, minimum coverage) and exits 1 when it is broken.
- A behaviour test for every fixer: a small app runs before and after its fix and must do the same thing.
- `vibeaudit mcp-test`: starts your own stdio MCP server in a temporary folder with a minimal environment, calls its
  read-only tools (others only with `--tool` and, if they could write, `--allow-writes`) and reports schema
  violations, path and resource boundary escapes, planted fake secrets in output, instructions aimed at the model,
  unexpected TCP connections, crashes, hangs and leftover processes. Each result is `dynamically-confirmed`,
  `not-reproduced`, `not-tested` or `static-suspicion`. It is a test harness, not a sandbox.
- `vibeaudit agents --security`: one report on permissions, tool execution, prompt injection, memory and retrieval
  poisoning, cross-agent trust and exfiltration paths, as text, JSON or HTML. `vibeaudit agents --simulate TOOL` lists
  what an agent holding that tool could read, change or send.
- Post-release verification jobs automatically pull and smoke-test every published release artifact from its live
  registry: PyPI (`publish.yml#verify-pypi`, including `--help` and `sbom`), GHCR (`release.yml#verify-docker` under
  `--read-only --cap-drop ALL`), and npm (`release.yml#verify-npm` via `npx`).
- The tools of `vibeaudit mcp` carry `readOnlyHint: true`.

### Changed
- A scan in the terminal ends with what matters most, what was not covered and one command to run next. It prints the
  why and fix once per rule, and lists medium, low and non-gating findings with their location only; `vibeaudit explain`
  and every report keep the full text. JSON, SARIF and the other report files and the exit codes are unchanged.
- A scan that exits 1 because of findings says so, and names `--fail-on`.
- `vibeaudit init` writes a GitHub workflow that runs the pinned PyPI release with pipx. The earlier one used the action
  by tag, which vibeaudit's own CFG010 reported in the first scan.
- README quickstart: three commands to a first result, with the fix for `externally-managed-environment`.
- `vibeaudit watch`, the language server and studio read the settings again when the config file changes. `watch` also
  re-scans after `git add` and `git rm --cached`, and when an ignored `.env` or an excluded lockfile it looked at changes.
- Outside a git repository, `.env` files in excluded, dependency and build folders are no longer reported (as in one).
- File paths in SARIF are percent-encoded, as the format requires (`app/%5Bid%5D/page.tsx`).
- `vibeaudit fix --apply` checks what it wrote and rolls back on failure without `--verify`, so it can now exit 1. `--no-verify` gives the old behaviour.
- `vibeaudit fix --apply` asks before writing a high-impact fix (AUTH011, BE016, BE012, BE013, DATA004) and leaves it out where there is no terminal. Scripts that relied on these being written need `--approve RULE` or `--approve all`.
- The type check after a fix runs the project's own `tsc` from `node_modules` only with `--allow-exec`.
- The MCP probe, `mcp-pin` and `mcp-diff` give a server half a second to exit after its input closes before ending it.
  On Windows a server named without a path or extension, such as `npx`, is now found.

### Fixed
- The AI-BOM (`-r aibom`) is valid CycloneDX again: MCP servers are listed under `services`. It is also reproducible, and
  names the project folder instead of its absolute path.
- Findings pointed at `vibeaudit exploit`, a command that does not exist; it is `vibeaudit test-exploit`.
- Errors for a missing path, an unknown flag, an unknown rule in `explain`, a missing MCP lockfile and `--diff` outside a
  git repository say what to do next.
- JavaScript and TypeScript: a file or shell function imported under another name (`import { exec as run }`,
  `const { readFile: load } = require("fs")`) is checked like the original.
- Fewer JavaScript and TypeScript false positives: a NestJS parameter behind `ParseIntPipe`, `ParseUUIDPipe` and the like
  is not free text; `name.replace(/[<>:"/\\|?*]/g, "_")` cleans a file name; a helper is not reported when every caller
  that passes request data sanitizes it first; and AUTH001 stays quiet on a Next.js route when the app's middleware covers
  the path and turns every caller without a session away.
- Commands suggested by a scan work for people who run vibeaudit through `npx`.
- VS Code extension auto-resolves the `vibeaudit` language server (`PATH`, standard user script directories, and `python -m vibeaudit lsp`) instead of failing with `spawn vibeaudit ENOENT`, prompts with Retry/Open Settings when missing, and adds a glob selector fallback for `.vue`, `.svelte`, `.kt`, `.kts`, `.ex`, and `.exs` files when third-party language extensions are absent.
- The scan cache returned old findings when only something outside the listed files changed: a `.env` added to or removed
  from git, a git-ignored `.env` copied into a Docker image, a binary or excluded lockfile, an excluded file an import
  resolves to, refreshed package or model lists.
- A folder replaced by a link out of the project, before or during the scan, was read through the link.
- Workers that read different versions of a file edited during a parallel scan mixed them in one report; the files are
  scanned again in one process.
- Monorepo mode reported the coverage of its first package only, so `--fail-on-partial` missed gaps in the others.
- Monorepo mode reported `attack_paths`, `attack_graph`, `ai_risk_profile`, `languages`, `suppressions` and
  `verification` counts from its first package only, silently dropping attack paths and metadata from all other
  packages. Findings' evidence paths are now prefixed per package, attack paths and the attack graph are computed
  across every package with matching merged fingerprints and package tags, and cross-package false pairing is avoided.
- A plugin returning a malformed finding, or calling `sys.exit()`, ended the whole scan. The finding is dropped and
  reported as an internal error.
- File names and code with escape sequences or line breaks could recolor, clear or forge lines of the terminal, text,
  Word, PDF and prompt reports, and break Markdown. In a git repository, files whose names are not UTF-8 were not scanned.
- A folder the user may not open stopped the whole scan on Linux and macOS.
- Findings that share rule, file and line have a fixed order; Ctrl+C during the first scan of `vibeaudit watch` ends quietly.
- The REL001 fix broke `requests.get(u).json()` by adding `timeout=10` to `.json()` as well, and REL001 reported `.get()` on the decoded response as a request without a timeout.
- `vibeaudit fix --verify` rolled a good fix back when another finding sat on the line it rewrote.
- `vibeaudit mcp` ended when a client sent a malformed root (`file://[x`, `~nosuchuser`, an overlong path) or, on
  Linux and macOS, a byte that is not UTF-8. On Windows, paths with non-ASCII characters sent as UTF-8 were misread.
  Overlong paths and unsaved content with lone surrogates returned an internal error.
- The MCP probe, `mcp-pin` and `mcp-diff` read only the first page of `tools/list`, so a server could hide tools on the
  next one. A server with more than one page needs to be pinned again.
- The MCP probe missed instructions in a tool's title, annotations or output schema, in the server's `instructions`,
  and after the first 100 schema properties.
- A child process that outlived its MCP server kept the probe waiting until it ended; on Windows it was never stopped,
  nor was a child in its own session on Linux.
- Escape sequences and line breaks in an MCP server's tool names, descriptions and errors are no longer printed raw.
- Supply-chain and PHP false positives: multi-line YAML flow mappings in Prettier-formatted `pnpm-lock.yaml` preserve integrity hashes (DEP010), unresolved npm Arborist workspace/optional entries without a `resolved` URL no longer trigger DEP010, legacy official-registry `http://` entries with integrity hashes no longer trigger DEP012, PHP dev-server static pass-through routers (`server.php`) no longer trigger BE006, and `forUser($user)` helpers are recognized as ownership scoping.
- Improved missing-auth, ownership, and file-path traversal coverage: Django plain class-based view mutations (respecting `@method_decorator` and URL-wrapped auth), Express chained `router.route(...).all(...).delete(...)` handlers, tRPC `publicProcedure` mutations and `input.*` IDORs, JS/TS HTTP MCP servers bound to `0.0.0.0` without auth (MCP007), Drizzle/TypeORM/Sequelize/SQLAlchemy/Prisma IDOR queries and JS `this.get(...)` workspace-scope checks (AUTH003/AUTH028), plus `pathlib.Path`, `shutil`, `io.open`/`codecs.open`/`aiofiles.open`, `send_from_directory`, `fs/promises` alias imports, `path.relative` guards, Go `os.Rename`, and `os.fspath`/template-literal prefix checks (BE006).

## [0.32.0] - 2026-12-15

### Added
- Per-route authorization model (`src/vibeaudit/authzmodel.py`, experimental): for each route handler (FastAPI, Flask, Django function views, Express, Next.js route handlers, Go/Gin with GORM) the records it loads or changes by a request id, whether the query is scoped to the caller or a tenant, and the role and ownership checks that guard it; shown as the `authz` column of `vibeaudit routes`. Three rules report its inconsistencies with evidence lines: AUTH030 a record reached by a request id without the owner or tenant scope that sibling handlers on the same model use, AUTH031 ownership checked on one record while a record of another model is changed, AUTH032 a delete handler without the role check most sibling actions on the model have.
- Flow traces: every data-flow finding carries its full source -> propagation -> sink trace, as `trace` in JSON, `codeFlows` in SARIF (with `kinds` per step) and a list in the HTML report. Python records assignments, container adds, loops and calls in its taint engine; the regex engines (JavaScript and TypeScript, Go, PHP and others) get a backward slice over the enclosing function's assignments.
- `tools/benchmark.py report` and `tools/heldout.py` count a trace-hit column beside the strict sink-line recall: a labelled location also counts when it lies on a matching finding's trace. Strict stays the headline number.

### Changed
- Large repositories scan 2-5x faster: each Python file is parsed once and shared between analyzers, regexes skip
  files that cannot match, files are read in parallel and project checks are split across workers.
- `--jobs` now defaults to auto (up to 4 processes).
- The PHP request-helper step and the JavaScript LLM-call check look names up instead of running one regex per name.
  A full dolibarr scan went from 2,776 s to 386 s.

### Fixed
- Big scans silently dropped findings: per-file time limits shared one 30 s deadline, so files late in a step were
  skipped. Every file now has its own budget, project steps get a budget that grows with the repository, and a file that
  still runs over is listed as `unknown surface: timed out`. Large repositories can report more findings than in 0.31.0.
- TRUST001, TRUST002, TRUST004 and TRUST005 false positives found by scanning the full clean corpus: routes guarded by
  middleware or a Next.js `proxy` matcher, guard-named dependencies, printed operator tokens, local variables and
  browser-side code.
- QA005 reported extra findings in parallel scans compared with a single-process scan.

## [0.31.0] - 2026-12-14

### Added
- Voice-AI rules (experimental, `src/vibeaudit/voicescan.py`): VOICE001 speaker match used as authentication with no other factor, VOICE002 replayable voice authentication (no nonce, challenge or timestamp), VOICE003 voice enrollment or replacement without auth, VOICE004 speaker decision with no liveness or anti-spoof check, VOICE005 static consent or challenge phrase, VOICE006 voice data (embeddings, voiceprints, transcripts, recordings) returned by id without an owner filter, VOICE007 unauthenticated TTS, STT or voice-clone endpoint, VOICE008 transcript pasted into an LLM prompt or fed to a code-running agent. `vibeaudit verify` probes VOICE003 and VOICE007 (auth) and VOICE006 (IDOR). `benchmark/voice_external.json` labels 29 flaws by function in 19 public voice-AI repositories by other authors (5 of them clean), scored by `python tools/voice_external.py` with function-level matching instead of a line window.
- `vibeaudit fix --prove`: a regression test with each deterministic fix (pytest, or jest or vitest for JavaScript and TypeScript), run in a temporary directory on the original code, where it must fail, and on the fixed code, where it must pass. Each fix is reported as proved, not-proved or no test template; with `--apply`, unproved fixes are not written and proved tests are added. Running the test runner needs `--allow-exec` or a yes at the prompt. Templates cover REL001, BE011, BE012, BE013, BE016 and AUTH011 (list in docs/USAGE.md).
- `vibeaudit claims`: security claims in the README, SECURITY.md and docs (single-use, tamper-evident, never leaves the server, encrypted at rest, rate limited and five more) checked against tests, code patterns and findings, and reported as supported, unsupported or contradicted. A contradicted claim is also a `scan` finding, `CLM001` (experimental).
- Dependency reachability: DEP004 and DEP009 findings carry `dependency_reachability` (`reachable`, `unreachable` or `unknown`) from the project's imports, and from the affected functions where the advisory names them (Go vulndb symbols, RustSec functions). Unreachable lowers the priority one step; the finding is still reported and still gates.
- `vibeaudit attest REPORT.json` writes an in-toto Statement v1 with a SLSA-style verification-summary predicate in a DSSE envelope: the commit, the vibeaudit version, the data bundle hash, the `--fail-on` policy and PASSED or FAILED. It signs with your own SSH key (`--sign ssh --key`) or sigstore through cosign (`--sign sigstore`), else writes it unsigned and says so. `vibeaudit attest verify FILE` checks the envelope and signature ([docs/ATTESTATION.md](docs/ATTESTATION.md)).
- India compliance mappings, marked indicative: `compliance:dpdp` (DPDP Act 2023 and DPDP Rules 2025), `compliance:cert-in` (CERT-In Directions 2022), `compliance:rbi` (RBI Cyber Security Framework in Banks, Annex 1) and `compliance:sebi-cscrf` (SEBI CSCRF 2024), each citing the section, direction or area.
- `scan --verify-secrets` (opt-in, command line only): one read-only identity call per committed GitHub, OpenAI, Stripe, Slack or AWS key to the provider's own API, reported as `secret_validity` active, inactive or unknown with rotation steps. Rate-limited and capped; the key is never logged or sent elsewhere.
- docs/LEADERBOARD.md: vibeaudit, Semgrep and Bandit per advisory split and per class, generated by `tools/leaderboard.py` from the committed benchmark data and checked by a drift test. Held-out splits show only totals docs/BENCHMARK.md already publishes.
- Reports list *unknown surface*: files no analyzer could parse, read or understand (Python that does not parse, files over the size limit or unreadable, source in a language with no analyzer such as C or Scala), as `meta.coverage.unknown_surface` (count and list) and a line in the text, Markdown and HTML reports, instead of skipping them silently. Report footers link the new `docs/COVERAGE.md` (rules per language and framework at each maturity level, generated by `tools/gen_coverage.py`, checked by a test) and `docs/LIMITATIONS.md`.
- Release go/no-go: the release workflow runs the full test suite on the tag commit and `tools/release_gate.py`, which stops the release when held-out precision, recall on the tuned advisory splits or clean-corpus false positives regress against the committed baseline.
- CI: a documentation site (`mkdocs.yml`, built with `mkdocs build --strict` and published by the Pages workflow, with the sample report under `sample/`) and a performance budget for a scan of a generated 4,000-file repository (`tools/perf_budget.py`).
- Project files: `PRIVACY.md`, `SUPPORT.md`, `GOVERNANCE.md`, `THREAT_MODEL.md`, `CITATION.cff`, `.github/CODEOWNERS`, and issue templates for feature requests, security reports (sent to private reporting) and missed findings.
- Self-update tiers ([docs/SELF_UPDATE.md](docs/SELF_UPDATE.md)). The signed threat feed has `canary` and `stable` channels: `feed.yml` signs to canary, and `feed-promote.yml` copies the same signed bytes to stable after 3 clean days. `feed-rollback.yml` holds the feed and re-signs the last known-good data when a nightly or benchmark run shows a precision drop or an error spike. A `disabled_rules` kill switch in the feed turns rules off by id. Client: `vibeaudit update --channel`, `--freeze`, `--unfreeze` and `--rollback`, an opt-in `vibeaudit scan --update` (or `VIBEAUDIT_AUTO_UPDATE=1`), and `meta.threat_feed` in every report with the bundle's hash and channel.
- Rule proposals: `propose-rules.yml` runs `tools/propose_rules.py` weekly. It turns nightly and benchmark misses, `false-positive` and `missed-finding` issues, collected feedback and AI, agent, MCP and voice advisories into template-built rule stubs and fixture pairs, and opens them as a draft pull request labelled `proposal`. CI's `proposal paths` job fails a proposal that touches anything but rules, data and fixtures.

### Changed
- Attack graph: findings are linked only by recorded data-flow evidence (taint flow, call argument or return, model output, a named shared store). Same-route findings with no flow are listed as code associations, not path steps. Every edge carries both nodes and locations, the evidence type, a confidence and a verification state. Paths are candidates unless every finding step is `dynamically_confirmed` by `vibeaudit verify`, and are ranked by evidence, reachability, trust-boundary crossings, attacker control, auth bypass and runtime confirmation. The text report now shows these paths instead of the category-based correlation.
- `vibeaudit verify`: results are `dynamically_confirmed`, `dynamically_refuted` (scoped to the listed conditions tested), `inconclusive` (with the exact `missing` prerequisite) or `not_tested` (no probe). Role checks use anonymous, regular-user and admin contexts; IDOR checks owner, non-owner and other-tenant users (`VIBEAUDIT_OTHER_TENANT`, `VIBEAUDIT_ADMIN`); rate limits are probed with a burst and sustained requests (`--sustained-gap`); SSRF with a private address, a private host name and a canary redirect, all local. Evidence keeps each request's context and a redacted curl line. Probes never send an absolute URL. `docs/VERIFY_COVERAGE.md` is the generated rule-to-probe matrix.
- `vibeaudit routes` and Studio: each control (auth, rate limit, validation, owner check) is `present`, `missing`, `unknown` or `conflicting` instead of yes or no. A custom helper whose name looks like a guard makes a control `unknown`, never `missing`; an opt-out next to a guard, a schema check next to raw body reads, or an owner comparison that stops nothing is `conflicting`. JSON rows carry `controls` with each state's `via` and `evidence`; an owner check names its expression, identity source, resource identifier, ownership field and whether it restricts the query. Guards are followed through nested Express routers, mounted middleware, decorators, `Depends`, Next.js middleware matchers and project functions the route uses.
- `public_paths` match on whole path segments in the route matrix: `/public` no longer covers `/public-admin`.
- Stable rules that were grandfathered without 5 labelled held-out findings at 90% are marked **legacy evidence** in `rule_evidence.json`, docs/RULES.md, `vibeaudit rules --format json` and every report (`rule_evidence` on JSON findings and SARIF results). STABILITY.md describes the migration: revalidate on fresh held-out findings, or move to preview. Measured precisions show a 95% Wilson interval from 5 labelled findings, and critical rules aim for 30 to 50.

### Added
- heldout4, a sealed advisory set: 38 vulnerable locations from 38 GitHub security advisories published from 2026-09-15 to 2026-12-08, pinned at the parent of each fix. `python tools/heldout.py heldout4` measures vibeaudit, Semgrep and Bandit on it per class and prints counts only; the reports leave it out, and it must never be used for tuning.
- Authorization-flow rules (experimental), found by following a request-controlled id to the query that uses it rather than by route patterns: AUTH027 a record read or changed by a request id with no owner condition and no check after it, while other queries on the model filter by the caller (Django ORM, SQLAlchemy, Prisma, Mongoose, Sequelize, one hop into helpers; an owner check wrapped in `if record.owner:` counts as missing); AUTH028 a record loaded by id without the workspace or tenant the function was given; AUTH029 a router without the auth middleware its siblings use, a route that skips the access check its sibling routes call for the same parameter, or a raw Starlette/FastMCP custom route with no credential check; MCP007 an MCP server whose auth is off unless configured while it binds to 0.0.0.0. Findings land on the query or mount line.
- tuned3, a tuning split of 19 authorization locations from fixed 2025-2026 advisories (IDOR, tenant isolation, missing auth, MCP tool authorization, RAG ownership), with no advisory or repository shared with heldout2, heldout3 or heldout4; plus 20 traversal, SSRF and injection advisories in `benchmark/tuned3.json`, scored on both the vulnerable and the fixed commit (`python tools/advisories.py tuned3`).
- Framework request sources: Django function and class-based view URL arguments (`self.kwargs`, `self.request.GET`), Flask `request.view_args`, aiohttp `match_info` and `rel_url.query`; Next.js App Router `params`, `request.nextUrl`, NestJS `@Param` / `@Query` / `@Body` / `@Headers`, Hono `c.req.header()` / `c.req.valid()`, Koa `ctx.request.query`; gin `GetQuery` / `QueryArray` / `GetPostForm`, `c.Request.URL...` and echo `c.Request()`, and `*http.Request` methods under any variable name; PHP `request()->input()`, PSR-7 / Slim `getQueryParams()` / `getParsedBody()`, Symfony requests under any name, Yii and Craft `$this->request->getParam()`.
- Sinks: tar extraction without a member filter (`extractall`, `shutil.unpack_archive`) for BE006; Django `extra()` / `RawSQL()` and PHP query-builder clauses built by concatenation (`->addOrderBy($f . ' ASC')`) for BE001; template compilation from a string (BE007) in Jinja2 `from_string` / `Template`, ejs, Handlebars, nunjucks, pug, lodash `template`, Go `template.New().Parse()`, Twig `createTemplate()` and `Blade::render()`; PHP `file_get_contents()` / `fopen()` of a URL is reported as SSRF (BE005); the Laravel translation loader for BE006.
- Sanitizers: `realpath()` / `path.resolve()` followed by a prefix check against the base plus a separator (Python, JavaScript, PHP), Go `filepath.Base`, `filepath.IsLocal`, `IsSubPath(base, p)` and `..` checks, `urlparse(url).hostname in ALLOWED` host allow-lists, Express `res.sendFile(name, { root })`, fetches to the server's own origin (`${getBackendOrigin()}/...`, `${process.env.API_URL}/...`), Django URL kwargs passed to a redirect, and PHP query-builder clauses whose concatenated part is only a column name.

## [0.30.0] - 2026-12-09

### Added
- Trust-boundary rules (experimental): TRUST001 a sensitive route (consent, tokens, revocation, audit, enrollment, keys, roles) without the auth check other routes have; TRUST002 a simulation or demo route on the production app that changes objects the real routes use; TRUST003 a client-sent role, channel, verified, trusted or sensitivity field that decides policy; TRUST004 a signing key that falls back to a per-process random value or a placeholder literal; TRUST005 revocation, consent, audit or token state kept only in memory. A voice ground-truth set (benchmark/voice_manifest.json, 21 flaws in three apps) with `tools/voice_recall.py`.
- `vibeaudit routes` is a route authorization matrix: every route's auth guard, rate limit (route, router or app level), input validation and owner check, with anomalies such as a route that lacks a guard most routes of its file have. New `--format sarif` and `--fail-on-anomaly`; Studio's routes view shows the same matrix.
- `scan --base REV` reads `.vibeaudit.toml` from the base branch and reports config drift: new excludes, disabled rules, auth helpers, sanitizers and public paths, changed settings, `.vibeauditignore` lines, feedback verdicts and new inline `vibeaudit: ignore` comments on changed lines. `--fail-on-config-drift` fails the build on any of them; the GitHub Action uses `--base` on pull requests and has a `fail-on-config-drift` input.
- docs/LIMITATIONS.md (what vibeaudit does not check; a pass is not a certification), linked from every report footer, and docs/THREAT_MODEL.md for scanning untrusted repositories.
- Rule maturity levels (experimental, preview, stable, deprecated), with per-rule held-out confidence and known limitations, in `vibeaudit rules --format json` and docs/RULES.md. Promotion to stable needs a record in benchmark/promotions.json with at least 5 labelled, fresh held-out findings at 90% precision, checked by a test (STABILITY.md).
- `mcp-pin` pins provenance: the resolved command, a SHA-256 of the executable, the entry-point script and the package lockfile, the container image digest and the environment policy. Drift in any of them fails `mcp-diff` and the new `mcp-pin --check`.
- MCP tool capabilities combine the declared text with the implementation when the server's source is local; `unknown` is reported apart from `none found`, and ambiguous high-impact tools are flagged `needs_review`.

### Security
- `mcp-pin --config` and `mcp-diff` (and `mcp-pin --check`) print every command a config or lockfile asks to start and start it only with `--allow-exec` or a `y` typed at a terminal; without a terminal they refuse and exit 2. Pipelines that run `mcp-diff` need `--allow-exec` now.
- The MCP SSRF check's URL-lead pattern backtracked cubically on long runs of whitespace, so hostile tool code could stall a scan (and hung the CI `stress` job for 6 hours). It is now possessive and linear; the `stress` job has a 30-minute timeout.
- `--no-config` now also ignores the repository's `.vibeauditignore` (scan, monorepo and parallel modes), so an untrusted repository cannot hide files from the scan.
- The MCP server refuses UNC, device (`\\?\`), `//host` and NUL paths before resolving them, and ignores workspace roots on another host, so a tool argument cannot make the server contact another machine; `fix` refuses absolute, drive and UNC finding paths the same way.
- The scan cache is validated on load: absolute, drive, UNC or `..` paths, unknown severities or rule ids, negative lines and non-boolean flags reject the snapshot, and a cached entry can never mark a finding as confirmed by a probe.
- Markdown reports escape HTML, link and table syntax from scanned code and file names; JUnit and Word reports drop characters XML forbids, so a hostile file name cannot corrupt them.
- Studio holds its lock across a triage write and the rescan, so concurrent triage requests no longer lose each other's `feedback.json` updates.
- README and USAGE warn up front about untrusted repositories: use `--no-config`; `--plugin` executes Python; MCP server commands execute that server's code.
- Feedback can no longer hide critical findings: a fingerprint in `.vibeaudit/feedback.json` hides lower-severity findings only, and does not demote a rule's critical findings to preview, so a pull request that edits the shared file cannot make a critical finding disappear (use an inline suppression or the baseline, which review sees). An accepted risk with no `expires` now lapses 90 days after it was recorded, and every new verdict records who made it (`by`). Protect `.vibeaudit/` with CODEOWNERS so suppressions need a reviewer.
- The MCP server's `validate_fix` tool rejects files outside the project; `vibeaudit explain` strips a literal leading `./` instead of every leading dot and slash.

### Changed
- Fewer false positives in BE002, BE003, BE004, BE008 and BE022, and more aliases followed. BE002 resolves `import subprocess as sp`, `from os import system` and `run = subprocess.run`, reads `["sh", "-c", cmd]` as a shell, accepts an argv list without a shell (where `shlex.quote` no longer clears the program name), and no longer reports shell strings without request data in developer commands (scripts, management, click, artisan and `$argv` scripts, Grunt and Gulp files). BE003 follows `builtins.eval` and `e = eval` and trusts a source file the program reads, an ast-built module and a compiled code object. BE004 follows `from pickle import loads`, and leaves out `shelve.open`, the app's own Redis or cache values and one-off scripts unless request data reaches them. BE008 treats `url_has_allowed_host_and_scheme()`, `is_safe_url()` and exact parsed-host checks as safe, and still reports prefix, suffix, substring and empty-netloc checks (`//evil.com`, `/\evil.com`); in PHP, route-built, same-host, service-returned and ternary targets are safe; in JS, a server action's own argument is not a link source. BE022 no longer reports untainted Cypher whose values travel as `$param` parameters or whose names are backtick-quoted, unless an extracted graph-document type (`node.type`) is formatted in; KQL with `declare query_parameters` is safe.
- `vibeaudit fix --apply --verify --test "CMD"` runs the project's tests after the re-scan and rolls the fix back when they fail; verify prints which checks ran (parse, re-scan, tests) and that type checks, builds and authorization behaviour are not checked by vibeaudit.
- docs/USAGE.md architecture lists the agent and MCP analysis and the current rule and category counts; a test fails when a documented count drifts from the catalogue.

### Added
- `vibeaudit verify --target URL`: one targeted probe per static finding against a running app you own (missing auth, admin routes reached by a regular user, IDOR and tenant isolation with two synthetic test users, path traversal and SSRF toward local canaries, open redirect, CORS, a bounded rate-limit burst). Each finding gets `verification`: `dynamically_confirmed`, `dynamically_refuted`, `inconclusive` or `static`, with redacted request and response evidence. Localhost only unless `--allow-host` names the target host; GET, HEAD and OPTIONS only unless `--allow-writes`.
- Attack graph (`meta.attack_graph`): entry points, auth checks, model output, database and outbound calls and sinks joined into ranked multi-step paths with each step's evidence and verification status, in the JSON and HTML reports and a new Studio view.
- Benchmark credibility: a hidden advisory set, heldout3 (23 advisories in MCP servers, RAG apps, multi-tenant SaaS, payments, auth-heavy apps and monorepos, pinned before their fix, first run recorded); heldout2 is now a development set. docs/BENCHMARK.md gains a per-rule table (TP, FP, precision, labelled count, languages, frameworks, status) and drops F1 where the ground truth is not exhaustive. The Semgrep and Bandit comparison covers every advisory set and reports false positives, run time, and recall by language and class; vibeaudit's figures in it and in the README come from the same generated file as the rest of the report. The reviewer kit exports a blind answer sheet, compares two reviewers with each other, and writes a disagreements file. A weekly workflow runs the whole benchmark.
- `fix` validates JavaScript and TypeScript fixes with a tree-sitter parse of the whole file (JS, TS or TSX grammar) when `vibeaudit[parse]` is installed, falling back to balanced brackets with a note saying so; `--verify` runs `tsc --noEmit` when the project has a tsconfig.json and tsc, failing only on type errors the fix added, and lists every check that ran or was skipped.
- Findings carry `verification_status` (`static`, `dynamically_confirmed`, `dynamically_refuted`, `inconclusive`) apart from `severity` and `confidence`, and a `checklist` of verification steps, in the text output, JSON, SARIF, Markdown, HTML, `explain` and Studio. Only a probe result confirms a finding; `exploit --send` results carry `verification` too.
- `tests/adversarial/`: hostile inputs (huge, deeply nested, badly encoded and backtracking-bait files), report injection, symlinks and Windows paths, cache poisoning, Studio auth, validation and concurrency, MCP argument fuzzing and path boundaries, and `--no-config` isolation.
- Guards that look right but let the attack through (no new rule ids), from the tuned2 advisory misses. BE006: a resolved path confined by a string prefix check against the base without a trailing separator (`startswith`, `startsWith`, `str_starts_with`, `strpos(...) === 0`, `substr(..., strlen(...))`, `strings.HasPrefix`), so a sibling folder named like the base passes. BE005: a URL allowlist regex that ends right after the host name (`^https?://allowed\.example` accepts `allowed.example.attacker.net`). AUTH016 (preview): a record's tenant id compared with the current user's with no null check, so a user without a tenant matches every record without one. PHP: the value a Symfony form `DataTransformer::reverseTransform()` receives is form input.
- Logic-flaw rules (experimental), from flaws an audit found in three FastAPI audio services after a clean scan: DATA025 a route returns expected_*, secret, signature, hmac, embedding or voiceprint fields (a dict key, or a returned model resolved through the function's return type); REL025 a request field (generations, population_size, a duration, a rate, a prompt) with no ge/le or max_length; REL026 an upload decoded with librosa, soundfile, av, PIL or zipfile with no duration, pixel or member cap; AUTH025 revoke, delete or update by an id from the request body with no owner comparison; AUTH026 a random id under 64 bits (uuid4().hex[:8], token_hex(4)) used as a token, challenge or consent id; DATA026 an unauthenticated /health or /status route that returns user or speaker inventories; REL027 json.loads, model_validate_json or JSON.parse on request input outside try/except; DATA027 an evidence or custody hash over decoded samples instead of the uploaded bytes; REL028 a model built on every request (from_pretrained, load_model, torch.load, WhisperModel), followed through called functions and classes.
- Review-gap rules (preview), from issues a manual review found in a FastAPI and React agent app that scored 100/100: REL007 a model-calling, payment or create route without the rate limiter its sibling routes use; REL008 a process-local limiter (module-level dict, list, Counter or Map) while the app runs several workers or replicas or another limiter uses Redis; DATA017 a route that loads a soft-deletable record by id and checks the owner but not `deleted_at`/`is_deleted`; API003 (info) one resource served by two route groups under different prefixes; CFG021 session cookies without the Secure flag (`COOKIE_SECURE=false`, a settings default of `False`, `secure=False` with no environment switch); AUTH020 a payment confirmation route that marks an order paid without a signed provider webhook or a provider lookup; QA015 (info) integration or e2e tests that CI excludes or never runs.
- Text and Markdown reports end with a note on what static analysis cannot prove (runtime jailbreaks, live database authorization, deployed configuration) and where dependency CVEs come from (OSV during the scan; pip-audit, npm audit or OSV-Scanner for a full audit). The README has the same section.
- `vibeaudit impact --base REV` (preview): a PR security impact report as markdown for a PR comment or JSON. It scans the base revision through `git archive` and the current tree, and names each security control removed from a function (authentication, authorization, owner or tenant filters, rate limits, approval, signature and CSRF checks) with its prior line, routes that lost authentication, new unauthenticated routes, new external capabilities, new agent or MCP tools, dependency changes, and new and resolved findings. `--fail-on-weakened` exits 1 when a control was removed.
- Hallucinated security-control rules CTL001-CTL005 (preview): checks that always pass, sanitizers that return their input, authorization flags hard-coded to true, checks that can never run, and auth middleware defined but never used. Python and JavaScript/TypeScript.
- Security test-quality rules TQ001-TQ004 (preview), reported in test files: authorization mocked to always pass, auth tests without a negative case, security tests that assert only the status code, and refused-write tests that never check the data is unchanged.
- MCP security rules MCP001-MCP006 (preview, new `mcp` category) after the MCP security best practices: token passthrough to a downstream API (MCP001), servers installed from an unpinned git ref, URL or untagged image (MCP002; DEP007 no longer reports git and URL sources), privileged tools on an HTTP-reachable server with no authorization (MCP003), state loaded by a model-supplied id with no owner check (MCP004), SSRF through a tool's URL argument (MCP005), and one server combining shell, file write and network access or a container mounting `/` or home (MCP006). Python (FastMCP, `mcp`) and TypeScript (`@modelcontextprotocol/sdk`) servers.
- Agent registration graph (`vibeaudit agents`, LLM029, LLM030): agents are found where they are built and linked by where their context flows: OpenAI Agents SDK handoffs and agents used as tools, LangGraph `ToolNode`, `bind_tools`, `create_react_agent` and supervisors or swarms, CrewAI delegation (`allow_delegation=True`, hierarchical crews) and task context, PydanticAI toolsets, and a tool that runs another agent. Tool lists are followed through list variables, toolsets and factory functions (`def get_tools(): return [a, b]`), and a plain function in a tool list counts as a tool. A chain starts only where untrusted content enters, so an agent that hands work to a reader is not reported for what the reader reads. `vibeaudit agents --format json` lists the agents, their tools and handoffs. New held-out fixtures (benchmark/agents, split heldout2) were written before the graph; their first run is kept in benchmark/agents/firstrun.json.
- Agent security graph v2 (`vibeaudit agents`, LLM029, LLM030). Tools have qualified identities (module, scope, name, line), so two tools with one name in different modules, factories or classes no longer merge; tool lists resolve through the file's own definitions and its imports (aliases, `module.name`, star imports, re-exports, namespace imports of a tool collection), and names that cannot be traced are listed as `unresolved` instead of matched by name elsewhere. Edges have kinds: `can_invoke` and `delegates_to` give an agent another agent's tools, while `returns_context_to` (agent-as-tool and delegated results, task context, CrewAI sequential task order) and `shares_memory_with` (CrewAI `memory=True`, one store or checkpointer) only carry context; a chain through them names the context flow instead of treating the other agent's tools as inherited. CrewAI delegation is one-way (the delegating agent gets the other's tools, not the reverse). Per agent, `--format json` lists the credentials (environment keys) its tools read, its privileges and privilege escalations where a lower-privilege agent's input reaches a higher-privilege agent; `vibeaudit agents --tree` prints supervisor -> agents -> tools with sensitive resources and risks. JavaScript/TypeScript agents are linked to their tools: Vercel AI SDK `generateText`/`streamText`/`generateObject`/`streamObject`, `new ...Agent({ tools })` (`ToolLoopAgent`) and LangChain.js `createReactAgent`, with object, array, variable and imported tool collections (no JS/TS handoff or delegation edges). Chain evidence carries `discovery: "heuristic"` and a `tier` (`capability_combination`, `plausible_path`, `data_flow_evidence`); LLM030 is worded as the capability warning it is. Also: a `TavilyClient` or Serper search counts as untrusted content, a bare `writeFileSync(...)` as a file write, and `os.environ["KEY"]` with a fixed key no longer as a model-chosen secret read. New held-out fixtures (split heldout3) were written before the change; their first run is kept in benchmark/agents/firstrun.json, and heldout2 numbers are now reported as development results.
- LLM033 (preview): a signed-in route filters its vector search, but not on the signed-in user: the owner or tenant id in the filter comes from the request, a project filter helper's body never uses the user (its name is not trusted), or documents are stored with an owner field that the search never checks. LLM010 also covers LangChain.js `similaritySearch` and `asRetriever`.
- Persistent agent memory rules (preview, OWASP Agentic ASI06): LLM034 memory shared across users (a LangGraph store, mem0, Zep, Letta or chat history keyed by a fixed namespace, with no user id, or by a value from the request), LLM035 untrusted content (tool output, fetched pages, retrieved documents, or model output steered by them) saved to long-term memory without an untrusted marker or a review of the stored value, and LLM036 a signed-in route reading memory under a key from the request or from a helper that never uses the signed-in user.
- `vibeaudit mcp-pin` and `vibeaudit mcp-diff`: pin a SHA-256 of every complete MCP tool definition plus the server name and version in `mcp-manifest.lock.json` (from a command or a client config; starting a server runs its code, `--container` isolates it), with declared capabilities kept apart from a `review_status`, then report added, removed, duplicated or changed tools, newly dangerous capabilities (shell, file write, network, payment) and tool-name shadowing across servers of one config; `mcp-diff` exits 1 on any change. Servers started by `mcp-pin`, `mcp-diff` and `probe --mcp-cmd` get a minimal environment (`--env NAME`, `--inherit-env` to widen it), and on POSIX the whole process group is stopped even after the server itself exits.
- Persistent agent memory rules (preview, OWASP Agentic ASI06): LLM034 memory shared across users (a LangGraph store, mem0, Zep, Letta or chat history keyed by a fixed namespace, with no user id, or by a value from the request), LLM035 untrusted content (tool output, fetched pages, retrieved documents, or model output steered by them) saved to long-term memory with no provenance marker or review, and LLM036 a signed-in route reading memory under a key from the request or from a helper that never uses the signed-in user.
- More sources and sinks, from the tuned2 advisory misses (no new rule ids). JavaScript/TypeScript: MCP and agent tool handler arguments (`server.tool(...)`, `registerTool`, `setRequestHandler(CallToolRequestSchema, ...)`, `tool({ execute })`, `DynamicTool`) are model-chosen input, reported as LLM005 where they reach a sink; `promisify(exec)` aliases, shelljs `exec`, and `[shell, "-c", cmd]` argument vectors (spawn, Docker and Kubernetes exec APIs) are shell sinks (BE002); an MCP OAuth client opening the server-supplied authorization URL with the `open` package, which runs it through a shell on Windows, is BE002; Markdown rendered with `rehype-raw` and no `rehype-sanitize` is FE001. A shelljs command built from an argument of the enclosing function is reported as a library entry point. Python: `http.server` request handlers (`self.path`, `self.headers`, `self.rfile` in `do_*` methods) and low-level MCP `@server.call_tool()` handlers are sources. Advisory recall (matching rule within 3 lines): original set 7/17 to 8/17, tuned2 3/47 to 8/47, heldout2 1/42 to 6/42 (heldout2 measured only as this number); held-out stable precision is unchanged at 95.7%, and the 3 new corpus findings (nodejs-whisper) are true positives.
- Python taint is followed into methods called on class instances (`runner = Runner(...); runner.run(x)` and `Runner(...).run(x)`, for local or imported classes) and through `f(*args)` when the tuple is built in the same function. A path-confinement helper such as `safe_path(p, root)` no longer counts as a sanitizer when its root comes from the request or the model. Advisory recall is unchanged (these flows end at sinks more than 3 lines from the fixed lines); the 5 new corpus findings (vibe-trading: the write and edit file tools, and runner logs written under a model-chosen `run_dir`) are true positives, and held-out stable precision is unchanged.
- `vibeaudit mcp-pin` and `vibeaudit mcp-diff`: pin a SHA-256 of every complete MCP tool definition plus the server name and version in `mcp-manifest.lock.json` (read-only `tools/list`, from a command or a client config), then report added, removed or changed tools, newly dangerous capabilities (shell, file write, network, payment) and tool-name shadowing across servers of one config; `mcp-diff` exits 1 on any change.

### Documentation
- 89 more advisory locations for recall (benchmark/recall.json), from published GitHub security advisories in 79 open-source web apps, LLM and agent apps and MCP servers (Python, JavaScript/TypeScript, PHP, Go), each pinned at the commit before its fix and read in the fix commit. They were split by repository with a fixed seed into tuned2 (47) and heldout2 (42) before any miss was studied; the first run is kept in benchmark/recall_firstrun.json. docs/BENCHMARK.md and the README report recall on the original 17 and on each half separately; the Semgrep and Bandit columns for the new set stay pending until the comparison is re-run. The repositories are recall-only (`recall_only` in corpus.json) and do not affect precision or the gate.
- The Semgrep and Bandit precision samples are drawn per tool from sorted findings on the precision corpus, so one tool's sample no longer moves when another tool's findings change.

### Fixed
- MCP rules: a control now suppresses only the finding it protects, not everything in the file. MCP001 follows the token through each function and stays quiet only when the Authorization value comes from a token exchange (directly or through a helper that performs one); an exchange in a comment or in another tool no longer hides a forwarded token. MCP003 counts authentication only on the transport serving the tools (`FastMCP(auth=...)`, middleware on the app or the MCP route) or a check in the tool before its action, not middleware on another route or a bare `authInfo`; an authenticated tool that deletes or pays without a scope or role check is reported at medium. MCP004 needs the caller in the lookup itself (or a check of the loaded record), not a `user_id` that is only logged, an owner id the model passes in, or `current_user` used elsewhere. MCP005 finds the URL by where the argument flows, not by its name, and needs the host check on that same value before the request; a validator that is never called on it does not count. MCP006 parses `--mount=`, `--volume=` and `-v=`, `source=`/`src=`, Windows drives and named volumes, and reports read-only mounts at low.

## [0.29.2] - 2026-12-02

### Documentation
- Every benchmark number in the README and docs/BENCHMARK.md is generated from benchmark/results.json, compare.json and benchmark/agents (headline rule counts and precision, the Semgrep and Bandit table, the training-app table, the agent-chain section), and a test fails when the docs drift from them. This fixes stale copies: 4,291 vs 4,288 labelled findings, 69.4% vs 69.9% held-out precision, DVNA 6/9 (now 9/9; 26/26 against Semgrep 10/26 and Bandit 0/26), and an out-of-date KQL miss note. The two advisory recall figures are labelled by what they count (a matching rule, or any finding, within 3 lines). The first held-out run of the agent-chain fixtures is kept in benchmark/agents/firstrun.json so later tuning cannot replace it.

### Security
- MCP `verify_package` blocks a package npm removed as malware (it could fall through to `ok`) and never returns `ok` for an unknown registry status.
- The MCP server bounds each message while reading it: a client that sends a huge line without a newline no longer makes it hold the whole input before the size check.

### Fixed
- Agent chain analysis (LLM029, LLM030): a guard now protects only the action it guards (an approval step before the call, a path check on the written path, an allowlist on the value used, a sandbox around shell or code), not every action of the tool; `needs_approval=False` is not approval; guards in docstrings and descriptions do not count; a project helper counts as path confinement only when its own code confines the path. Calls resolve to the definition in the same file or the one imported (aliases included), never to an unrelated function of the same name. Chains link tools given to the same agent (`Agent(tools=[...])`, `create_react_agent`, `@agent.tool`, one MCP server); tools whose registration is not found are grouped by package and the finding says so. LLM030 is described as the capability combination it is.
- `vibeaudit regress`: authorization tests (AUTH002, AUTH003) are skipped as INCOMPLETE until `login_as()` and the other user's record are filled in, and fail on 401, so an anonymous request can no longer pass them. SQL injection tests check that `OR 1=1` and `AND 1=2` get the same answer (not only that no SQL error shows); SSRF tests start a local canary server and fail if the app requests it; path traversal tests climb to a canary file the test creates (any OS) instead of `/etc/passwd`. The app under test is the one nearest the finding; two equally near make the test INCOMPLETE instead of testing another service.

## [0.29.1] - 2026-12-02

### Fixed
- The npm wrapper is published as `@ashin06/vibeaudit` (`npx @ashin06/vibeaudit scan .`): npm refuses the unscoped name as too similar to an existing package. The command it installs is still `vibeaudit`.

## [0.29.0] - 2026-12-02

### Fixed
- Agent chain analysis on real code: class-based tools (`class BashTool(BaseTool)` with `execute()`/`_run()`) are found; a query the model writes is caught in any argument (`client.execute(db, query)`); `dict.update()` is no longer a database write; the project's own confinement helpers (`safe_path()`, `sanitize_*()`, `secure_filename()`) count as a guard; reading the app's configuration from the environment is no longer private data, while a file or variable the model names is. On the benchmark corpus: 3,336 tools, one chain, which is real (vibe-trading, web search to `shell=True`).

### Added
- `vibeaudit regress` writes security regression tests from findings, so a fixed vulnerability cannot silently return: pytest with the test client for Flask, FastAPI and Django, `node:test` + fetch for Express and Next.js. Covers IDOR (AUTH003), missing auth (AUTH001, AUTH002), SQL and command injection (BE001, BE002), SSRF (BE005), path traversal (BE006) and reflected XSS (FE001); each test names the finding's fingerprint, and app-specific setup is a marked TODO. MCP gains `regression_test`, and `validate_fix` points to it.
- One evidence shape on data-flow findings (source, sink, flow, sanitizers, reachability) from the Python and JavaScript scanners, carried in JSON and SARIF (`codeFlows`), shown as a `source -> sink` line in Markdown, HTML and `explain`. Findings of one rule that reach the same sink are merged, and attack paths prefer a traced model-output flow. See docs/USAGE.md "Evidence on data-flow findings".
- Agent chain analysis (`agentmap.py`) and `vibeaudit agents`: a whole-project inventory of agent tools (Python: LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, FastMCP; JS/TS: Vercel AI SDK, MCP servers, LangChain.js) with what each tool can do, whether the model chooses its arguments (followed into project helpers two calls deep), what untrusted content or private data it reads, and its guards. Two new preview rules report chains with their steps in `evidence.chain`: LLM029, untrusted content (web pages, email, issues, search, retrieved or uploaded documents) that can drive an unguarded shell, code, file-write, database, message or payment tool; and LLM030, the exfiltration trifecta of untrusted input, private data and a model-chosen destination. Measured on 30 new fixtures in `benchmark/agents` (first held-out run: LLM029 3/3 precision, 3/4 recall; LLM030 2/3, 2/2).
- Object-level authorization: AUTH003 now also flags a signed-in route that loads a private record by an id from the request with no owner, user or tenant condition (Prisma, Mongoose, SQLAlchemy, Flask-SQLAlchemy, Django, service-role Supabase).
- `AUTH019` (preview): a role or admin flag read from the request body, query, headers or cookies decides access.
- RAG isolation: LLM010 covers LlamaIndex query and chat engines, Qdrant `query_points`, Weaviate `near_text` and pgvector distance queries, and accepts LlamaIndex `filters=`. `LLM031` (preview): an upload indexed into a shared vector store with no owner or tenant metadata. `LLM032` (preview): retrieved documents placed in the system prompt.

## [0.28.0] - 2026-12-02

### Changed
- Triage memory never lowers a critical finding's confidence, ignores verdicts older than a year, can be turned off with `VIBEAUDIT_MEMORY=off`, and says which file to edit to forget a verdict.
- `probe --supabase`: a table the anon key can read is critical only when it has personal or secret columns (email, phone, address, tokens, user or owner ids); a table with none, such as a product catalogue, is medium with a note to confirm it is meant to be public.
- MCP `validate_fix` no longer calls a fix done when the edited Python or JSON file fails to parse, or when the same rule is newly reported in another file (the code was moved, not fixed). Its verdict now asks for a regression test.

### Documentation
- Recall on DVWA, DVNA and NodeGoat against Semgrep and Bandit: 23/26, 9/26 and 0/26.

### Added
- Express: AUTH003 for a record fetched by an id from the request body and then saved, and FE001 for a request value passed to res.render and printed unescaped (`<%- %>`) by the EJS view. DVNA recall is now 9/9.
- Platform packs: the stack line names the AI app builder (Lovable, Bolt, v0, Replit) and Clerk, Auth.js and Resend. A Next.js `middleware.ts` that calls `clerkMiddleware()` without `protect()` gets a note: Clerk protects no route by default.
- `npx vibeaudit`: an npm wrapper in `npm/` that runs the PyPI release of the same version through `uvx`, `pipx` or a private virtual environment it creates once. The release workflow publishes it when the `NPM_PUBLISH` variable is `true` and an `NPM_TOKEN` secret is set.
- `vibeaudit probe --supabase`: checks a live Supabase project with the public anon key it ships, read-only (GET, `limit=1`). It reports each table that returns rows (critical AUTH005, "confirmed live", column names only), public storage buckets (AUTH006) and an "anon" key that is really a service_role key (SEC009). A remote project needs `--i-own-this-target`.
- AUTH003 reports an unauthenticated GET that reads a private record (document, invoice, order, user, message and similar) by an id from the request. AUTH004 recognises a payment webhook by the provider events it handles (`event.type === "checkout.session.completed"`), whatever its path. AUTH006 reports a SELECT policy `using (true)` on a table with personal or secret columns (email, phone, address, tokens); public catalogues stay quiet.
- OWASP Top 10 for Agentic Applications (2026) tags: agent rules carry `asi` (ASI01 goal hijack ... ASI08 cascading failures) next to `cwe` and `owasp`, in JSON findings, SARIF rule tags and the Markdown and HTML references.
- Reachability priority: every finding gets `priority` P0 to P3. P0 is critical or high and reachable by anyone (inside a route with no auth check and fed by request data, an access-control gap, a key shipped to the browser, or a committed critical secret). Findings are listed P0 first, and the Top 5 shows the priority.
- Agent fix loop over MCP: `fix_prompt` returns a fix brief for one finding (what, why, code, data flow, how to fix) and `validate_fix` re-scans and reports whether the finding is gone and whether the fix added new findings in the file. MCP scan results now include each finding's `fingerprint`.

### Security
- A project's config can no longer hide findings silently. Every scan that excludes files, disables rules or honours `vibeaudit: ignore` comments prints `Config: excluded N files, disabled M rules, K inline suppressions`. On pull requests the GitHub Action now scans with the base branch's `.vibeaudit.toml` (or none), requires a reason on ignore comments, and warns when the pull request changes vibeaudit settings or adds ignore comments. Set `trust-pr-config: true` to keep the old behaviour.
- Triage memory across repositories: marking a finding a false positive (Studio or `vibeaudit feedback`) also remembers the rule and the shape of the code line in `~/.vibeaudit/memory.json` (override with `VIBEAUDIT_MEMORY`). A later scan of another repository keeps a matching finding but marks it low confidence and says where and why it was dismissed (`memory` in JSON, a Memory line in the text report).

### Fixed
- The MCP probe's process-group test treats a zombie grandchild as gone, so the suite passes in containers started without `--init`.
- BE001 no longer reports `UPDATE ... SET` built from f-string fragments whose column name passed an `if key in allowed_fields:` check and whose bind marker is an integer counter (`${n}`).

## [0.27.0] - 2026-12-01

### Added
- Studio keyboard navigation: 1-4 switch views, j/k or the arrow keys move between rows, Enter opens a finding, Esc closes the panel; focused rows are outlined. A test checks that every text colour meets WCAG AA contrast in the light and dark themes.
- Studio triage: from a finding's detail panel, mark it a false positive, accept the risk (optionally until a date) or confirm it, with a note. Verdicts are written to `.vibeaudit/feedback.json`; false positives and unexpired accepted risks are hidden from every scan, and a Triaged list in the Findings view can reopen them.
- Editor hover (VS Code, Cursor and any LSP client): hovering a line with a finding shows the rule, the message, how to fix it and the data flow from source to sink. Quick fixes from `vibeaudit fix` were already offered as code actions.

### Fixed
- Studio's finding detail showed `[object HTMLElement]` text instead of the Code and Data flow sections.

## [0.26.0] - 2026-12-01

### Added
- LLM002 covers model output in the browser: in a component that calls `useChat`, `useCompletion` or `useAssistant`, rendering `message.content` or `completion` as raw HTML is reported.
- `--report txt`, `--report docx` (Word) and `--report pdf`: the full text report as a plain-text file, a Word document or a PDF, written with the standard library (no new dependencies). HTML and Markdown were already available.
- Queue job handlers are entry points: parameters of Celery `@shared_task` / `@app.task` and Dramatiq `@dramatiq.actor` functions, and BullMQ/Bull `job.data`, count as untrusted input for the injection rules. A bare `@task` (Prefect, Invoke, Fabric) is not treated as a job.
- `vibeaudit init` writes the profile picked from the detected stack (`ai-agent` or `vibe-web`) into `.vibeaudit.toml` instead of only suggesting it.
- The text summary ends with a `Fix first:` line naming the three worst stable findings, one per rule.
- FE001 reports request data concatenated straight into DVWA-style `$page['body']` page buffers (CSP bypass pages, reflected request headers). Layout wrappers that only append other variables stay quiet.

## [0.25.0] - 2026-12-01

### Added
- AUTH012 covers plain PHP pages that write to the database from request parameters inside a session with no CSRF token, nonce or Referer/Origin check (DVWA CSRF low and the captcha password change). Writes to log and audit tables are ignored.
- AUTH010 now covers plain PHP login scripts: a password read from `$_GET`/`$_POST` and checked against the users table with no delay, lockout, attempt counter or CAPTCHA (DVWA brute force, low level).
- FE001 reports database rows written into HTML without escaping in PHP (`while ($row = mysqli_fetch_*(...))` then `"<div>{$name}"`): stored XSS, as in DVWA's guestbook.

### Fixed
- AUTH001 follows a helper into the private functions it calls in its own module when they write data or call a model, so a write two calls deep is found with the tree-sitter parser too. The tree-sitter benchmark run in CI now fails the build like the regex one.
- BE001 no longer reports SQL built from fixed names (`for tab, col in (("a", "b"), ...)`), `", ".join()` of literal fragments, or PHP table prefixes (`DB::getTablePrefix()`, Doctrine's `generateSelectClause()`).
- BE005 no longer reports a fetch of a URL variable whose host is fixed in code, or Replicate's polling URL.
- CFG009 only reports an env file that sets a secret-named variable or a URL with credentials.
- FE002 skips form defaults (`apiUrl: form.apiUrl || 'https://api.openai.com/v1'`) and design prototypes.
- SEC005 reads the host after the last `@`, so `user:p@ss@127.0.0.1` is seen as loopback.
- SEC010 skips WebDAV lock tokens and non-secret fields of a secret-named object (`passwd.pw_uid`).

### Benchmark
- Stable precision on the tuned split rose from 94.5% to 96.2%; held-out is unchanged at 95.7%.

## [0.24.0] - 2026-11-30

### Added

- **Audit hardening, confinement, and detection coverage (deep audit fixes)**:
  - **Fail-closed MCP confinement & standard `roots/list` (`mcp_server.py`, `cli.py`)**: always enforces workspace root boundaries via `--root`, `VIBEAUDIT_MCP_ROOTS`, standard server-to-client `roots/list`, or CWD default (never unrestricted); canonicalizes symlinked paths with `O_NOFOLLOW` TOCTOU verification across every filesystem tool.
  - **Hardened live MCP probe (`mcp_probe.py`)**: never suppresses `LLM005` on negated or unverified natural-language safety claims (`claimed_protections` / `negated_protections` / `verified_protections`); reads stdout in bounded chunks with per-message/total caps, continuously drains stderr into a bounded buffer, and terminates entire child process groups.
  - **Accurate `verify_package` verdicts**: returns structured `registry_check`, `version_check`, `vulnerability_check` fields and reports `partial` when version is omitted or `caution` when OSV is unreachable.
  - **False-green-free regression harness (`tools/realworld_regression.py`)**: fails `--check` if any repo is skipped, validates `.bench-ok` commit markers against `git rev-parse HEAD`, requires complete analyzer coverage, and classifies `.mmdb` databases as binary.
  - **Separated severity, context, reachable & gating (`model.py`, `scanner.py`, `report.py`)**: preserves true impact `severity` while recording `context`, `reachable`, `gates`, `evidence`, and `meta.verification`.
  - **Expanded detection & governance (`pyscan.py`, `config.py`, `init.py`)**: catches MCP KQL query injection (`| getschema`, `| sample`, `.show table`), cross-module `Path` agent-tool file access (while recognizing canonical `safe_path` containment helpers), HTTP client session SSRF, and Python MongoDB `json.loads` filter injection (`BE010`); adds `expires: YYYY-MM-DD` suppression expiry tracking, `security` and `production-quality` profiles, and analyzer/profile reporting in `vibeaudit init`.
- **Real-world precision & usability improvements**:
  - **False-positive fixes**: skip user-model properties (`is_authenticated`, `is_anonymous`, `is_active`, `require_authentication`) and zero-arg methods in `AUTH008`; ignore static `<pre>`/`<code>` documentation blocks in HTML files while keeping inline scripts and Django/Jinja template expressions active; eliminate spurious 5-char `DEP002` typosquats (`flash` vs `slash`) with curated pairs, top-1000 narrowing, and adjacent-swap/repeat matching; skip generated `_version.py` imports in `QA006` when `pyproject.toml` uses dynamic/VCS versioning (`hatch-vcs`, `setuptools-scm`, `versioningit`, `pdm-backend`).
  - **Missed vulnerability coverage**: catch standalone MongoDB `$where` template/concatenation filters (`BE010`), `needle`/`superagent` SSRF (`BE005`), `mathjs.eval`/`evaluate` (`BE003`), `node-serialize.unserialize` (`BE004`), ReDoS nested quantifiers (`BE023`, preview), PHP reflected XSS into output buffers & inline `<script>` DOM XSS (`FE001`), sibling-sourced dynamic file inclusion (`BE006`), and weak PHP session cookies/MD5 password hashes (`BE015`, `BE014`).
  - **Noise reduction & context**: filter Bandit `B108` (`/tmp` noise) and medium `B324` weak-hash noise; add per-finding `confidence` (`high`/`medium`/`low`) across JSON/SARIF/Markdown/HTML/terminal reports; automatically downgrade findings under `docs/`, `tutorials/`, `benchmarks/`, `samples/`, `demos/` to `low` severity and confidence.
  - **Actionable reporting & CLI UX**: group repetitive findings (`>= 4` identical rules) in terminal and Markdown output with occurrence counts and compact location summaries; upgrade "Top 5 findings (fix these first)" to prioritize distinct finding groups; surface per-language analyzer maturity (`Languages:` metadata and report header); generate per-finding copy-pasteable AI assistant fix prompts in `explain` and HTML reports.
  - **Inline suppression reasons (`--require-ignore-reason`) & rule tutorials (`vibeaudit explain RULE`)**: support `-- reason` / `reason:` explanations on `vibeaudit: ignore[...]` comments with optional strict enforcement and `meta.suppressions` auditing; extend `vibeaudit explain BE001` (and MCP `explain_rule`) with curated unsafe/safe code examples.
  - **Real-world regression harness (`tools/realworld_regression.py`, `benchmark/realworld_manifest.json`, `nightly-realworld.yml`)**: pinned nightly regression checks across DVWA, DVNA, NodeGoat, Vulnerable-Flask-App, Vulpy, Flask, Starlette, Express, and FastAPI templates.
- **Live MCP server security probe (`vibeaudit probe --mcp-cmd`, `--pin-hash`, `mcp_probe.py`)**: inspects
  local stdio MCP servers read-only via `initialize` + `tools/list` without invoking tools, detecting covert
  prompt-injection markers, hidden Unicode/bidi/tag characters, exfiltration parameter names (`LLM027`),
  unconstrained dangerous capabilities (`LLM005`), and tool manifest hash drift (rug-pull protection).
- **MCP starter & agent hook scaffolding (`vibeaudit init --mcp --agent-hooks`)**: writes `.mcp.json` (plus
  Cursor/VS Code MCP configs when their directories exist) and `.claude/settings.json` `PostToolUse` hooks
  running single-file scans on edited files.
- **Preset scan profiles (`--profile vibe-web | ai-agent | strict-ci`, `profile` config key)** and
  **baseline score delta trend (`meta.baseline_score`, `meta.score_delta`)** in text, Markdown, and JSON reports.

### Hardened

- **Zero-trust MCP session defaults (`mcp_server.py`)**: confines MCP file/directory tools to resolved
  client `initialize` workspace roots (`rootUri`, `workspaceFolders`, `roots`) when `VIBEAUDIT_MCP_ROOTS` is
  not explicitly set, and supports structured JSON stderr audit logging via `VIBEAUDIT_MCP_AUDIT=1`.
- **Shared parallel file discovery (`files.py`, `parallel.py`)**: exports pre-discovered `Project` file
  metadata to `--jobs` worker processes, eliminating redundant `os.walk` and `git ls-files` scans per worker.
- **Multi-arch GHCR Docker builds (`release.yml`) & Dependabot hygiene (`dependabot.yml`)**: builds and
  attests `linux/amd64` + `linux/arm64` container images on releases and ignores pre-release Python base image
  bumps while keeping `python:3.12-slim` digest updates active.

### Fixed

- **Optional tree-sitter parser missed model calls (#111)**: LangChain JS clients (`new ChatOpenAI()`,
  `new OpenAIEmbeddings()`) count as model calls and AWS S3 Put/Delete/Copy commands as writes, so Next.js
  routes keep their `AUTH001`, `LLM004` and `LLM017` findings with `vibeaudit[parse]` installed (7 of 8
  recovered). CI runs the benchmark with and without the parser.
- **`AUTH003` (#113)**: route parameter names were blanked before the owner check, so `current_user().id`
  and `req.auth.user.id` were not seen; URL helpers no longer count as owner checks, and Rails
  `Current.user`/`Current.family` and `user=user` do. 5 fewer false positives, 2 more IDORs found.
- **`SEC002` (#113)**: private keys in test code (test paths, `apitest/`, Rust `#[cfg(test)]`) are fixtures.
  Corpus precision 3/3, was 3/10.
- **`QA005` (#113, preview)**: `NotImplementedError` in a subclass override or nested function is deliberate.

### Benchmark

- `SEC006` back to preview: held-out 0 of 6, all committed template `.env` files with placeholders.
- README: the stable-rule precision claim now says it holds on the held-out split, and names the stable rules
  still below 90% on the tuned split (BE001, BE005, CFG009, FE002, SEC005, SEC010).
- Verdicts for the 28 unreviewed preview findings (#112): `BE022` 6/20, `BE023` 2/4, `BE021` 2/3, `BE010` 0/1.

## [0.23.0] - 2026-11-28

### Added

- **Single-file scan (`vibeaudit scan app.py` and `scan("app.py")`)**: accepts a regular file directly without
  requiring a folder path, skips project-wide absence noise (`QA001`, `QA002`, `REL006`, `DEP005`), and sets
  `meta.single_file`.
- **MCP setup guide (`docs/MCP.md`) & README head-to-head comparison**: adds copy-paste configuration and agent
  prompts for Claude Code, Cursor, and VS Code Copilot, plus the Semgrep and Bandit benchmark comparison table.
- **GitHub Action job summary and pull request comment**: the Markdown report is written to the job summary
  (`summary`, on by default, no permissions needed); `comment: "true"` keeps one pull request comment with the
  findings on the changed lines, updated in place on every push (needs `pull-requests: write`; skipped with a
  warning when the token cannot write, as on pull requests from forks).
- **SARIF `helpUri`**: each built-in rule links to its section of `docs/RULES.md` for the release, so a
  code scanning alert opens the rule's explanation and fix.
- **Docker image on GitHub Container Registry**: each release pushes `ghcr.io/ashin-06/vibeaudit:<version>`
  (and `:latest` for a final release), smoke-tested before the push, with signed build provenance.
- **Shorter README**: the landing page keeps the pitch, quickstart, checks, CI setup and accuracy; the full
  reference (commands, configuration, CI, editors, MCP, scoring, suppressions, limits) moved to `docs/USAGE.md`.

- **Parallel multi-core scanning (`-j`, `--jobs N`, `parallel.py`)**: runs Wave 1 (language/secret discovery)
  and Wave 2 (cross-cutting/quality/data analyzers) in a `ProcessPoolExecutor` for repositories with 64+ files
  (`--jobs 0` auto-selects up to 4 cores) with exact parity against single-process scans.
- **Persistent content-hash scan cache (`scancache.py`, `secretscan.py`)**: caches raw built-in findings and
  routes keyed by file SHA-256 hashes, parser mode, configuration, and active threat-feed version, plus a bounded
  per-file `SecretScanner` cache (`--no-cache` disables all caching).
- **JSON report schema (`src/vibeaudit/data/report.schema.json`) & explicit v1.0 criteria (`STABILITY.md`)**:
  ships a formal Draft 2020-12 JSON Schema with the wheel and documents the frozen interface contract and
  independent validation criteria required before `1.0.0`.
- **External scanner repo-config warnings & gitleaks isolation (`external.py`, `scanner.py`)**: detects
  repo-local `.gitleaks.toml`, `.gitleaksignore`, `.bandit`, `pyproject.toml [tool.bandit]`, `.semgrepignore`,
  and `osv-scanner.toml`, warns in reports (`meta.external_configs_detected`), and isolates `gitleaks` via a
  temporary default config and empty ignore file under `--no-config`.

### Fixed

- **`--jobs` now gives the same findings as a single-process scan**: wave-2 workers rebuilt the project without the
  comment/string-blanked file views and the JS client flag, so view-based checks lost findings (QA011, UI016) or
  matched comments and strings (QA007, DATA007). Workers now rebuild that state before running.
- **Scan cache invalidates when the enclosing repository gains or loses tests or CI**: a subfolder scan kept
  reporting QA001/QA002 from the cache after `tests/` or a CI workflow was added at the git root.
- **Per-language coverage numbers add up**: `files_matched` = `files_analyzed` + `skipped_files`; binary files and
  generated bundles are no longer counted as unexplained gaps, and the new `files_skipped_binary` reports them.
- **Subfolder `QA001`/`QA002` false positives (`projectscan.py`)**: scanning a subdirectory such as
  `vibeaudit scan src` inside a git repository now checks the enclosing git root (`git rev-parse --show-toplevel`)
  for `tests/` and CI configurations before reporting `QA001` ("No test files found") or `QA002` ("No CI configuration found").
- **Atomic `vibeaudit fix --apply` & safe rollback (`fix.py`, `store.py`, `cli.py`, #94)**: rewrites modified files
  atomically via `write_atomic()` preserving file mode, and `--verify` rollback only reverts files actually written
  that have not been edited afterward.
- **MacOS history-timeout test stability & clean test output (`test_adversarial_security.py`, `test_v019_audit_fixes.py`)**:
  silenced intentional duplicate-entry `UserWarning` in the zip-bomb test and widened the simulated pipe timeout margin.

### Hardened

- **Parallel worker fallback diagnostics (`parallel.py`, `scanner.py`)**: `run_parallel()` now catches any
  per-task or pool exception in Wave 1/Wave 2, cancels sibling futures, discards partial results, logs
  diagnostics (`meta.scan_cache.parallel_fallback` + `meta.notes`), and falls back cleanly to sequential mode.
- **Size-bounded cache loading & richer telemetry (`store.py`, `scancache.py`, `scanner.py`)**: `store.read_json()`
  and `scancache` enforce explicit byte caps (`20 MiB` snapshots, `10 MiB` secret cache) before decoding JSON,
  surface cache hit/miss reasons, timing, and snapshot sizes under `meta.scan_cache`, and retry transient
  atomic-replace contention across concurrent processes.
- **Complete Semgrep `--no-config` isolation & coverage reporting (`external.py`, `coverage.py`, `scanner.py`)**:
  detects root and nested `.semgrepignore`/`.semgrep*` files and stages a bounded clean shadow directory when
  needed; reports explicit `full`/`partial`/`none` isolation status under `coverage.external` and marks scans
  `partial` whenever full isolation cannot be guaranteed.
- **CI JSON Schema verification & parallel benchmark (`ci.yml`, `report.schema.json`, `STABILITY.md`, `tools/bench_parallel.py`)**:
  verifies the wheel ships the exact `report.schema.json` and validates generated JSON reports with `jsonschema`
  in CI; extends `STABILITY.md` with parallel, cache, and `--no-config` v1.0 readiness guarantees.
- **MCP server folder allowlist (`mcp_server.py`, `SECURITY.md`, `docs/PRIVACY.md`)**: added optional
  `VIBEAUDIT_MCP_ROOTS` (system path separator delimited) enforced across all path-accepting MCP tools
  (`scan_project`, `scan_file`, `audit_current_file`, `list_routes`, `auto_repair`, `verify_package`, `simulate_migration`).
- **Symlink guard in `vibeaudit fix` (`fix.py`)**: `plan_findings()`, `Plan.apply()`, and `verify_plan()` now skip
  symlinks so automatic fixes and rollbacks cannot overwrite symlink targets or replace symlinks with regular files.
- **Supply-chain & CI security (`Dockerfile`, `dependabot.yml`, `codeql.yml`, `scorecard.yml`, `nightly.yml`, `ci.yml`)**:
  pinned `python:3.12-slim` base image by SHA-256 digest with weekly Docker Dependabot updates, added GitHub CodeQL
  and OpenSSF Scorecard workflows, split fast PR CI (`-m "not slow and not network"`) from nightly slow/fuzz runs,
  and updated `CONTRIBUTING.md` with dev lint/typecheck commands.

## [0.22.0] - 2026-11-27

### Scoring & Breaking-Behavior Notes

- **Empty scans (`files_scanned == 0`)**: scanning an empty directory or excluding every file now reports
  `Score: N/A` (`null` in JSON) and `Grade: N/A` instead of `100/100 A`, and `vibeaudit scan` exits `1` by
  default so misconfigured CI globs fail visibly. Pass `--allow-empty` (or `allow-empty = true`) to exit `0`
  when scanning empty directories intentionally.
- **Versioned scoring formula (`--score-model`)**: the default diminishing normalized score formula is now
  explicitly versioned as `diminishing-v2` in CLI output, JSON (`summary.score_model`), and SARIF
  (`runs[0].properties.score_model`). Pass `--score-model linear-v1` (or `score-model = "linear-v1"`) for the
  legacy linear formula.
- **Verification-only `vibeaudit.feed`**: RSA key generation and feed signing helpers (`generate_key`,
  `sign`, `build`) were moved out of the shipped package into `tools/_feed_signer.py`; `vibeaudit.feed` now
  ships PKCS#1 v1.5 verification only.

### Added

- **`--allow-empty`, `--score-model`, `rules --json`, and `fix --max-tokens` (`cli.py`, `config.py`, `fix.py`)**:
  added CLI flags and config keys (`allow-empty`, `score-model`), shorthand `--json` on `vibeaudit rules`,
  and configurable token limit (`--max-tokens N`, default `4096`) on the `LLM003` autofix codemod (plus a
  reviewer note when `LLM011` codemods insert `None`/`null` fallbacks).
- **Adversarial security test suite (`tests/security/test_adversarial_security.py`) & hardening tests
  (`tests/test_v022_hardening.py`)**: dedicated regression tests for all 11 untrusted-repository threat vectors,
  Wycheproof-style PKCS#1 v1.5 rejection vectors, and `openssl dgst` cross-verification in `tests/test_feed.py`.
- **Privacy policy, threat model & rollback runbook (`docs/PRIVACY.md`, `SECURITY.md`, `docs/THREAT_FEED.md`)**:
  documented exact data flows, network destinations, secret redaction, threat mitigations, and PyPI yank steps.
- **Hardened container image (`Dockerfile`, `.dockerignore`) & post-publication PyPI verification (`publish.yml`)**:
  added non-root read-only container image tested in CI and automated `verify-pypi` job checking live PyPI SHA-256
  against the Sigstore-attested GitHub Release wheel plus a clean-room scan smoke test.

### Hardened

- **Verification-only threat-feed crypto (`feed.py`, `tools/_feed_signer.py`)**: strengthened `feed.verify()`
  key/exponent/range validation (`e >= 3`, odd `e`, minimum 1024-bit modulus, `0 < s < n`) and stripped
  key generation and signing from the shipped wheel.
- **Archive & zip-bomb caps (`bundle.py`)**: added `MAX_BUNDLE_MEMBERS` (`64`), `MAX_MANIFEST_BYTES` (`1 MB`),
  `MAX_BUNDLE_UNCOMPRESSED` (`600 MB`), `MAX_COMPRESSION_RATIO` (`200:1` for entries >= 1 MB), forged-header
  bounded reads, and duplicate entry rejection in `import_bundle()`.
- **Untrusted external scanner isolation & rule-disable visibility (`external.py`, `scanner.py`, `cli.py`)**:
  `--no-config` isolates `bandit` (`-c`), `osv-scanner` (`--config`), `semgrep` (`--no-git-ignore`), and
  `gitleaks` (`--ignore-gitleaks-allow`) from repo-committed ignore/suppression files, while `vibeaudit scan`
  warns on `stderr` and records `meta.config_disabled` when project configs disable rules.

## [0.21.0] - 2026-11-27

### Added

- **PEP 561 `py.typed` marker (`src/vibeaudit/py.typed`, `pyproject.toml`)**: ships type information inside the
  installed wheel for downstream library consumers (`package` CI verifies `vibeaudit/py.typed` is packaged).
- **CI lint (`ruff`) and static type-checking (`mypy`) gate (`pyproject.toml`, `.github/workflows/ci.yml`)**:
  added `[tool.ruff]` (`E`, `F`, `W`, `B`, `S`), `[tool.mypy]`, and a blocking `lint-and-typecheck` CI job;
  resolved all 220 type issues and lint findings across 77 source modules and test files (including catching
  a missing `Dict` import in `scanner.py`, missing `Any` in `secretscan.py`, and a closure binding bug in `probe.py`).
- **`--fail-on-partial` and `--scan-timeout` (`cli.py`, `config.py`, `scanner.py`, `coverage.py`)**:
  lets CI fail fast (`exit 1`) whenever files, commits, or analyzer stages were skipped/timed out (`partial` coverage),
  and enforces an overall wall-clock scan timeout using high-resolution `time.perf_counter()`.
- **Config parser fuzzing (`tests/test_fuzz.py`, `tests/test_v021_hardening.py`)**: adversarial TOML syntax,
  deeply nested tables/arrays, wrong-typed settings, and unknown keys against `store.loads_toml()`, `config.parse()`,
  and `config.load()`.

### Hardened

- **Explicit URL scheme validation (`B310`) before every `urlopen` (`store.py`, `bundle.py`, `updater.py`,
  `deps.py`, `review.py`, `llm.py`)**: added `validate_http_url()` requiring `https://` across all remote network
  paths (`http://` allowed only for loopback endpoints in `llm._post`), rejecting `file://`, `ftp://`, `data://`,
  and schemeless URLs.
- **Explicit TLS verification-disabled warnings (`probe.py`, `exploit.py`, `cli.py`)**: emits an unmistakable
  `WARNING:` on `stderr` and records `tls_verified` / `tls_warning` in probe and PoC output whenever TLS verification
  is off (loopback HTTPS or `--i-own-this-target --insecure`).

## [0.20.0] - 2026-11-27

### Added

- **Formal machine-readable scan coverage matrix (`coverage.py`, `files.py`, `report.py`, `mcp_server.py`)**:
  records `overall_status` (`complete` vs `partial`), `config_mode` (`project` vs `ignored (--no-config)`),
  skipped-file counts by reason (`size_limit`, `timeout/recursion`, `symlink_escape`, `read_error`),
  `incomplete_reasons`, and per-scanner status (`complete`, `partial`, `skipped`, `failed`, `not_applicable`)
  across JSON (`coverage`), SARIF (`runs[0].properties.coverage` + `invocations`), terminal text (`Coverage: partial`),
  and MCP `scan_project`.
- **Git history secret exposure timeline (`secretscan.py`, `scanner.py`)**: `meta.history.timeline` tracks
  each discovered leaked credential's `first_commit`, `last_commit`, `historical_exposure`, `current_exposure`,
  and recommended rotation action without printing raw secrets.
- **Compound attack-path correlation (`correlate.py`)**: detects `agentic-unbounded-privilege` and
  `payment-compound-risk` multi-finding chains alongside unauthenticated exploit and client-secret chains.

### Fixed

- **True chunk-bounded memory streaming for Git history (`secretscan.py`)**: replaced line-buffered iteration
  over `proc.stdout` with fixed-size `64 KB` chunk reads (`HISTORY_CHUNK_BYTES`) and an incremental bounded
  line parser (`HISTORY_MAX_LINE_BYTES`) so single multi-megabyte diff lines cannot bypass the byte cap.
- **`SEC006` example/test env filtering (`files.py`)**: extended `ENV_EXAMPLE_RE` to recognize `.env.example.*`,
  `.env.test*`, `.env.testing*`, `.env.unit-tests*`, `.env.local.demo`, and `.env.ci` fixtures.
- **CommonJS `module.exports` tree-sitter indexing (`parse.py`)**: extended `js_functions()` to index
  `module.exports.<fn> = ...` assignments in addition to `exports.<fn> = ...`.

### Documentation

- Updated [README.md](README.md) and [docs/PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md) to remove remaining
  `Go, Rust and Java`-only parser wording, clarify held-out precision across both stable (`93.6%`) and all rules
  (`68.0%`), and document `coverage.py`.

## [0.19.0] - 2026-11-27

### Fixed

- **Symlink path-traversal false negative (`pyscan.py`, `rules.py`)**: removed acceptance of lexical
  `is_absolute() or ".." in parts` path guards that could still be bypassed via symlinks inside a permitted
  directory; path sanitization now requires canonical containment checks (`is_relative_to()` with resolved paths
  or `os.path.commonpath()` on resolved paths) while documenting TOCTOU boundaries.
- **Bounded streaming Git history scan (`secretscan.py`, `scanner.py`)**: replaced full-output buffering in
  `scan_git_history()` with incremental `subprocess.Popen` line streaming under real byte (`20 MB`), commit, and
  timeout bounds, and surfaced explicit status/truncation notes in `meta.history` and report notes.
- **`FE001` precision & severe-preview CI gating (`jsscan.py`, `phpscan.py`, `report.py`)**: eliminated
  false positives on constant-string JS ternary HTML assignments (`cond ? 'a' : 'b'`), lowered untainted
  heuristic Blade `{!! ... !!}` sinks to `medium`, and restricted severe-preview CI gating on `FE001` to
  `high`/`critical` tainted XSS findings.

### Documentation

- Reconciled exact rule counts across `README.md`, `doctor.py`, and `docs/PROJECT_OVERVIEW.md` (`95` stable
  static + `84` preview + `1` LLM review `AI001` = `180` total), updated `action.yml` descriptions for Python
  `3.11+` and JS/TS `parse` support, and synchronized module descriptions in `docs/PROJECT_OVERVIEW.md`.

## [0.18.0] - 2026-11-26

### Added

- **Optional tree-sitter JavaScript/TypeScript/TSX parser (`parse.py`, `jsscan.py`)**: extends `vibeaudit[parse]`
  to include `tree-sitter-javascript` and `tree-sitter-typescript` (TypeScript and TSX grammars) for accurate
  function and parameter indexing across complex TypeScript generics and arrow signatures, while keeping the
  offset-preserving lexer fallback when `vibeaudit[parse]` is not installed or `VIBEAUDIT_PARSER=regex` is set.
- **Live PyPI & GitHub Release badges (`README.md`)**: surfaced live PyPI version, monthly download count, and
  GitHub Release badges directly in the README header.

### Changed

- **Zero runtime dependencies & Python 3.11+ (`pyproject.toml`, `config.py`, `store.py`, `.github/workflows/ci.yml`)**:
  raised `requires-python` to `>=3.11`, dropped end-of-life Python 3.9 and 3.10 along with the `tomli` runtime
  dependency, and updated the CI matrix to Python 3.11-3.14.
- **Non-flattening diminishing primary score (`report.py`)**: `Result.score` and `Result.domain_scores` now use
  the size-normalized diminishing curve (`100 * exp(-penalty / (100 * sqrt(max(1, files / 25))))`) so large
  repositories retain resolution instead of flooring at `0/100`; `linear_score` remains available in JSON summaries.

### Fixed

- **Large-repository secret scan scaling (`secretscan.py`)**: precomputed SvelteKit/Astro config detection once per
  `SecretScanner` run instead of rescanning every project file on each file (`O(N^2)` -> `O(N)`).

## [0.17.0] - 2026-11-26

### Added

- **User-controlled dynamic dispatch taint sink (`pyscan.py`)**: flags `getattr(obj, tainted)(...)` (both
  inline and assigned `fn = getattr(...)`) as well as `globals()[tainted]()`, `locals()[tainted]()`, and
  `vars(...)[tainted]()` as `BE003`.
- **Built-in git history secret scanning (`secretscan.py`, `scanner.py`, `cli.py`)**: `--history` (with
  `--history-commits N`) scans added lines across recent commits for high-confidence provider keys and
  private keys while masking secrets in snippets.
- **CycloneDX 1.6 AI-BOM export (`aibom.py`, `report.py`, `cli.py`)**: `vibeaudit scan . -r aibom` emits
  a CycloneDX 1.6 JSON inventory of detected AI SDKs, model IDs (with retirement status), MCP servers, and
  agent instruction files.
- **Next.js middleware auth matcher gap check (`AUTH018`, preview, `projectscan.py`, `rules.py`)**: detects
  Next.js `middleware.{js,ts}` files enforcing auth whose `config.matcher` excludes `/api` when API routes
  lack inline authentication.
- **Size-normalized repository score (`report.py`)**: adds `normalized_score`, `raw_penalty`, and
  `density_per_100_files` alongside `score` in JSON, Markdown, and large-repo terminal output so large
  codebases do not collapse to an undifferentiated `0/100`.
- **Python 3.14 & `slow` pytest marker (`pyproject.toml`, `.github/workflows/ci.yml`)**: adds Python 3.14
  to classifiers and the CI matrix, and marks heavy fuzz/performance/ReDoS suites with `pytest.mark.slow`.

### Changed

- **Data-driven LLM provider defaults (`data/llm_models.json`, `llm.py`)**: moved provider default model IDs
  out of code into `data/llm_models.json` with verified non-retired defaults (`gemini-2.5-flash`,
  `gpt-4.1-mini`, `qwen/qwen-2.5-72b-instruct`, `claude-sonnet-5-5`).

## [0.16.2] - 2026-11-26

### Fixed

- **Conservative canonical path containment (`pyscan.py`)**:
  - Removed unsafe `str(p).startswith(base)` and lexical `p.is_relative_to(base)` suppression from
    `_path_guarded()` so sibling-prefix bypasses (`/srv/app-evil/...`) and unresolved symlinks continue
    to report `BE006`.
  - `_path_guarded()` now accepts `not p.is_relative_to(base)` only when `_is_resolved_path()` verifies
    that both `p` and `base` originate from `.resolve()` or `os.path.realpath()` (tracking local and
    module-level assignments).
- **Strict NoSQL & Zod schema sanitization (`jsscan.py`)**:
  - Removed arbitrary `\w+Schema.parse()` / `\w+Schema.safeParse()` from `NOSQL_SANITIZER` so object
    and record schemas such as `z.record(z.unknown())` preserve `BE010` taint in both object-literal
    and bare-variable filter flows (`User.find(filter)`), while ignoring `Array.prototype.find()`
    callbacks and keeping explicit scalar `String(...)`, `z.string()...parse(...)`, and `{ $eq: ... }`
    filters safe.
  - Restricted Zod chains in `UNIVERSAL_SANITIZER` and `NOSQL_SANITIZER` (`_ZOD_REFINE`) to purely
    value-preserving refinements, preventing `.or(...)`, `.union(...)`, or `.transform(...)` chains from
    suppressing `BE001` or `BE010` taint.

## [0.16.1] - 2026-11-26

### Fixed

- **Strict boolean & polarity analysis for Python path guards (`pyscan.py`)**:
  - Rewrote `_path_guarded()` so flawed guards like `if p.is_absolute() and '..' in p.parts: raise`,
    negations (`if not (...): raise`), and unrelated `and` conjunctions no longer suppress `BE006` path
    traversal findings, while supporting canonical containment checks (`not resolved.is_relative_to(base)` /
    `not str(resolved).startswith(...)`).
  - Scoped path-guard taint clearing to `"path"` only (`ctx.sanitized`) so path guards never erase taint
    for SQL (`BE001`), shell (`BE002`), HTML (`FE001`), or SSRF (`BE005`) sinks.
- **Scoped sanitizer trust across Python & JS/TS (`pyscan.py`, `jsscan.py`)**:
  - Removed `literal_eval`, `.digest()`, `sha256`, `md5`, and arbitrary `validate*()` functions from
    Python's universal sanitizer list (`literal_eval` now suppresses code execution only, while `.hexdigest()`
    remains safe).
  - Fixed `ast.AugAssign` (`x += raw`) in Python to invalidate stale call attribution (`ctx.assigned`) and
    intersect/clear prior sanitization when appending tainted values.
  - Narrowed `jsscan.py` `UNIVERSAL_SANITIZER` by removing `\w+Schema.parse`, `z.string()`, and overly broad
    `validator.is*` patterns so schema validation no longer suppresses SQLi (`BE001`) or XSS (`FE001`), while
    retaining strict numeric/boolean/UUID Zod `.parse(...)` chains and scoping `Schema.parse`/`String`/`z.string`
    to `nosql` (`BE010`) only.
- **MongoDB `$where` detection (`pyscan.py`, `jsscan.py`)**:
  - Flagged dynamic/tainted MongoDB `$where` JavaScript expressions (even inside `str(...)` or alongside
    `express-mongo-sanitize`) and tainted MongoDB filter keys as `BE010`.
- **Threat-feed, MCP, and remote probe hardening (`feed.py`, `mcp_server.py`, `probe.py`)**:
  - Added a `2 MB` size limit (`MAX_FEED_BYTES`) and boolean/negative `version` rejection in `feed.open_feed()`.
  - Enforced `MAX_LINE_BYTES`, `MAX_BATCH`, empty-batch `-32600`, and strict object-type validation (`-32602`
    for non-dict `params`/`arguments`) in `mcp_server.py`.
  - Enabled default TLS certificate verification (`ssl.create_default_context()`) for remote `--i-own-this-target`
    HTTPS targets in `probe.Target`, keeping unverified TLS limited to loopback hosts or explicit `insecure=True`.

## [0.16.0] - 2026-11-26

### Fixed

- **Context-sensitive and span-scoped taint sanitization (`jsscan.py`, `pyscan.py`)**:
  - Replaced whole-expression sanitizer short-circuits with sink-aware, span-scoped stripping so URL
    encoding (`encodeURIComponent`, `encodeURI`, `urllib.parse.quote`) or HTML escaping (`DOMPurify`,
    `html.escape`) no longer suppresses taint for SQL (`BE001`), shell (`BE002`), path (`BE006`), or
    redirect (`BE008`) sinks, and mixed expressions (`Number(a) + b`) keep the unsanitized operand tainted.
- **Unified threat-feed rollback and expiry validation (`feed.py`, `updater.py`, `bundle.py`)**:
  - Offline bundle import (`bundle.import_bundle`) now enforces the same signature, expiry, and
    anti-rollback version check (`feed.validate_install`) as `vibeaudit update`.
- **Benchmark documentation accuracy (`README.md`)**: updated stale repository counts (`106` -> `142`) and
  clarified the distinction between the 142-repo precision benchmark, 255 GHSA advisories, and 17 pinned
  advisory-recall locations.

### Added

- **Real-world query-language injection checks (`pyscan.py`, `jsscan.py`)**:
  - `BE022` (preview, CWE-943): detects string-formatted Cypher (Neo4j / FalkorDB / Memgraph) and KQL
    (Azure Data Explorer) queries across Python and JavaScript/TypeScript.
  - `BE010` in Python: detects unsanitized user/JSON filters passed into PyMongo / Motor queries.
- **`vibeaudit fix --verify`**: re-scans modified files after `--apply`, verifies fixed findings are gone
  and no new findings appeared, and automatically rolls back edited files on failure (`fix.verify_plan`).
- **`vibeaudit scan --privacy-report`**: prints the exact redacted file slices, line ranges, and byte
  counts that `--llm` / `--llm-review` would send without making network calls or needing an API key.
- **Attack-path correlation & observable AI risk profile (`correlate.py`, `scanner.py`, `report.py`)**:
  correlates high-risk chains (unauthenticated endpoint + injection/IDOR, untrusted prompt/MCP input +
  dangerous execution, client secret leak + open backend) into `meta.attack_paths` and summarizes observable
  vibe-coding failure signals in `meta.ai_risk_profile`.

## [0.15.0] - 2026-11-26

### Added

- Swift, iOS and Vapor preview scanner (`swiftscan.py`):
  - Discovers Vapor routes (`app.get`/`post`/`put`/`patch`/`delete` and `.grouped(...)` auth middleware)
    feeding `AUTH001`-`AUTH003` with `auth_evidence`.
  - Detects SQL string interpolation (`BE001`), shell command interpolation via `Process()` (`BE002`),
    TLS trust bypass (`BE013`, `URLCredential(trust:)`, `allowsInvalidCertificates = true`,
    `DisabledTrustEvaluator()`, plus `Info.plist` `NSAllowsArbitraryLoads` when not scanned as a
    Flutter project), unencrypted tokens in `UserDefaults` (`FE005`), and direct client LLM API calls (`FE002`).
  - Stack detection for `Swift` (`Package.swift`) and `Vapor`, plus VS Code extension activation.
- Elixir and Phoenix preview scanner (`elixirscan.py`):
  - Discovers Phoenix router verb routes and `scope` / `pipe_through` auth pipelines feeding `AUTH001`-`AUTH003`
    with `auth_evidence`.
  - Detects Ecto SQL interpolation (`BE001`), `:os.cmd` / `System.cmd` command injection (`BE002`),
    `:erlang.binary_to_term` without `[:safe]` (`BE004`), unescaped `Phoenix.HTML.raw` / `raw()` (`FE001`),
    and `verify: :verify_none` TLS bypass (`BE013`).
  - Stack detection for `Elixir` (`mix.exs`) and `Phoenix`, plus VS Code extension activation.
- Multi-language XXE detection (`BE021`, preview, CWE-611, `xxescan.py`): covers Python (`lxml`
  `resolve_entities=True`, `xml.sax` external entities), Java/Kotlin XML factories without DTD hardening,
  C# (`DtdProcessing.Parse`, `XmlUrlResolver`), PHP (`libxml_disable_entity_loader(false)`, `LIBXML_NOENT`),
  and JavaScript/TypeScript (`libxmljs` `noent: true`).
- Multi-cloud IaC checks for GCP and Azure Terraform (`CFG020`, preview, `iacscan.py`): covers public GCS IAM
  (`allUsers`/`allAuthenticatedUsers`), open GCP firewall admin ports, public/`require_ssl = false` Cloud SQL,
  GKE legacy ABAC, Azure Storage public blob/HTTP-only settings, open Azure NSG rules, and open Azure SQL
  firewall rules.
- New deterministic `vibeaudit fix` codemods:
  - `BE013`: rewrites `verify=False` to `verify=True` in Python and `rejectUnauthorized: false` to `true` in JS/TS.
  - `BE011`: rewrites `debug=True` to `False` and `DEBUG = True` to `os.environ.get("DEBUG", "").lower() == "true"`
    (adding `import os`) in Python.
- Per-language recall floor test expanded from 10 to 12 languages (`tests/test_recall_by_language.py`).

## [0.14.0] - 2026-11-26

### Added

- `vibeaudit init`: creates `.vibeaudit.toml`, `.pre-commit-config.yaml` and a GitHub/GitLab/CircleCI workflow
  in one step and runs an initial offline scan.
- Feedback self-learning upgrades:
  - Rules whose false-positive share in `.vibeaudit/feedback.json` exceeds 30% across at least 3 reviewed
    verdicts are automatically demoted to preview for that repository with an explanatory note.
  - `vibeaudit feedback export`: turns recorded confirmed and false-positive verdicts into standalone pytest
    regression tests.
  - `vibeaudit feedback suggest-helpers`: extracts recurring custom auth helpers from false-positive auth
    routes and proposes a `.vibeaudit.toml` unified diff.
- `vibeaudit routes` names the decorator, middleware or annotation that made each route count as authenticated
  (`auth_evidence` in JSON); Studio routes table and LSP `textDocument/hover` now show `auth_evidence` inline.
- Summary-first terminal reports (`Top 5 findings` header when more than 5 findings appear plus a `vibeaudit fix`
  auto-repair hint in Summary).
- Optional `vibeaudit[parse]` extra: a tree-sitter function index for Go, Rust and Java that finds
  declarations the regex index misses (Rust generics with nested bounds, Go results spanning lines), so
  routes and cross-file data flow reach them. Enabled by default in the GitHub Action (`parse: "true"`).
- `vibeaudit doctor` warns when the package is not installed or the installed version differs from the running
  one, and prints the exact `install_fix` command to run.
- Per-language recall floor test expanded across 10 languages (Python, JS/TS, Go, Java, Kotlin, C#, Rust,
  PHP, Ruby, Dart) plus aggregate seeded-recall gating in `tools/benchmark.py`.

### Fixed

- Go: `r.Mount("/prefix", subVar)` now inherits auth middleware and prefix for local sub-router variables as
  well as factory calls, and a chi sub-router mounted both behind auth and publicly is treated as unauthenticated.
- Rust: `client.query(format!(..))` (tokio-postgres) is no longer skipped as a local helper, and `user::list`
  no longer resolves to `admin_user.rs`.
- Java/Kotlin: custom annotations like `@Author` no longer count as auth annotations.
- PHP: Blade safe-method indexing is cached once per scan instead of repeating on every raw output tag when no
  escaping methods exist.
- Ruby: single-line `group :x do gem ... end` blocks in `Gemfile` are now parsed rather than dropped.

## [0.13.0] - 2026-11-26

### Added

- Agentic and MCP security rules (preview):
  - `LLM027` (high): detects covert prompt-injection and credential-exfiltration directives hidden inside MCP
    or agent tool docstrings and schemas (`@mcp.tool`, `server.tool`, JSON tool definitions).
  - `LLM028` (medium): detects unconstrained dynamic tool dispatch calling `globals()[name]`,
    `locals()[name]`, `getattr(..., name)`, or `globalThis[name]` from model tool-call output without an
    allow-list.
- Full supply-chain coverage for **Pub** (Flutter/Dart `pubspec.yaml` and `pubspec.lock`) and **RubyGems**
  (Ruby/Rails `Gemfile` and `Gemfile.lock`), including direct and transitive (`DEP009`) dependency extraction,
  `pub.dev` and `rubygems.org` registry existence/age checks (`DEP001`, `DEP003`), OSV vulnerability lookups,
  offline OSV bundle support, and MCP `check_package`/`verify_package` across all 9 ecosystems.
- Firebase Callable Functions (`onCall`) route discovery in `jsscan` so unauthenticated callable functions are
  checked by `AUTH001`-`AUTH004` and `LLM004` while `request.auth`/`context.auth` checks count as authenticated.
- Mobile manifest and WebView hardening checks (preview, Flutter/Dart projects): `AndroidManifest.xml`
  `android:usesCleartextTraffic="true"` (`BE013`) and `android:debuggable="true"` in non-debug manifests
  (`BE011`), iOS `Info.plist` `NSAllowsArbitraryLoads` (`BE013`), and Flutter `JavaScriptMode.unrestricted`
  with dynamic URLs (`FE001`).
- `vibeaudit doctor` CLI command (`--format text|json`) and `doctor` MCP tool: reports version, rule breakdown,
  supported ecosystems, signed threat-feed verification and expiry status, offline OSV indexes, and detected
  external scanners.
- Authenticated two-user JSON sign-in verification on OWASP Juice Shop (`docs/PROBE_EVAL.md`).

### Fixed

- `deps.typosquat_target()` now returns `None` outside PyPI and npm instead of comparing Pub/RubyGems/Go/Maven
  package names against the npm popular-package list.

## [0.12.0] - 2026-11-25

### Added

- `vibeaudit probe`: non-destructive dynamic checks driven by the static route model (JSON bodies, GraphQL
  introspection, OpenAPI/Swagger route discovery, plain-PHP routes, JSON and HTML form sign-in with CSRF
  tokens, HTML submit-button defaults with GET/POST form handling, logout-path guard, `Cookie` header
  merging, two-user IDOR checks, and system-prompt leak detection), with evaluation notes in
  `docs/PROBE_EVAL.md`.
- Ruby on Rails support (preview): routes, `before_action` and `Authentication` concern auth, Brakeman-style
  sinks, and six labelled benchmark repositories.
- Flutter and Dart support (preview): TLS bypass (`BE013`), raw SQLite interpolation (`BE001`), credentials
  in `SharedPreferences` (`FE004`), dynamic WebView JavaScript (`FE001`), direct client LLM calls (`FE002`),
  HTTP requests without timeouts (`REL001`), and `pubspec.yaml` stack detection.
- Enhanced Firebase rules check (`AUTH007`): detects user-owned Firestore/Storage write rules that check
  `request.auth != null` without comparing `request.auth.uid`.
- Cross-function taint tracking and `vibeaudit fix` codemods for Go, Java/Kotlin, C#, Rust and PHP.
- Route discovery for tRPC, GraphQL and gRPC (`src/vibeaudit/rpcscan.py`).
- Signed threat-intel feed activated: ships `src/vibeaudit/data/feed_key.json` and publishes daily signed
  feeds to the `threat-feed` branch for `vibeaudit update`.
- Expanded benchmark corpus to 142 repositories (46 held out) plus a 255-advisory GHSA recall set.

### Changed

- `UI014` (images without width and height) and PHP `BE001` (SQL injection) graduated out of preview.
- `SEC001`, `SEC004`, `AUTH005` and `DATA006` moved back to preview with general-form fixes while awaiting a
  fresh held-out batch (`SEC001` and `SEC004` continue to gate).
- VS Code extension now activates for Ruby (`Gemfile`) and Dart (`pubspec.yaml`) projects in addition to all
  previously supported languages.
- CI triggers `push` runs only on `main` and cancels superseded PR runs via `concurrency`.

### Fixed

- Go: `chi` `r.Mount()` inherits auth and role middleware from enclosing `Group`/`Route` blocks; prepared
  statement receivers (`stmt.QueryRow`, `stmt.Exec`) are no longer flagged by `BE001`/`GO004`.
- Java/Kotlin: recognises custom and meta-annotated auth annotations (e.g. `@ApiKeySecured`) and static
  `HttpMethod` imports in Spring Security `requestMatchers`/`antMatchers`; `getUserId()` and `currentUser()`
  count as ownership evidence for `AUTH003`.
- C#: follows unique service/use-case ownership checks for `AUTH003`.
- Rust: resolves module-qualified handler paths (`handlers::user::delete`) by file path, recognises
  public-by-design registration/auth handlers, and avoids flagging local `query()` helpers as SQL.
- PHP: skips Blade `{!! $model->method() !!}` `FE001` when the called project method escapes or renders views.
- Hardened `.github/workflows/release.yml` VS Code publish job with `npm ci --ignore-scripts`.
- Fixed false positives found across 37 portfolio projects and updated `tests/test_learning_update.py` and
  `tests/test_third_audit.py` for the active threat feed.

## [0.11.4] - 2026-11-23

### Fixed

- DATA007 no longer expects variables a platform sets at runtime in `.env.example`: `KUBERNETES_*`, `POD_*`
  and `OTEL_*`.

## [0.11.3] - 2026-11-23

### Added

- The VS Code extension is bundled (8 files, 114 KB), has an icon and store metadata, and is published to the
  VS Code Marketplace and Open VSX (for Cursor and VSCodium) as `Ashin06.vibeaudit` by each release.

### Changed

- The extension requires VS Code 1.91 or later and starts in Go, Java/Kotlin, C#, Rust, PHP, Vue and Svelte
  projects too, checking their unsaved edits.
- READMEs show a short demo recording.

### Fixed

- The extension's `minimatch` dependency is pinned to a release without GHSA-g3hv-75wg-m249.

## [0.11.2] - 2026-11-23

### Added

- `vibeaudit explain` traces data flow in Go, Java/Kotlin, C#, Rust and PHP: assignments followed back to request
  data or to a handler parameter bound from the request.

### Fixed

- BE001 also accepts a table name checked with `re.fullmatch` when it is stored through tuple assignment
  (`self.conninfo, self.table = conninfo, table`) or formatted in directly in the function that checks it.
- REL006 (no health-check endpoint) also counts Fastify and Hono routes, not only Python and Express. Other
  languages stay out: their frameworks often serve health checks outside the routes vibeaudit sees (Spring
  Actuator, ASP.NET `MapHealthChecks`).
- The MCP `check_package` and `verify_package` tools accept Go, Maven, crates.io, NuGet and Packagist and report
  their known vulnerabilities; `verify_package` says "caution" for them, as existence and age are only looked up on
  PyPI and npm.
- The CI-template test is skipped on Windows when `bash` is the WSL launcher rather than Git Bash.

### Changed

- A release also rebuilds the sample report on GitHub Pages (a release made by the workflow does not trigger
  `pages.yml` itself).
- The daily threat-feed run is off until the one-time signing-key setup in docs/THREAT_FEED.md is done.
- CI uploads vibeaudit's own SARIF report to GitHub code scanning.
- Issue and pull request templates and a code of conduct.

 - 2026-11-18

Bug fixes from an external review.

### Fixed

- `vibeaudit test-exploit` no longer gives an authentication verdict ("401 or 403", "2xx without
  authentication") for rules it has no automatic oracle for, such as BE006; it says to check the response by hand.
- `vibeaudit fix` reads a Python file's indentation from its code, not from text inside strings, so a docstring or
  prompt indented by two spaces no longer makes it insert two-space blocks into a four-space file.
- Python taint: `mapping.get(key)` takes its taint from the mapping and the default, not the key, so a user-chosen
  key into a server-side dict (`FILES.get(request.args["name"])`) is no longer a path traversal or injection source.
- BE001 no longer reports `f"... FROM {self.table}"` when the class checked `table` with `re.fullmatch` against a
  pattern that only accepts identifiers before storing it.
- The per-rule table in `benchmark/RESULTS.md` shows a stable rule's precision on the findings that gate, leaving out
  its findings in preview languages, as the headline numbers already did.
- `external` in `.vibeaudit.toml` is read by the Python API's default options, the MCP server and `vibeaudit watch`.
  An inline comment had swallowed the key, so they always ran the external tools in `auto` mode; `vibeaudit scan`
  was not affected.

## [0.11.0] - 2026-11-17

Lexer-based scanners with labelled corpora for Rust, C# and PHP, which completes Phase 5 as preview; benchmark
numbers counted by each finding's own preview flag; and five rules back in preview after new held-out repositories.

### Added

- Rust (Actix, Axum): a lexer; attribute macros, `.route` builders, `web::scope` and Axum `Router::route` /
  `.nest` routes, with auth middleware (`.wrap`, `.layer`, `.route_layer`), guard attributes and auth extractors,
  including a project's own `FromRequestParts` extractor that rejects with 401/403; request data followed into SQL
  (sqlx, diesel, rusqlite), commands, outbound HTTP (reqwest), file paths and redirects; `Cargo.toml` dependencies
  locked from `Cargo.lock` and checked against OSV, offline bundle included.
- C# (ASP.NET Core): a lexer (verbatim, interpolated and raw strings); controller and minimal-API routes with
  `[Authorize]` / `[AllowAnonymous]`, `RequireAuthorization()`, route groups, fallback policies and a project's own
  auth filters; request data followed into SQL (EF Core raw SQL, ADO.NET, Dapper), commands, outbound HTTP, file
  paths and redirects; NuGet dependencies from `.csproj` and `Directory.Packages.props` checked against OSV. Three
  preview rules: CSHARP001 (no authorization anywhere in the project), CSHARP002 (deserialization that lets the
  payload pick the type: TypeNameHandling without a binder, BinaryFormatter), CSHARP003 (developer error page
  outside Development).
- PHP (Laravel, Symfony): a lexer (inline HTML, heredoc and nowdoc); Laravel routes with groups, resources,
  middleware groups and controller middleware, and Symfony routes with `#[IsGranted]` and `access_control`; request
  data followed into SQL, commands, eval, unserialize, outbound HTTP, file paths, redirects and echoed HTML,
  including plain PHP pages; Blade `{!! !!}` output; Composer dependencies checked against OSV.
- Benchmark: 11 Rust, 11 C# and 10 PHP repositories, every finding labelled, held-out repositories chosen and
  pinned before scanning (106 repositories in all).

### Changed

- Benchmark accounting: a finding counts as stable or preview by its own preview flag, not its rule's. Findings of
  a stable rule in Go, Java/Kotlin, C#, Rust or PHP code are preview and do not gate, so "stable" in the README and
  docs/BENCHMARK.md means exactly what `--fail-on` acts on. Stable precision is 94.4% tuned and 94.1% held-out.
- Back to preview after new held-out repositories (STABILITY.md has the measurements): CFG002 (Unpinned container
  base image, 5 of 6), QA007 (Package imported but not declared as a dependency, 6 of 7), DATA012 (Foreign key
  without an index, 19 of 28), UI009 (Data loaded without loading or error state, 4 of 5) and QA001 (No automated
  tests, 6 of 8). None is a severe class. QA001's cause is fixed (tests in every supported language now count:
  `_test.go`, `src/test`, Rust test modules and files, .NET `*.Tests` projects, PHP); it returns to stable once
  measured on fresh held-out data.
- AUTH002 and AUTH017 do not fire on an admin area of a project with no role concept anywhere, where every
  signed-in user is the admin.
- Project-wide evidence (rate limiting, roles) reads Go and Rust code.
- Fewer false positives, each from the tuned split: SEC003 on recorded API responses, translation folders, column
  names and validation strings; SEC011 on validation messages; FE002 and FE007 on placeholder URLs and server-render
  fallbacks; QA006 on `export const enum`; DATA001 on Rust `impl ... for`, `#[cfg(test)]` modules and PHP builder
  calls; CFG009 on env files that set no value.
- C# HTTP clients are no longer reported for a missing timeout: .NET's HttpClient times out after 100 seconds.

## [0.10.0] - 2026-11-17

Five more languages in preview, with lexer-based scanners and labelled corpora for Go and Java/Kotlin, and the
first release published to PyPI from the release workflow.

### Added

- Go: a lexer; routes for net/http (including Go 1.22 `"GET /path"` patterns), Gin, Echo, Fiber and Chi, with
  groups, `Route`/`Mount` prefixes and auth middleware, feeding the shared route checks (AUTH001-AUTH003, AUTH010,
  LLM004); request data followed into SQL (database/sql, sqlx, GORM), commands, outbound HTTP, file paths and
  redirects; `go.mod` dependencies checked against OSV, offline bundle included. Four preview rules: GO001
  (goroutine started by a handler that never stops), GO002 (response body never closed), GO003 (map written
  concurrently without a lock), GO004 (SQL built with formatting).
- Java and Kotlin (Spring Boot, Quarkus): a lexer; Spring `@*Mapping` and JAX-RS routes with the Spring Security
  chain (path and HTTP-method scoped matchers), Quarkus permissions and hand-written auth interceptors; request
  data followed into SQL, commands, deserialization, outbound HTTP, file paths and redirects; Maven and Gradle
  dependencies checked against OSV. Four preview rules: JAVA001 (controllers with no security configuration),
  JAVA002 (Actuator endpoints exposed), JAVA003 (security chain permits every request), JAVA004 (polymorphic
  deserialization without an allow-list).
- C#, Rust and PHP: route and auth discovery, SQL and command injection, template XSS, N+1 queries in loops and
  HTTP clients without a timeout.
- `vibeaudit test-exploit`: a proof-of-concept request for a finding, without destructive payloads. Dry run by default; `--send`
  goes to a loopback address only (checked after DNS resolution) and never follows redirects.
- `vibeaudit.runtime`: FastAPI and Express middleware for staging, off unless `VIBEAUDIT_RUNTIME=1` and refused in
  production.
- `openrouter` as an LLM review provider. Keys are read from the environment only, never from a `.env` in the
  scanned project.
- Benchmark: 10 Go and 10 Java/Kotlin repositories, every finding labelled, held-out repositories chosen and
  pinned before scanning.

### Changed

- Findings in Go, Java/Kotlin, C#, Rust and PHP are preview until measured on enough held-out findings
  (STABILITY.md); SQL injection, command injection and XSS still gate. Held-out so far: Java 10 of 12 true; Go
  GO004 2 of 2 and AUTH010 2 of 2.
- QA006 falls back to packages when a tsconfig maps the catch-all `"*"` path (409 false positives on one Java
  project's front end).
- AUTH010 reads rate limiting in Go code; BE018 recognises Go validation tags and libraries; `_test.go` files
  count as tests.
- Installation: `pip install vibeaudit` from PyPI. Releases are published there by trusted publishing from the
  same attested wheel and sdist as the GitHub release.

## [0.9.3] - 2026-11-16

Full route paths behind router prefixes, UI checks for Vue and Svelte, and AUTH001 stable again.

### Added

- Router prefixes are resolved for FastAPI, Flask blueprints and Express routers, so `vibeaudit routes`, the route
  checks and the frontend-backend contract checks see full paths. The contract checks now also run in projects
  with prefixes, once every route's full path is known.
- Vue and Svelte components get the same UI checks as React: keyboard access, labels, dead controls, index keys,
  unconfirmed destructive actions, cleanup of subscriptions and loading/error states.

### Changed

- AUTH001 (State-changing endpoint without authentication) is stable again: a route or server action that calls a
  dev-only guard that throws (`assertDevelopment()`, `devOnly()`, a `NODE_ENV` check that throws) is not reported.
  Held-out precision is 14 of 14 (it was 14 of 16 when it went back to preview in 0.9.2).
- UI014 (Image without width and height) treats an `<img>` with a CSS-module class as sized by its stylesheet. It
  stays in preview: its held-out false positive has another cause.

## [0.9.2] - 2026-11-16

Cross-function taint for JavaScript and TypeScript, and two rules back in preview after a held-out measurement.

### Added

- JavaScript and TypeScript taint is followed into functions of the same file and named imports from project files
  (3 calls deep). A redirect to a URL an API client returned (such as a Stripe checkout session) is no longer
  reported as an open redirect.
- Python taint is followed into the functions a route, agent tool or model call passes data to (same file, `self`
  methods and imported project modules, up to 3 calls deep), and findings say which call it came through. (This
  shipped in the 0.9.1 code; its note was missing from the 0.9.1 entry.)

### Changed

- Two rules go back to preview after a fresh held-out repository lowered their held-out precision below 90%
  ([STABILITY.md](STABILITY.md#demotions)):
  - UI014 (Image without width and height): 6 of 7 (85.7%); the false positive is an `<img>` sized by CSS classes.
  - AUTH001 (State-changing endpoint without authentication): 14 of 16 (87.5%); two server actions are guarded by
    `assertDevelopment()`. It keeps gating (`gates_in_preview`), like the other severe security rules: a missed
    unauthenticated write costs more than a false alarm.

## [0.9.1] - 2026-11-15

Credibility: measured recall and F1 next to precision, an honest list of misses, a comparison with Semgrep and
Bandit, and the means for others to check the labels.

### Added

- docs/BENCHMARK.md (`python tools/benchmark.py report`): precision, recall and F1 per category and per framework.
  Recall comes from 17 known vulnerable locations in the repositories pinned before a published advisory
  (benchmark/recall.json) and from the seeded cases; every advisory location vibeaudit misses is listed with the
  reason. Advisory recall is 35% (6 of 17).
- A head-to-head with Semgrep (`--config p/default`, no login) and Bandit on the same pinned corpus
  (`tools/compare.py`, run by `.github/workflows/compare.yml` on Linux, manual and weekly): advisory recall,
  finding counts, overlap, and precision estimated from a labelled random sample of each tool's findings.
  First run: all three tools find the same 6 of the 17 advisory locations; precision is 88% for vibeaudit (every
  finding labelled), about 34% for Bandit and about 22% for Semgrep (50-finding samples, vibeaudit's rubric).
- A sample report: `.github/workflows/pages.yml` publishes the HTML report and the six compliance reports for the
  deliberately vulnerable Next.js + Supabase fixture to GitHub Pages: https://ashin-06.github.io/vibeaudit/
- A second-labeller kit (`tools/labelling_kit.py`, docs/LABELLING.md): a blind stratified sample of 150 labelled
  findings, labelling instructions, and Cohen's kappa against the maintainers' labels.
- `.github/workflows/publish.yml`: trusted publishing of the attested wheel and sdist to PyPI, off until the
  one-time setup in docs/PUBLISHING.md is done.

### Changed

- The README's accuracy numbers are generated from the benchmark results by `tools/benchmark.py baseline`, and a
  test fails when they differ. They now say which numbers are stable rules only and which include preview rules
  (the held-out precision of stable rules is 95.7%; the README said 94%).

## [0.9.0] - 2026-11-13

Phases 0 to 4 of the roadmap are complete: a measured benchmark, the new checks, `vibeaudit fix`, the
integrations, and compliance mapping with the threat feed. The release passed the completion gate: a full audit
([docs/AUDIT-0.9.0.md](docs/AUDIT-0.9.0.md)) with every high and medium finding fixed, packaging checked in a
fresh environment on Python 3.9 to 3.13 on Linux, macOS and Windows, and a green benchmark gate.

### Security

- A project's `llm` setting is read only by `vibeaudit scan`: the LSP server, watch, studio, the MCP tools and the
  Python API never send code to a model provider because a repository's config asks for it.
- `vibeaudit studio` binds its port exclusively, so on Windows no other local process can bind the same port and
  answer in its place.

### Fixed

- Files and messages nested too deeply to parse (package.json, tsconfig, pyproject, config, feedback and baseline
  files, LSP and MCP messages, bundles, the threat feed, cache files) are treated as malformed instead of crashing
  the scan or hanging the LSP server.
- A damaged or forged bundle, a report path that cannot be written and an oversized studio query now fail with a
  clear error instead of a traceback.
- The VS Code extension's README installs the language server from the repository at the matching version;
  vibeaudit is not on PyPI.

### Changed

- Five rules leave preview. Each has at least 5 held-out findings at 90% or more and has been released in
  preview at least once ([STABILITY.md](STABILITY.md)), and now counts toward `--fail-on`, the score and the
  grade:
  - CFG010 Third-party GitHub Action not pinned to a commit (held-out 24/24, tuned 65/65)
  - CFG016 Unencrypted database or disk storage (held-out 11/11, tuned 11/11)
  - DATA012 Foreign key without an index (held-out 9/9, tuned 70/70)
  - QA011 Same function copied into several files (held-out 8/8, tuned 14/14)
  - UI014 Image without width and height (held-out 6/6, tuned 16/17)
- DATA013 (Redis key without an expiry) meets the held-out bar (6/6) but is 6 of 8 over the whole corpus
  (75%), so it stays in preview with that reason.

### Added

- Every rule is mapped to the OWASP Top 10 2021, the OWASP Top 10 for LLM Applications 2025, EU AI Act
  themes, SOC 2 and, where they apply, HIPAA and GDPR (`data/compliance_map.json`).
  `--report compliance:FRAMEWORK` writes a self-contained, printable HTML page with each control's status and
  links to the evidence. This is an aid for reviewers, not a certification or legal advice.
- `vibeaudit update` downloads a signed threat feed: slopsquatted package names (DEP001, also offline), a model
  sunset calendar with retirement dates and replacements (LLM012), and prompt-injection patterns for agent
  instruction files (new preview rule LLM025). The same data ships with vibeaudit; a feed is used only when its
  signature verifies and it has not expired. See docs/THREAT_FEED.md.

## [0.8.8] - 2026-11-13

Phase 1 is complete: the last data, operations and CI checks.

### Added

- Four preview rules:
  - DATA014: personal data (email, phone, name, address, date of birth) stored in vector store metadata.
  - DATA015: a cache-aside read that recomputes on a miss with no lock or single-flight (cache stampede).
  - DATA016: a queue or scheduled job that charges, emails or inserts with nothing that makes a retry safe
    (no idempotency key, processed-job record, upsert or unique constraint).
  - CFG018: a `pull_request_target` workflow that checks out the pull request's code while secrets are
    available.

### Fixed

- Files with thousands of unclosed brackets no longer slow the JavaScript analysis down quadratically:
  bracket matching and statement ends now use one pairing pass per file (a hostile file took 30 to 90
  seconds, now a few). Results on well-formed code are unchanged, which tests check against the old scan.

## [0.8.7] - 2026-11-13

Phase 1 adds the remaining access-control checks.

### Added

  - AUTH015: a password change or reset that keeps the other sessions and refresh tokens valid. Projects
    that revoke sessions or tokens somewhere, and frameworks that do it themselves (Django, Firebase,
    Clerk), are skipped.
  - AUTH016: a signed-in route that queries a table with a tenant column (org_id, team_id, workspace_id)
    without filtering by tenant. Supabase tables under row level security are skipped.
  - AUTH017: an admin, feature-flag or maintenance endpoint that any signed-in user can call (no role check).
    Endpoints with no authentication at all remain AUTH001.
  - FE008: a server action that returns a server secret, or an inline server action that closes over one.

## [0.8.6] - 2026-11-12

Phase 1 adds the remaining LLM checks; Phases 2 and 3 are complete with `vibeaudit studio` and the Redis TTL codemod.

### Added

- Six preview rules for LLM features:
  - LLM019: model output passed as an argument of a program run without a shell (`git checkout <answer>`),
    where a value such as `--upload-pack=...` becomes an option. Arguments after `--` are not reported.
  - LLM020: an agent loop that calls the model for as long as it asks for tools, with no step limit.
  - LLM021: user text placed in a prompt without delimiters, so instructions inside it read like yours.
  - LLM022: web pages or files loaded into a vector store with no cleaning step (chunk poisoning).
  - LLM023: model calls for signed-in users with nothing tracking tokens or cost per user (apps where users
    bring their own API key are skipped).
  - LLM024: a project with tests, none of which touches its LLM code, and no eval setup.
- Tests that pin down two Phase 1 items existing rules already cover: model output used as SQL, a shell
  command or a file path (LLM002), and "fetch this URL" features and redirects fed by request data (BE005,
  BE008).
- `vibeaudit studio`: a local web UI (127.0.0.1 only, token-protected) with routes, data flows and a score
  drill-down.
- `vibeaudit fix` adds an expiry to Redis keys (DATA013): `ex=3600` / `EX` on `set`, or an
  `expire(key, 3600)` after hash, list, set and sorted-set writes.

### Changed

- The fuzz test's time budget uses the median of three calibration runs, so slow shared CI runners no longer
  fail it; it still catches super-linear paths.

## [0.8.5] - 2026-11-12

Phase 1 adds vulnerable transitive dependencies; Phase 3 adds `vibeaudit explain` and CI templates.

### Added

- DEP009 (preview): packages installed through a lockfile that no manifest names, checked for known
  vulnerabilities: npm, pnpm, yarn and bun lockfiles, and poetry, uv, pdm and Pipfile lockfiles. Packages the
  lockfile marks as development-only are left out. With `--offline` it uses the imported OSV index; online it
  makes its own OSV query, so a failure there never hides the direct dependencies' results.
- `vibeaudit explain FINDING`: the rule, the code and the data flow traced back from the finding's line.
- GitLab CI and CircleCI templates (`ci/`), and `junit` and `codeclimate` report formats.

### Changed

- Vulnerability messages say "1 known vulnerability" instead of "1 known vulnerabilities".

## [0.8.4] - 2026-11-12

Phase 1 adds the AI-slop checks; Phase 3 adds monorepo mode and offline use.

### Added

- Three preview rules for code that AI assistants tend to leave behind:
  - QA009: Pages Router code in an App Router file: `getServerSideProps` and the other Pages Router data
    functions (never called there), `next/router` (throws there), and metadata exported from a
    "use client" file.
  - QA010: mock, fake or dummy data returned when a request fails, or used when a response is empty
    (`?? mockPosts`, `or get_fake_items()`). Mocks behind an explicit switch (`USE_MOCKS`, `NODE_ENV`) and
    stand-ins for optional imports are not reported.
  - QA011: the same function, with the same code, in several files of one package. Benchmark and eval
    scripts, agent skills and separately deployed Supabase functions are each treated as standalone.
- `--monorepo`: every package is scanned as a project of its own, against its own manifest and evidence, with
  a score per package.
- Offline and air-gapped use: `vibeaudit update --export/--import` carry the data, including an OSV
  vulnerability index, to a machine without network; `scan --offline` then checks known vulnerabilities
  against it.

## [0.8.3] - 2026-11-12

Phase 1 continues with data, storage and container checks; Phase 3 adds the pre-commit fast path, the PR review bot, three MCP tools and faster re-scans.

### Added

- Four preview rules for data, storage and containers:
  - DATA011: `CREATE INDEX` without `CONCURRENTLY` on a table that already exists, in a migration that can use
    it (Supabase and Prisma migrations run in a transaction and are skipped).
  - DATA012: a Postgres foreign key column with no index that starts with it. MySQL projects are skipped,
    since InnoDB indexes foreign keys by itself.
  - DATA013: a Redis key written with no expiry (`set`, `hset`, `lpush`, `sadd`, `zadd` and similar on a
    Redis client, with no `ex`/`EX` argument and no `expire` call for the key).
  - CFG017: a secret file (`.npmrc`, `.env`, private keys, cloud credentials) copied into the final image, a
    secret build argument used in the final stage, or a whole folder copied from a stage that held a secret.
- `vibeaudit-hook` and the `vibeaudit-secrets` pre-commit hook: the fast path. It checks only the staged lines
  for secrets, from the staged content and one `git diff` call, without scanning the rest of the project.
  CI holds it under 150 ms on a 3-file commit in a 300-file repository; `tools/hook_latency.py` compares it
  with the full `vibeaudit` hook on corpus repositories.
- `vibeaudit review --diff REV`: pull request review comments for the findings on changed lines, with a
  one-click GitHub suggestion when a `vibeaudit fix` codemod rewrites the line inside the diff. `--post`
  sends them with GITHUB_TOKEN and skips comments an earlier run already posted; the action posts them with
  `review: "true"`. Text from the repository is neutralised (no @mentions, no injected markers).
- `--fail-on-regression N`: fail when the whole project's score drops more than N points below the score in
  the `--baseline` report, computed before `--baseline`, `--diff` and `--staged` hide findings.
- MCP tools `audit_current_file` (unsaved content, incremental), `verify_package` (a block, caution or ok
  verdict, import-name mapping, where the project declares the package) and `simulate_migration` (a static
  PostgreSQL dry run: the lock each statement takes, table rewrites and data loss, with a safer alternative).

### Changed

- `watch`, `vibeaudit lsp` and the MCP `audit_current_file` re-scan only what changed: per-file checks are
  replayed when nothing they depend on changed, and the result still equals a fresh scan. A re-scan after
  one edit takes 0.13 to 0.46 s on the benchmark repositories (was 0.33 to 2.8 s).
- Faster scans of Poetry, uv and PDM projects: a lockfile is parsed once, not once per dependency.
- Dependabot also updates the editor extension's npm build tools; minimatch and glob are pinned to
  patched versions.
- The benchmark labels the new findings on the 53-repository corpus, and the seeded infrastructure app
  has a case for each new rule.

## [0.8.2] - 2026-11-12

Phase 3 continues with the language server and the editor extension; severe preview rules gate again.

### Changed

- Severe preview rules gate again. Command injection (BE002), dynamic code execution (BE003), unsafe
  deserialization (BE004), open redirect (BE008) and XSS (FE001) stay in preview with their measured
  precision, but their findings count toward `--fail-on`, the score and the grade by default: for these bug
  classes a miss costs more than a false alarm ([STABILITY.md](STABILITY.md)). This undoes, for these five
  rules, the default introduced when they moved to preview in 0.6.0 and 0.8.0.
- QA007 no longer reports `require("vscode")` in an editor extension (a package.json with `engines.vscode`).
- Git and external tools now run with stdin closed, so a scan started by a server that reads stdin on
  another thread cannot hang on Windows.

### Added

- `vibeaudit lsp`: a Language Server Protocol server (standard library only) with diagnostics, also for
  unsaved buffers, and the `vibeaudit fix` codemods as quick fixes. It never writes files and accepts only
  files inside the workspace.
- `editors/vscode`: a thin VS Code / Cursor extension that starts `vibeaudit lsp`, built as a `.vsix` in CI
  and not published. It runs only in trusted workspaces, and its server settings are machine-scoped.
- `--no-gate-severe-preview` and the configuration key `gate-severe-preview = false` leave the severe preview
  rules out of `--fail-on` and the score. `--include-preview` is unchanged.
- The `gates_in_preview` rule property, shown in `vibeaudit rules --format json`, docs/RULES.md
  (`preview, gates`) and as `"gates_in_preview": true` on findings in the JSON report.

## [0.8.1] - 2026-11-11

Phase 3 starts with `vibeaudit watch`; also AI agent and LLM checks. The new rules are preview.

### Added

- `vibeaudit watch [PATH]`: scans once, then re-scans when files change and prints the findings that
  appeared (`+`) or were fixed (`-`). Unchanged files keep their parse trees, and per-file checks whose
  inputs did not change replay their findings, so a re-scan matches a fresh scan at a fraction of the cost.
  QA006 also computes a module's exported names once per module, which makes every scan faster.
- LLM016: a coding agent allowed to act without asking: `bypassPermissions` or a bare `Bash` grant in
  `.claude/settings.json`, auto-approve settings for VS Code, Cursor and Gemini, MCP servers with every tool
  pre-approved, Codex `approval_policy = "never"` or `danger-full-access`, and scripts that start an agent
  with `--dangerously-skip-permissions`, `--yolo` and similar flags.
- LLM017: a streamed completion in a route that never passes the request's abort signal (JavaScript) or
  checks for a disconnected client (Python), so the model keeps generating after the user leaves.
  All 13 corpus findings are true (10 tuned, 3 held-out).
- LLM018: prompts, chat history or completions written to logs in files that call a model.

### Fixed

- Files in `.vscode/` were skipped, so the MCP check never read `.vscode/mcp.json`. They are scanned now.

## [0.8.0] - 2026-11-11

Phase 2 starts: `vibeaudit fix` repairs findings that have one obvious fix. The benchmark grows to 53
repositories so that more rules can be measured, and rules that the larger corpus shows under 90% move to
preview. No new rules.

### Added

- `vibeaudit fix`: a unified diff (or `--apply`) that fixes findings with one obvious repair: request
  timeouts (REL001), output token limits (LLM003), guarded parsing of model output (LLM011), pinned JWT
  algorithms (BE016, AUTH011), Decimal money columns (DATA004) and CORS origin allow-lists (BE012). A change
  is kept only when the file still parses; line endings and BOMs are kept.
- `vibeaudit fix --llm`: model-written patches for findings without a codemod, written to a `.patch` file
  and never applied.
- MCP tool `auto_repair`: the `fix` diff for a project or one file; it writes nothing.
- `tools/fix_corpus.py`: runs every codemod over the benchmark corpus and checks that the finding goes away,
  the file parses, nothing new is reported and a second run changes nothing.
- 13 benchmark repositories: 7 pinned to the commit before the fix of a published GitHub advisory
  (alerta, wsgidav, waline, flexible-graphrag, vibe-trading, adx-mcp-server, nodejs-whisper) and 6
  deliberately vulnerable training apps (NodeGoat, DVNA, pygoat, dvpwa, DVGA, damn-vulnerable-llm-agent).
  All 826 new findings were read and labelled; 4 of the repositories are held out.
- RESULTS.md reports precision for stable rules only and without the training apps. Stable rules: 94.7%
  tuned, 93.8% held-out. 50 rules now have at least 5 labelled findings (38 before).

### Changed

- Moved to preview with their measured precision: BE002 command injection (50%), BE003 dynamic code
  execution (36%), BE004 unsafe deserialization (36%), BE008 open redirect (83%), QA004 TODO left in code
  (87%), QA005 unfinished stub (0%), QA006 import that does not resolve (held-out 15%: `.js` imports of
  `.d.ts` files) and SEC011 hard-coded password (89%). They are still reported.

### Fixed

False positives on the tuned split, each with a regression test that fails on 0.7.2:

- A `@permission(...)` decorator now counts as an authentication check (AUTH001), and an authenticated
  webhook route no longer needs a signature (AUTH004).
- Unminified copies of well-known libraries (jQuery, Bootstrap, Materialize and others) are treated as
  vendored code.
- A query formatted from a `for name in ['a', 'b']` loop just above it is not reported as SQL injection.
- Helper scripts that print the token they fetch (SEC010), use a local default secret (SEC004), and
  database reset or seed files with demo users (SEC011) are not reported.
- A webhook view that verifies its sender's signature may be `csrf_exempt` (AUTH009).
- Published npm libraries (with a `files` list) and documentation requirement files need no lockfile (DEP005).

## [0.7.2] - 2026-11-11

Third Phase 1 release: API and auth checks, and a held-out benchmark split. The new rules are preview.

### Added

- AUTH011: `jwt.decode()` in Python without `algorithms`, and algorithm lists that mix HMAC with
  public-key algorithms (key confusion).
- AUTH012: a session cookie set without `SameSite` (or with `SameSite=None`) in a project with no CSRF
  protection.
- AUTH013: a webhook that checks an HMAC signature but no timestamp or event id, so a captured request can
  be replayed.
- AUTH014: a rate limit keyed on `X-Forwarded-For` taken as the client sent it.
- BE019: a payment amount or price read from the request and passed to the payment provider.
- BE020: email headers built by formatting values into the header line, or set straight from request data.
- A held-out benchmark split: 8 new pinned repositories (40 in total) whose findings are labelled but never
  used to tune a rule. Held-out precision is 89.7% (131 of 146); the tuned split is at 88.8%.
  [benchmark/RESULTS.md](benchmark/RESULTS.md) shows both per rule.

### Changed

- A rule now leaves preview only with 90% precision on at least 5 held-out findings
  ([STABILITY.md](STABILITY.md)).
- FE007 (hard-coded localhost URL) is preview: 6 of its 7 labelled findings are true.
- Seeded sample apps no longer pin dependency versions (they raised Dependabot alerts).

## [0.7.1] - 2026-11-11

Second Phase 1 release: frontend and accessibility checks. The new rules are preview.

### Added

- UI014: `<img>` without `width` and `height` or any sizing class or style (layout shift).
- UI015: a field error rendered next to an input with no `aria-describedby`, `role="alert"` or live region
  in the component, so screen readers never announce it.
- UI016: a focus outline removed (`outline-none`, `focus:outline-none`, CSS `outline: none` in a `:focus`
  rule) with no visible replacement. Text fields (the caret shows the focus), parts styled by their
  selected or open state, dialog and popover containers and `.min.css` files are not reported.
- UI017: `src`, `href` or `url()` pointing at an image, font, icon or document that is not in the app's
  `public` folder.
- UI007 also reports `window.innerWidth`/`innerHeight` and `crypto.randomUUID()` in server-rendered markup.
- 27 new labelled findings on the benchmark corpus (26 true, 1 false) and seeded cases for all four rules.

### Changed

- The release workflow can be run by hand to rehearse the build, SBOM and signing steps without creating
  a release. The pinned actions were updated to their current major versions (checkout 7, setup-python 7,
  cache 6, upload-artifact 7, attest-build-provenance 4).
- The fuzz test's time limit is scaled to the machine it runs on.

## [0.7.0] - 2026-11-11

First Phase 1 release: CI, supply-chain and infrastructure-as-code checks. All new rules are preview
([STABILITY.md](STABILITY.md)): reported, but not counted toward `--fail-on` or the score until they have
been measured at 90% or more on the benchmark for at least one release.

### Added

- CFG010: third-party GitHub Actions and reusable workflows used by tag or branch instead of a commit SHA
  (GitHub's own `actions/*` and `github/*` are not reported). 19 findings on the benchmark corpus, all true.
- CFG011: `permissions: write-all` in a workflow.
- DEP008: `--extra-index-url` / `extra-index-url` in requirements files, `pip.conf`, `pip.ini`, `uv.toml`
  and `pyproject.toml` (dependency confusion).
- Kubernetes manifests: CFG012 privileged containers, `hostPath`, `hostNetwork`, `hostPID`, `hostIPC`;
  CFG013 workloads whose containers set no resource limits (templated Helm `resources` is accepted).
- Terraform and CloudFormation (AWS): CFG014 public S3 bucket ACLs and disabled public access blocks;
  CFG015 security groups open to 0.0.0.0/0 or ::/0 on SSH, RDP or a database port (or every port);
  CFG016 RDS and EBS storage without encryption at rest, or encryption switched off.
- Seeded benchmark cases for all eight rules (`benchmark/seeded/infra_app`).

### Changed

- A requirements file with an extra index (for example the PyTorch wheel index) now also reports DEP008.
  That is the setup of the 2022 torchtriton dependency-confusion attack.

## [0.6.0] - 2026-11-11

Measurement and trust: every rule's accuracy is now measured on a labelled benchmark, and the rules were
fixed where it showed false positives. No new rules. Overall precision on the benchmark went from 56% to
88% with no true positive lost; details per rule in [benchmark/README.md](benchmark/README.md).

### Added

- Accuracy benchmark: 32 public repositories pinned to exact commits (AI-built apps, LLM apps,
  well-maintained Python and JavaScript projects, one deliberately vulnerable app), with all 524 findings
  read and labelled, plus seeded sample apps. `tools/benchmark.py` prints precision per rule and seeded
  recall ([benchmark/RESULTS.md](benchmark/RESULTS.md)).
- A CI job that fails when a rule's precision drops, a labelled true positive disappears or seeded recall
  drops. A repository that cannot be fetched is retried, then skipped and listed.
- Preview rules ([STABILITY.md](STABILITY.md)): reported, but not counted toward `--fail-on`, the score or
  the grade unless `--include-preview` (or `include-preview = true`) is given. Rule IDs never change
  meaning and are never reused.
- Releases are built by a workflow from the tag, with a CycloneDX SBOM and signed build provenance (GitHub
  artifact attestations) for the wheel, the sdist and the SBOM. See "Verifying a release" in the README.
- [ROADMAP.md](ROADMAP.md).

### Changed

- Eight rules are now preview because their measured precision is under 90%: BE018, DATA001, DATA007,
  DATA010, FE001, QA003, SEC003, UI006. Their findings are still reported; the reason is in
  `vibeaudit rules --format json` and docs/RULES.md. Pass `--include-preview` to gate on them as before.
- BE012 reports an open or reflected CORS origin only together with credentials (without credentials no
  cookies are sent, so another site cannot act as the logged-in user).
- QA003 reports only bare, `Exception` and `BaseException` handlers; naming a specific exception means the
  failure was expected.
- FE001 reports template `|safe` only on values named like user or model input (`user.bio`, `comment`,
  `answer`), not on CMS fields or generated docs.
- All GitHub Actions in this repository and in `action.yml` are pinned to commit SHAs.

### Fixed

False positives found by labelling the corpus, each with a regression test that fails on 0.5.2:

- Django `tests.py` modules were not treated as tests (and counted as "no tests"); code in a library's
  `examples/` folder was reported as application code (credentials are still reported there).
- Minified files with lines under 500 characters on average, and vendored builds kept readable
  ("Original source: .../dist/x-min.js"), were scanned as application code.
- DATA001 and BE001 in migrations, management commands, seed and setup scripts; BE001 on
  `Promise.all(rows.map(...))`.
- DATA007 on variables read only when set (`"X" in os.environ`, `if x:`, a default assigned on the next
  line, a ternary) and on examples inside prompt strings; a Python f-string interpolation still counts.
- BE008 on `url_for()`, `reverse()`, `redirect(model)` and the request's own origin with a fixed path.
- AUTH005 when a setup script enables Row Level Security; AUTH006 on policies `TO service_role`.
- AUTH001 when the handler calls an imported `getAuthedUser()`; AUTH004 with a constant-time signature
  comparison; AUTH003 on `req.auth?.user?.id`, `current_user().id` and admin-only routes; AUTH010 on
  token-based resets and routes that take no credential.
- SEC004 on an error message naming `cookieParser("secret")` and on base or dev settings that
  `production.py` replaces (also CFG006 and BE011, and dev and test settings files); SEC003 on `pub_` and
  `pk_` public keys; SEC011 in seed data files.
- BE003 on a module's own `eval()` function; BE015 on `random.SystemRandom()`; FE004 on Web Worker message
  channels; FE005 on WebAuthn credential ids; BE018 with `npm:zod` imports.
- UI001 and UI010 inside HTML and Django template comments; UI002 on backdrop overlays that close a
  dialog; QA003 with a comment above `pass`; QA005 on `__setitem__` raising NotImplementedError; QA007 on
  PEP 508 direct references (`name @ git+...`) and `djmoney`; DATA003 on `ALTER COLUMN ... TYPE ... USING`.
- Scanning code with an invalid escape sequence printed Python's SyntaxWarning.

## [0.5.2] - 2026-11-10

Fixes from a fourth external audit and from six audit passes run afterwards (a fresh read of the code,
hostile inputs, a real-repository sweep, long-lived process and concurrency, packaging, docs against
behaviour), plus documentation for public use. No new features. Each fix has a regression test that fails
on 0.5.1.

### Security

- A git revision starting with `-` was passed to git as an option. Through the MCP server
  (`changes: "--output=FILE"`) this made `git diff` write a file. Such revisions are refused.

### Fixed

- Secrets in minified files and in committed bundles under `dist/`, `build/` and `out/` were never checked;
  they now get the precise secret checks (provider keys, private keys, service-role JWTs, database URLs).
- 20,000 findings on one long line took 200 s: the inline ignore comment was searched once per finding.
  The project-wide `ATOMIC_REQUESTS` check was run once per route (98 s instead of 59 s for 10,000 files).
  Both are linear now; the test suite runs in about a third of the time.
- `scan()` called from two threads at once mixed up their settings (auth helpers, time budget); scans now
  run one at a time.
- MCP `scan_project` checks its arguments (a bad `min_severity` raised an internal error; `offline: "no"`
  was read as true); `check_package` rejects a non-string version.
- In a zero-context diff, an added line `++ x` looks like a file header and moved later changes to a file
  called `x`.
- LLM010: `search_kwargs` alone counted as a tenant filter.
- API001: a top-level parameter route (`/<slug>`, `app/[slug]`) was taken as proof of a missing prefix;
  template paths with a nested template literal ended early.
- BE007: `'%s' % request.url` into `render_template_string` was missed; the URL, path and Host are now
  taint sources (redirects to the request's own URL are not reported as open redirects).
- SEC004/SEC011 reported usage examples inside Python docstrings.
- QA005 reported `NotImplementedError` in base classes the project subclasses.
- QA007 reported imports under Python version or platform checks, and imports in `examples/` and `docs/`.
- `vibeaudit feedback` accepts absolute paths and backslashes.
- A cache entry with a non-numeric timestamp crashed saving the cache.
- `project_options()` (API, MCP) defaulted to `min_severity="info"`; it is `low`, as in the CLI.
- vibeaudit's own scan reported one finding on itself; it is clean again.
- BE001 reported SQL built from a variable that holds only fixed SQL text and bind markers
  (`where = f"tx IN ({','.join('?' * n)})"`); found on Rubicon and on sec-insights.
- QA003 reported the "this must raise" idiom (`raise AssertionError(...)` at the end of the try body,
  then `except SomeError: pass`).

### Changed

- Tests marked `network` (live registry and OSV) are opt-in (`python -m pytest -m network`); CI runs them
  in a step that cannot fail the build. The test fixture resets the registry circuit breaker per test.
- CI tests Python 3.10 as well; the action job passes a glob in `args`.

### Documentation

- README rewritten for people who have never seen the project: quickstart, every command and flag,
  configuration, CI, pre-commit, MCP, scoring, false positives, limits and what is not covered.
- New: `docs/RULES.md` (the full rule catalogue, generated by `tools/gen_rules_doc.py`),
  `CONTRIBUTING.md`, `SECURITY.md`, complete package metadata.
- `tests/test_docs.py` checks the docs against the code: flags, rules, config keys, examples, action
  inputs, versions.

### Audit findings that did not reproduce

None: all eight findings of the fourth audit reproduced.

## [0.5.1] - 2026-11-10

Fixes from a third external audit; no new features. Each fix has a regression test that fails on 0.5.0.

### Fixed

- The user cache was not thread-safe: registry lookups run in a thread pool, and a save during lookups
  could raise "dictionary changed size during iteration" or drop entries. Every access now holds the lock.
- `--no-cache` switched the cache off for the rest of the process. It now applies to one scan
  (`Options.cache`) and restores the previous setting.
- `vibeaudit update` had no effect on a running process (the MCP server) until restart: the compiled
  retired-model pattern and the loaded package lists are now dropped after a refresh.
- `vibeaudit feedback` could not mark DEP001, DEP003 or DEP004 (its scan was offline) nor findings from
  another settings file or plugin rules; dependency findings are now looked up online through the cache, and
  `--config` and `--plugin` are accepted.
- LLM010 missed a tenant filter built on the lines before the vector search, and reported the route line
  instead of the line of the search call.
- API001/API002 skipped template literals whose `${...}` parts contain quotes, and skipped
  `fetch("/api/users")` when the backend serves `/users`; that mismatch is now reported (with a hint) unless
  a rewrite or proxy is configured.
- DATA010 counted writes through a transaction client (`await tx.order.create(...)`) as outside a
  transaction.
- The test suite failed without `pip install -e` (the MCP test starts `python -m vibeaudit` in a child
  process, which did not see the checkout). Child processes now get `src` on `PYTHONPATH`, and CI runs the
  suite without installing on Linux and Windows. The test fixture now resets every cache, including LLM
  verdicts.

### Audit findings that did not reproduce

- UI013 and files in `public/` that are never loaded (PDFs, images): links whose last segment has a file
  extension were already skipped. Parallel `@slot` segments were already removed, and an intercepting
  `(.)photo` folder only adds a route next to the real one. Guard tests added.
- REL004 and the `Content-Length` header: the pattern is case-insensitive and its `.` matches both `-` and
  `_`. Guard test added.

## [0.5.0] - 2026-11-10

Learning and updates, plus fixes from a second external audit. Each fix has a regression test that fails
on 0.4.0.

### Added

- `vibeaudit feedback false-positive|confirmed RULE FILE:LINE [--note]` records a verdict in
  `.vibeaudit/feedback.json`; later scans hide findings marked as false positives (they follow the code
  when lines move). `vibeaudit feedback list` shows entries and per-rule counts. Ignored with `--no-config`.
- `vibeaudit update` refreshes the popular-package lists and the retired-model list (now
  `data/retired_models.txt`) from the repository, validating each file before use; `--self` upgrades the
  package with pip.
- Registry answers and OSV advisories are cached for a day ("package missing" for an hour), LLM triage
  verdicts for 30 days. `--no-cache` / `VIBEAUDIT_NO_CACHE=1` turns this off.
- `vibeaudit.project_options(path, **overrides)`; `vibeaudit.scan(path)` without options applies the
  project's configuration.

### Fixed

- The project configuration (`.vibeaudit.toml` / `[tool.vibeaudit]`) now reaches `vibeaudit.scan()`, the
  MCP tools, `vibeaudit routes` and `vibeaudit feedback`, not only `vibeaudit scan`.
- MCP `scan_file` finds the project root through `.vibeaudit.toml`, `pyproject.toml`, `package.json` and
  similar files when there is no `.git`; `check_package` resets the network circuit breaker per call.
- DATA004 checks every `.prisma` file (multi-file schemas), not only `schema.prisma`.
- DATA009 reports a nested `sqlite3.connect` once (it matched the unparsed text of every enclosing call).
- DATA006 follows `import datetime as dt` / `from datetime import datetime as DT` and `now(None)`; in SQL
  it only checks CREATE/ALTER TABLE (a `SELECT created_at timestamp` alias was reported).
- DATA008 covers DRF `@api_view`/`@action` and FastAPI `@api_route` handlers.
- DATA010 covers Python routes (Django ORM, supabase-py) and more JS write styles (`Order.create`, Drizzle
  `db.insert(orders)`, Mongoose `doc.save()`, `supabase.from(t).insert`); SDK calls such as
  `openai.embeddings.create` or `stripe.checkout.sessions.create` are not database writes.
- QA006 compares Python imports with module-level names (and `global` declarations and `__all__`);
  function parameters and locals were counted as exports. JS exports are read without comments, and
  `export { a as b }` exports `b`, not `a`.
- QA007 reports an undeclared package once per project (once per package.json) instead of once per file.
- QA008 reports the line of `@ts-nocheck`, also after a block-comment header, and skips generated files.
- `Containerfile` is checked like a Dockerfile.
- The GitHub Action no longer lets bash expand globs in `args` (for example `--exclude legacy/*`).
- `python -m pytest` works from a checkout without installing (pytest `pythonpath`).
- Dependencies are collected once per scan instead of twice; a duplicate key in the import-to-package map
  and a dead branch in the JS resolver were removed.

### Audit findings that did not reproduce

- Prisma, Netlify, Wrangler, Serverless, SAM, Pipfile, setup.cfg and requirements.in files "never loaded":
  every non-binary file is loaded whatever its type, and the checks match these files by name. The
  serverless and manifest cases have guard tests; the related Prisma gap (other `.prisma` names) is fixed.
- DATA002 with an unbalanced call: the slice was harmless (the follow-up search ran on an empty string);
  an explicit guard was added for clarity.
- DATA007 `os.getenv("X") or "default"` was already treated as having a fallback, and the `env.example`
  branch is reachable (files are matched by name); guard test added.
- The `.astro` extension is already a JS file kind.
- The JS lexer's brace depth can only go negative at the top level, where it is never read; inside a
  template expression it pops at zero.
- The default LLM model ids were reported as invalid; they are current ids and were left unchanged.

## [0.4.0] - 2026-11-10

Whole-app release: beyond security, vibeaudit now checks code completeness, data, reliability, more AI
risks, UI and accessibility, and whether the frontend calls routes that exist. 41 new rules (116 static
rules in 12 categories).

### Added

- Quality: QA005 unfinished stubs, QA006 imports of files or names that do not exist (Python and JS/TS,
  with tsconfig `paths` and `baseUrl`), QA007 packages imported but not declared, QA008 `@ts-nocheck`.
- Data: DATA001 queries in loops (N+1), DATA002 whole user records returned to the client, DATA003
  destructive migrations, DATA004 money as float, DATA005 private tables readable by everyone, DATA006
  timestamps without time zone, DATA007 env vars missing from the example env file, DATA008 a database
  client per request, DATA009 SQLite on a serverless host, DATA010 several writes without a transaction.
- Reliability: REL001 HTTP requests without timeout, REL002 blocking calls in async handlers, REL003
  webhooks that are not idempotent, REL004 uploads without a size limit, REL005 in-memory state on
  serverless hosts, REL006 deployed services without a health check.
- AI: LLM010 vector search without a user or tenant filter, LLM011 model output parsed as JSON without
  error handling (JSON mode and schemas are recognised), LLM012 retired model ids, LLM013 MCP servers with
  whole-disk access or plain HTTP, LLM014 secrets in MCP configs (reported once, instead of the generic
  secret rule), LLM015 agents that read untrusted content and have dangerous tools.
- UI, UX and accessibility: UI001 to UI013 (alt text, keyboard access, labels, dead controls, index keys
  on changing lists with inputs, unconfirmed deletes, hydration mismatches, effects without cleanup,
  missing loading or error states, lorem ipsum, missing Next.js error page, missing metadata or viewport,
  links to Next.js paths no page handles).
- Frontend-backend contracts: API001 calls to API paths no route handles, API002 calls with a method the
  route does not accept.
- A 0-100 score per domain (security, AI, quality, data, reliability, UI) in the terminal, JSON
  (`summary.domains`), Markdown and HTML reports.

### Fixed

- The placeholder pattern used by the secret rules was quadratic on a long run of `<` without `>`
  (2.3 s on 40,000 characters on a CI runner); it is now bounded.

### Notes

- Every new rule was run over the 15 real repositories used since 0.2.0; false alarms were fixed at the
  root, each with a regression test that was confirmed to fail when its fix is reverted.
- The contract rules skip projects whose routes use router prefixes (FastAPI `include_router`, Express
  `app.use`, Flask blueprints, Django URLconfs), because prefixes are not resolved yet.

## [0.3.0] - 2026-11-10

Integration release: vibeaudit now fits into editors, agents, pre-commit, pull requests and custom
policies.

### Added

- Configuration in `.vibeaudit.toml` or `[tool.vibeaudit]`: every scan option plus the project's own
  `auth-helpers`, `sanitizers` and `public-paths`. Flags override the file; unknown keys and wrong types
  are errors. `--config FILE` and `--no-config`.
- `--staged` and `--diff REV`: analyse the whole project, report only findings on added or changed lines.
- `vibeaudit routes`: every HTTP entry point with auth, data-write and AI-call status (text, JSON,
  Markdown); the JSON report gains a `routes` section.
- A GitHub Action (`uses: Ashin-06/vibeaudit@v0.3.0`) and a pre-commit hook (`id: vibeaudit`).
- `vibeaudit mcp`: a Model Context Protocol server with `scan_project`, `scan_file`, `list_routes`,
  `check_package` and `explain_rule`.
- A public Python API (`vibeaudit.scan`, `Options`, `Result`, `Finding`, `Route`) and custom rules
  (`rule`, `route_rule`, `file_rule`) loaded with `--plugin`.
- Report formats `prompt` (a fix brief for AI coding assistants) and `badge` (SVG score badge).

## [0.2.1] - 2026-11-09

Fixes for issues raised by an external review of the code. Each has a regression test that fails when the
fix is reverted.

### Added

- Pinned versions from `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock` and
  `Pipfile.lock` are checked against OSV (previously only `package-lock.json` and `==` pins).
- AI001 is a registered rule, so it is listed by `vibeaudit rules` and can be disabled.

### Fixed

- JS lexer: `/>` after an expression (`<C p={1} />`) was read as the start of a regular expression, which
  could hide code on the rest of the line.
- Python: code inside `lambda` bodies was never analysed; lambdas passed to agent tools
  (`Tool(func=lambda cmd: ...)`) now get model-controlled parameters (LLM005).
- Folders named `env/` or `.env/` (for example `src/env/` in T3 and Next.js apps) were skipped as if they
  were virtual environments; only folders containing `pyvenv.cfg` are skipped now.
- JS data flow was per file: a variable tainted in one function was treated as tainted in every function
  of the file. It is now scoped to the function. Parameters of Next.js server actions (exported from a
  `"use server"` file or with an inline directive) are treated as request data.
- `--extra-index-url` (for example PyTorch wheels) no longer switches off the dependency checks for the
  whole requirements file; only `--index-url` / `-i`, which replace PyPI, do.
- The words "places", "replaces" or "workplaces" near a Google API key no longer hide the finding.
- An AWS secret access key ending in `+`, `/` or `=` inside quotes was missed by the AWS pattern.
- A comment mentioning rate limiting (`# TODO: add rate limit`) counted as rate limiting for the whole
  project; comments are now ignored for project-wide evidence.
- Secrets sent to an LLM are redacted more thoroughly: generic secret assignments, hard-coded passwords and
  signing secrets, in addition to provider keys, JWTs, private keys and env assignments.
- `--disable` accepts AI001 and external rule ids such as `bandit:B608`; inline
  `vibeaudit: ignore[...]` rule ids are case-insensitive.
- Two findings of the same rule on identical lines of one file now get distinct fingerprints, so a
  baseline entry cannot hide the other one.
- Documentation stated 73 rules; there are 75 static rules plus AI001. The SEC008 description lists
  NUXT_PUBLIC_ like the check does.

## [0.2.0] - 2026-11-09

Production-hardening release: fuzzing, property tests, a 15-repository false-positive sweep, network
failure tests and a scale test. Every bug below has a regression test that fails when the fix is
reverted.

### Added

- Per-file isolation: a file that triggers a bug no longer stops the scan; it is reported under
  `meta.internal_errors` while every other file is still analysed.
- `--file-timeout` (default 30 s): a cooperative per-file time budget. Files that exceed it, or are nested
  too deeply to parse, are listed under `meta.skipped`.
- Network resilience: retries with backoff for timeouts, resets and 408/425/429/5xx, honouring
  `Retry-After` (capped at 10 s), and a circuit breaker that stops calling a host after five
  consecutive failures. Only a 404 or 410 counts as "package does not exist".
- Test suites: fuzzing (`VIBEAUDIT_FUZZ_ROUNDS`), regular-expression timing, property tests with neutral
  mutations and safe rewrites, stubbed-transport network tests, a scale test (`VIBEAUDIT_PERF_FILES`),
  and a CI stress job.

### Fixed

- Hangs on hostile input: the Python lexer was quadratic on long single-line files (it now uses its own
  linear scanner instead of `tokenize`), and five regular expressions backtracked catastrophically on long
  runs of word characters or blank lines (generic secret assignments, `.env` lines, JS method
  definitions, auth stubs, statement continuation).
- Crashes on malformed `pyproject.toml`, `package-lock.json` and MCP configs, and on registry answers
  with unexpected JSON types.
- HTML reports are plain ASCII whatever the scanned code contains; report files tolerate file names that
  are not valid UTF-8.
- UTF-16 source files are decoded instead of being treated as binary.
- Symbolic links that point outside the project are not followed.
- Non-git folders: `.gitignore` files in subdirectories are honoured (monorepos).
- BE002 no longer flags `subprocess.run([...])` / `execFile(prog, [...])` argument lists; it fires when
  the program itself is controlled (or a shell is used), matching the rule's own fix advice.
- AUTH003 (IDOR) no longer treats the id path parameter itself (for example `user_id`) as proof of an
  ownership check.
- False positives found on real repositories: an AWS access key id alone is medium, not critical;
  database-image default passwords and enum values equal to their key are not hard-coded passwords;
  comparing two submitted passwords is not plaintext storage; `HTMLResponse` of a rendered template is
  not XSS; FastAPI auth through an `Annotated[..., Depends(...)]` alias is recognised; a browser OpenAI
  client pointed at the app's own backend is not a key leak; spreading request data into a model call is
  not mass assignment; `if x in ALLOWED` sanitises; dotted scope names are not secrets; committed `.env`
  templates with only placeholders are not reported; Supabase edge functions that require a bearer token
  (with gateway JWT verification on) count as authenticated.
- A regression introduced during this pass (a local variable shadowing the project in dependency
  collection) was caught by the sweep and fixed before release.

## [0.1.1] - 2026-11-09

### Fixed

- BE001 (SQL injection) no longer reports queries whose only formatted part is a list of bind markers,
  the standard pattern for a variable-length `IN (...)` list, for example
  `f"... IN ({','.join('?' * len(ids))})"`. Recognised forms: `"?" * n`, `["?"] * n`,
  `"?" for _ in ids`, `%s` placeholders via `%` or `.format()`, string concatenation, named or numbered
  markers built from a `range()` or `enumerate()` index (`f":p{i}"`, `f"${i + 1}"`), and the marker
  string or the query built in a separate variable first. Formatting values, identifiers or a join over
  data (`",".join(ids)`) is still reported.
- With `--external auto`, bandit checks that a built-in rule already covers with data flow (B102, B307,
  B201, B301, B506, B501, B602, B605, B608) are left to the built-in rule, so a line vibeaudit judged
  safe is not reported again by bandit. B101 (assert) was already ignored.

## [0.1.0] - 2026-11-09

First release.

### Added

- `vibeaudit scan` command with terminal output and JSON, SARIF 2.1.0, Markdown and HTML reports,
  `--fail-on`, `--min-severity`, `--offline`, `--exclude`, `--disable`, baselines and inline
  `vibeaudit: ignore[RULE]` suppressions.
- `vibeaudit rules` command (text, JSON, Markdown).
- 75 rules in 8 categories: secrets, dependencies and supply chain, backend, frontend,
  authentication and authorization, configuration and deployment, LLM and AI-specific risks, and code
  quality and tests. Mapped to CWE, OWASP Top 10 (2021) and OWASP Top 10 for LLM Applications (2025).
- Python analysis on the AST with taint tracking for request data, model output and agent-tool
  arguments.
- JavaScript and TypeScript (including Vue, Svelte and inline HTML scripts) analysis on
  offset-preserving lexer views, with client/server file classification.
- Route discovery and auth reasoning for Flask, FastAPI, Django REST framework, Express, Fastify, Hono,
  Next.js app router, pages router and server actions, SvelteKit, Supabase edge functions and Firebase
  functions, including middleware, router mounts and imported auth helpers.
- Supply-chain checks: missing packages on PyPI and npm, npm security-holding packages, packages newer
  than 30 days, typosquats of popular packages, and OSV vulnerabilities for pinned versions.
- Configuration checks for Supabase migrations, Firebase rules, Dockerfiles, Docker Compose, GitHub
  Actions and MCP server configs.
- Optional orchestration of gitleaks, osv-scanner, bandit and semgrep, with de-duplication.
- Optional LLM triage and review through Gemini, OpenAI-compatible or Anthropic APIs, with secret
  redaction and a hard request cap. Model verdicts annotate findings and never remove them.
- Test suite with five vulnerable fixture apps and one clean app, compared on exact
  `(file, line, rule)` sets, plus CI on Linux, macOS and Windows for Python 3.9 to 3.13.
