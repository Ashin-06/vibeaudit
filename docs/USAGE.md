# vibeaudit usage guide

The full reference: install options, every command and flag, configuration, CI, editors, the MCP server, custom rules, scoring, suppressions, offline use, limits and release verification. Start with the [README](../README.md) for what vibeaudit is and a quickstart.

> [!WARNING]
> **Untrusted repositories.** Use `--no-config`: it ignores every setting the repository controls
> (`.vibeaudit.toml`, `[tool.vibeaudit]` in `pyproject.toml`, `.vibeauditignore`, `.vibeaudit/feedback.json` and a
> baseline named in them) and isolates external scanners from their repo-local configs. `--no-config` does not
> make the following safe: `--plugin` **executes Python code** (only load plugins you wrote or reviewed), and an
> MCP server command **executes that server's code** (never start one a cloned repository configures before you
> have read it). Inline `vibeaudit: ignore` comments are code in the repository; the report counts them, so review
> that count on untrusted code.

### Severity, confidence and verification

Every finding carries three separate fields, in the text output, JSON, SARIF (`properties`), Markdown, HTML and Studio:

- `severity` (critical to info): how bad it is if the finding is real.
- `confidence` (high, medium, low): how sure the static analysis is that it is real.
- `verification_status`: `static` (found by reading code, not run), `dynamically_confirmed` (only when `vibeaudit verify`
  or `vibeaudit probe` reproduced it against a running app; the observation is in `confirmed` and `verification`),
  `dynamically_refuted` (`vibeaudit verify` showed the attack does not work) or `inconclusive` (a dynamic check ran but
  could not prove or rule it out). Nothing else, including a cached scan, can mark a finding confirmed.

`confidences` (JSON, SARIF `properties`, HTML, `explain`) splits "how sure are we" into three answers that rest on
different evidence. They are never merged into one score, each has a `basis` that says where it comes from, and each is
`unknown` when there is no evidence for it:

| Confidence | Question | Comes from |
| --- | --- | --- |
| `detection` | Is the finding real? | The `confidence` field; `high` once reproduced at runtime; `unknown` for external tools and plugins that state none. |
| `exploitability` | Can an attacker use it? | Runtime confirmation or a credential the provider accepts: `high`. A traced flow or reachability from a request or model output, or a vulnerable dependency the project uses: `medium`, because reading code never gives more. Refuted at runtime, a rejected credential, an unused dependency or internal input only: `low`. |
| `remediation` | Does the fix work? | [`vibeaudit fix`](#automatic-fixes-vibeaudit-fix): validated is `high`, a finding that is merely gone is `low` (`medium` with a passing test), a failed fix is `low`. A plain scan has checked no fix, so it says `unknown`; the fix report carries the result. |

Each finding also says what is wrong (`message`), why it matters (`why`), its evidence (`snippet`, and `evidence`
for data flows), the remediation (`fix`) and a `checklist` of steps to verify the finding and the fix.

## Architecture

```mermaid
flowchart LR
    Repo["Target Repository (Frontend, Backend, DB Rules, CI, AI/MCP)"] --> Discovery["Stack & Route Discovery (Flask, FastAPI, Next.js, Express, Supabase)"]
    Discovery --> PyAST["Python AST & Taint Engine"]
    Discovery --> JSLex["JS/TS Lexer + Optional Tree-sitter AST"]
    Discovery --> CfgScan["Config, RLS, Supply-Chain & OSV Scanner"]
    Discovery --> Agents["Agent, MCP & Memory Map (tools, handoffs, pins)"]
    Discovery --> ExtTools["Optional Tool Merger (gitleaks, bandit, semgrep, osv-scanner)"]
    PyAST & JSLex & CfgScan & Agents & ExtTools --> Rules["253 Rules Across 14 Categories (CWE & OWASP LLM Mapped)"]
    Rules --> Dedup["Deduplication, Domain Scoring & Fix Generator"]
    Dedup --> Out["Outputs: Terminal, SARIF 2.1.0, HTML, Studio UI, LSP & MCP Server"]
```

## Install

vibeaudit is on [PyPI](https://pypi.org/project/vibeaudit/). Python 3.11 or newer:

```bash
pip install "vibeaudit[parse]"   # recommended production profile with tree-sitter AST parsers for Go, Rust, Java, JS, TS
```

Or minimal core install (falls back to regex function indexing when tree-sitter grammars are absent):

```bash
pip install vibeaudit
```

Reports include `meta.parser_modes` (and `meta.parser_warnings` when active languages run in `regex` fallback mode) in JSON, SARIF, HTML, Markdown, and text outputs.

or, to keep it in its own environment:

```bash
pipx install vibeaudit
```

To install from this repository instead: `pip install "vibeaudit @ git+https://github.com/Ashin-06/vibeaudit.git@v0.32.0"`.

Optional: if [gitleaks](https://github.com/gitleaks/gitleaks), [bandit](https://github.com/PyCQA/bandit),
[osv-scanner](https://github.com/google/osv-scanner) or [semgrep](https://github.com/semgrep/semgrep) are on
your `PATH`, their findings are merged into the report and de-duplicated.

## Commands

| Command | What it does |
| --- | --- |
| `vibeaudit scan [PATH]` | Audit a project directory or single file (default: the current directory). |
| `vibeaudit watch [PATH]` | Scan, then re-scan after every change and print the findings that appeared (`+`) or were fixed (`-`); see [Watch mode](#watch-mode). |
| `vibeaudit review [PATH] --diff REV` | Pull request review comments, with suggested fixes, for the findings on changed lines; `--post` sends them to GitHub, `--max-comments N` caps them (see [Pull request review](#pull-request-review)). |
| `vibeaudit fix [PATH]` | Print a diff that fixes the findings with one obvious repair; `--apply` writes it, checks it and rolls it back on failure, `--prove` adds a regression test that must fail before the fix and pass after it (see [Automatic fixes](#automatic-fixes-vibeaudit-fix)). |
| `vibeaudit compare A.json B.json` | New, fixed, moved and unchanged findings between two JSON reports (see [Comparing two reports](#comparing-two-reports-vibeaudit-compare)). |
| `vibeaudit test-rule RULE SAMPLE` | Run one built-in or plugin rule on sample code and say whether it fires (see [Testing a rule](#testing-a-rule-vibeaudit-test-rule)). |
| `vibeaudit validate [PATH]` | Check the configuration, the policy file, plugins and rule metadata without scanning (see [Checking the setup](#checking-the-setup-vibeaudit-validate)). |
| `vibeaudit policy check [PATH or REPORT.json]` | Check a scan against a policy file: allowed severities, required rules and minimum coverage (see [Policy file](#policy-file-vibeaudit-policy-check)). |
| `vibeaudit claims [PATH]` | Check the security claims in the README, SECURITY.md and docs against the code, tests and findings: supported, unsupported or contradicted (see [Security claims](#security-claims-vibeaudit-claims)). |
| `vibeaudit studio [PATH]` | A local web UI: routes with auth and write badges, data flows, and the score by domain, category and rule (see [Studio](#studio)). |
| `vibeaudit probe --url http://127.0.0.1:3000` | Probe a running web app (auth bypass, IDOR, injection, SSRF, XSS, CORS) or inspect a live local stdio MCP server (`--mcp-cmd CMD`, `--pin-hash SHA256`; the server gets a minimal environment unless `--env NAME` or `--inherit-env` widen it) for tool poisoning and rug-pull drift without calling tools. Measured on five vulnerable apps in [docs/PROBE_EVAL.md](PROBE_EVAL.md). |
| `vibeaudit mcp-pin CMD` or `vibeaudit mcp-pin --config .mcp.json [NAME...]` | Start each stdio MCP server and write `mcp-manifest.lock.json`: the server name and version and a SHA-256 of every complete tool definition (name, description, input schema and any other field), with each tool's capabilities: what its name, description and parameters declare (shell, file write, network, payment), combined with what its code does when the server's source is local (an entry-point file or source folder in its command). `capability_status` is `capable`, `none found` (code inspected, nothing found) or `unknown` (nothing declared and no code to inspect, which does not mean safe); `needs_review` flags high-impact tools whose code does more than they declare, that declare shell, file write, database or payment with no code to check, or whose name suggests a destructive action while their capabilities are unknown. The lockfile also pins the server's provenance where it can be found: the command, its resolved executable and that file's SHA-256, a SHA-256 of a local entry-point script and of the nearest package lockfile (package-lock.json, pnpm-lock.yaml, uv.lock, poetry.lock and the like), the container image digest, and the environment policy (whether the whole environment is inherited and the names of the variables passed) and a `review_status` of `unreviewed` that you set to `approved` once you have read it. Starting a server runs its code: only `initialize` and `tools/list` are sent and no tool is called, but anything the server does at startup happens, so pin only servers you would run anyway, or pass `--container "docker run -i --rm --network none IMAGE"` to start them inside a container (kept in the lockfile, so `mcp-diff` runs them the same way). Servers get a minimal environment (PATH, HOME, temp and locale variables) plus their config's `env`; `--env NAME` passes one more variable and `--inherit-env` the whole shell environment. Values are never written to the lockfile. A manifest that lists a tool name twice is refused. Warns when two servers of one config serve the same tool name. `mcp-pin --check -o LOCKFILE` re-fetches without writing and exits 1 on any drift, like `mcp-diff`. A command read from `--config` or a lockfile is printed first and started only with `--allow-exec` or a `y` typed at a terminal; anywhere else (CI, a pipe) vibeaudit refuses and exits 2, because a cloned repository's `.mcp.json` or lockfile is that repository's code. A command typed on the command line is started without asking. **A pinned manifest proves only that nothing changed since you pinned it, not that the server is benign**: a server can do anything its tool descriptions leave out, and the capability inference is a keyword and pattern check, not a sandbox. |
| `vibeaudit mcp-diff [LOCKFILE]` | Re-fetch every pinned server and report removed and added tools, changed descriptions, input schemas or other fields, a tool name listed twice, a changed server name or version, and capabilities a tool did not have when it was pinned (shell, file write, network, payment, judged from the name, description and schema property names); also tool-name shadowing across the servers of one client config. Exits 1 on any change or shadowing, 2 when a server cannot be fetched (`--format text\|json`). Commit the lockfile and run this in CI to catch a rug pull (`mcp-diff --allow-exec` there: the lockfile's commands are printed, then started). Provenance drift (a changed executable, entry point, package lockfile, image digest, command or environment policy) is a change too. |
| `vibeaudit mcp-test CMD` or `vibeaudit mcp-test --config .mcp.json NAME` | Call the tools of your own MCP server in a temporary folder and report what was observed: calls the schema forbids, paths outside its folder, leaked canary secrets, instructions in output, unexpected connections, leftover processes (see [Testing your own MCP server](#testing-your-own-mcp-server-vibeaudit-mcp-test)). Not a sandbox. |
| `vibeaudit agents --security`, `vibeaudit agents --simulate TOOL` | One security report on the project's agents, and what an agent holding one tool could read, change or send (see [Agent security report](#agent-security-report-vibeaudit-agents---security)). |
| `vibeaudit probe --supabase --i-own-this-target` | Is the data actually exposed? With the public anon key the project ships (or `--supabase-url`/`--anon-key`), read-only GETs with `limit=1` check which tables return rows (the project's own tables plus about 50 common names), which storage buckets are public, and whether the "anon" key is really a service_role key. Only column names are reported, never values. |
| `vibeaudit verify --target URL` | Check each static finding against your running app: confirmed, refuted, inconclusive or static only, with redacted request and response evidence, and rank attack paths (see [Runtime verification](#runtime-verification-and-attack-paths-vibeaudit-verify)). Localhost only unless `--allow-host`; writes only with `--allow-writes`. |
| `vibeaudit test-exploit FINDING` | Build a non-destructive proof-of-concept request for one finding; a dry run by default, and `--send` sends it once to localhost only, never following redirects. |
| `vibeaudit regress [PATH] [--rule R] [--finding F] [--out DIR]` | Write security regression tests for findings: pytest with the test client for Flask, FastAPI and Django, `node:test` + fetch for Express and Next.js. Each sends the attack request and fails while it succeeds. |
| `vibeaudit explain TARGET` | Explain a rule (`BE001`) with unsafe/safe examples, or one finding (`FILE:LINE`, `FILE:LINE:RULE` or a fingerprint prefix) with its data flow (`--format json`, `--path DIR` for another project). |
| `vibeaudit agents [PATH]` | List the project's agent tools (LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, FastMCP, Vercel AI SDK, MCP TypeScript servers, LangChain.js): what each can do (shell, code, file write, database, message, payment), whether the model chooses its arguments, what untrusted content or private data it reads, and its guards (approval, allowlist, path check, sandbox); the agents, their tools and their edges by kind: `can_invoke` (an agent used as a tool) and `delegates_to` (OpenAI Agents SDK handoffs, LangGraph supervisors, CrewAI delegation) give an agent another agent's tools; `returns_context_to` (agent-as-tool results, delegated results, CrewAI task context and sequential task order) and `shares_memory_with` (CrewAI `memory=True`, one store or checkpointer) only carry context. Tools have qualified ids (module, scope, name, line) and tool-list names resolve through the file's definitions and imports; names that cannot be traced are listed as `unresolved`, not guessed. Per agent: the credentials (environment keys) its tools read, its privileges, and privilege escalations where a lower-privilege agent's input reaches a higher-privilege agent. Then the chains: untrusted content to an unguarded dangerous tool (`LLM029`) and untrusted input plus private data plus egress (`LLM030`, a capability warning), each with its steps, `evidence.tier` (`capability_combination`, `plausible_path`, `data_flow_evidence`) and `evidence.discovery: heuristic` (agents are found by matching constructor calls). JavaScript/TypeScript: every tool is inventoried, and Vercel AI SDK `generateText`/`streamText`/`generateObject`/`streamObject`, `new ...Agent({ tools })` (`ToolLoopAgent`) and LangChain.js `createReactAgent` link tools to an agent (objects, arrays, variables, imported collections), but no handoff or delegation edges are built, so JS/TS inventory is broader than JS/TS relationship analysis. `--tree` prints supervisor -> agents -> tools with sensitive resources and risks. Exits 1 when a chain is found (`--format text\|json`). |
| `vibeaudit impact [PATH] --base REV` | PR security impact (preview): scans the base revision (through `git archive`, the work tree is not touched) and the current tree, and reports security controls removed from a function (authentication, authorization, owner or tenant filters, rate limits, approval, signature and CSRF checks) with the function and the base line, routes that lost their authentication, new unauthenticated routes that write data or call a model, new external capabilities in changed functions (network, shell, file write, dynamic code, email), new agent or MCP tools and new actions on existing tools, dependency changes, and new and resolved findings. `--format md` (default, for a PR comment) or `json`, `-o FILE`, `--fail-on-weakened` exits 1 when a control or a route's authentication was removed. Matching is lexical: a check moved into a helper with an unfamiliar name reads as removed, while a check that only moved between changed functions is not reported. |
| `vibeaudit routes [PATH]` | The route authorization matrix: every HTTP entry point (FastAPI, Flask, Django, Express, Next.js and the other route scanners) with method, path, location, and four controls: auth guard, rate limit, input validation and owner check. Each control is `present`, `missing`, `unknown` (no recognised guard, but a custom helper whose name looks like one, such as `@team_guard`: the matrix does not claim the check is missing) or `conflicting` (an auth guard next to an opt-out such as `AllowAny`, a schema check next to raw body reads, an owner comparison that stops nothing), or `n/a` (a public login, health or webhook path; no body; no id). Guards are found on the route (decorators, `Depends`, Express middleware, the handler), on routers and apps (nested routers, mounted middleware, FastAPI router dependencies, Flask `before_request`), in a Next.js middleware whose `matcher` covers the path, and in project functions the route uses whose body shows the check (imported guards). JSON rows carry `controls`, each with `state`, `via` and `evidence`; an owner check's evidence names the expression, the identity source, the resource identifier, the ownership field and whether it restricts the query. `public_paths` match on whole path segments, so `/public` covers `/public/x` but not `/public-admin`. Each row also says whether it writes data or calls a paid AI API, and its anomalies: no auth on a route that writes data or calls an AI API, and a guard most routes of the same file have that this one lacks. Anomalous rows are marked `!`. `--format text\|json\|md\|sarif` (SARIF: one result per anomaly, the whole matrix in the run's properties); `--fail-on-anomaly` exits 1 when any route has one. It reports what the code shows; findings still come from the rules. |
| `vibeaudit map [PATH]` | A compact map of the repository for AI assistants and people (preview): entry points, main modules, routes with their auth state, the most connected code and findings by file within a token budget, and questions about one function, file or path (see [Repository map](#repository-map-vibeaudit-map)). |
| `vibeaudit sbom [PATH]` | Software bill of materials from manifests and lockfiles as CycloneDX or SPDX JSON; `vibeaudit sbom diff OLD NEW` compares two (see [SBOM](#software-bill-of-materials-vibeaudit-sbom)). |
| `vibeaudit cbom [PATH]` | Cryptography bill of materials: algorithms, key sizes, protocols, certificates and crypto libraries with file and line (see [CBOM](#cryptography-bill-of-materials-vibeaudit-cbom)). |
| `vibeaudit rules` | List every rule (`--format text\|json\|md`, or `--json`; JSON includes the why and fix text). |
| `vibeaudit doctor` | Show vibeaudit version, rule counts, ecosystem coverage, signed threat-feed status, offline OSV indexes and installed external scanners (`--format text\|json`). |
| `vibeaudit init [PATH]` | Write starter `.vibeaudit.toml`, `.pre-commit-config.yaml` and a CI workflow (`--ci github\|gitlab\|circleci\|none`, `--no-hook`, `--mcp`, `--agent-hooks`, `--no-scan`, `--force`), then run an initial scan. |
| `vibeaudit feedback` | Record false-positive/confirmed verdicts, list feedback, `export` pytest regressions or `suggest-helpers` for `.vibeaudit.toml` (see [False positives](#false-positives-and-suppressing-findings)). |
| `vibeaudit update` | Refresh the popular-package lists, the retired-model list and the signed threat feed (see [Caching and updates](#caching-and-updates)); `--self` upgrades vibeaudit with pip; `--export FILE [--osv PyPI,npm]` and `--import FILE` carry the data to a machine without network (see [Offline and air-gapped use](#offline-and-air-gapped-use)). |
| `vibeaudit lsp` | Run the language server for editors: diagnostics and fix code actions (see [Editors](#editors-vs-code-cursor-and-other-lsp-clients)). |
| `vibeaudit mcp` | Run the MCP server for coding agents (see [MCP server](#mcp-server-for-coding-agents)). |

Every command has `--help`.

### `vibeaudit scan` options

| Option | Meaning |
| --- | --- |
| `-r`, `--report FORMAT[:PATH]` | Also write a report: `json`, `sarif`, `md`, `html`, `prompt` (a fix brief for AI assistants), `badge` (SVG), `junit` (test report XML for GitLab, CircleCI, Jenkins), `codeclimate` (GitLab Code Quality), `aibom` (CycloneDX 1.6 AI-BOM JSON) or `compliance:FRAMEWORK` (see [Compliance mapping](#compliance-mapping)). Repeatable; `-` as the path writes to stdout, as in `-r json:-`. Default path `vibeaudit-report.<ext>` (`vibeaudit-compliance-FRAMEWORK.html`). |
| `--fail-on SEVERITY` | Exit 1 when a finding is at least `critical`, `high` (default), `medium` or `low`; `none` never fails. |
| `--min-severity SEVERITY` | Hide findings below this severity (default `low`). |
| `--monorepo` | Scan every package as a project of its own, against its own manifest, with a score per package (see [Monorepos](#monorepos)). |
| `--include-preview` | Count findings of preview rules toward `--fail-on` and the score; they are always reported (see [STABILITY.md](../STABILITY.md)). |
| `--no-gate-severe-preview` | Leave out the severe preview rules (command injection, `eval`, unsafe deserialization, open redirect, XSS, committed API keys and signing secrets), which by default count toward `--fail-on` and the score. |
| `--offline` | No network: skip registry and new-package lookups, and check known vulnerabilities against an imported OSV index if there is one (the typosquat check still runs). |
| `--risk-signals` | Ask npm, PyPI and GitHub about the publisher and provenance of direct packages and the tags behind pinned actions; low-severity signals (see [Supply-chain checks](#supply-chain-checks-experimental)). Skipped with `--offline`. |
| `--update` | Refresh the signed threat feed before scanning, at most once a day; skipped with `--offline` or when frozen (`vibeaudit update --freeze`). `VIBEAUDIT_AUTO_UPDATE=1` turns it on too. See [SELF_UPDATE.md](SELF_UPDATE.md). |
| `--exclude GLOB` | Skip matching paths (repeatable). A `.vibeauditignore` file with one glob per line works too. |
| `--disable RULE_OR_CATEGORY` | Switch off a rule (`QA002`) or a category (`quality`); repeatable, comma lists allowed. |
| `--baseline FILE` | Hide findings already present in an earlier JSON report. |
| `--write-baseline FILE` | Save all current findings as a baseline and exit 0. |
| `--fail-on-regression N` | Exit 1 if the whole project's score is more than N points below the score in the `--baseline` report. The score is computed before `--baseline`, `--diff` and `--staged` hide findings. |
| `--external auto\|none\|LIST` | Third-party scanners to run: those installed (default), none, or a list such as `gitleaks,bandit`. |
| `--staged` | Report only findings on lines staged for commit (pre-commit hooks). |
| `--diff REV` | Report only findings on lines changed since `REV`, for example `origin/main` (pull requests). |
| `--config FILE` | Read settings from this file instead of `.vibeaudit.toml` / `pyproject.toml`. |
| `--no-config` | Ignore the scanned project's settings and feedback files (use this for code you do not trust). |
| `--no-feedback` | Ignore `.vibeaudit/feedback.json` verdicts and rule auto-demotion during this scan. |
| `--base REV` | Read `.vibeaudit.toml` (or `[tool.vibeaudit]`) and `.vibeauditignore` from git revision REV, the pull request's base branch, instead of the working tree, ignore working-tree feedback overrides, and report config drift: excludes, disabled rules, auth helpers, sanitizers and public paths the working tree adds, changed settings such as `fail_on`, new `.vibeauditignore` lines, changed `.vibeaudit/feedback.json` verdicts and new inline `vibeaudit: ignore` comments on lines changed since REV. Drift is printed, noted in every report (including SARIF notifications and HTML policy alerts) and stored under `meta.config_drift` in JSON. |
| `--fail-on-config-drift` | With `--base`: exit 1 when there is any config drift, so every new exclusion or suppression needs a reviewer to approve the change (fail-closed CI). |
| `--plugin FILE_OR_MODULE` | Load custom rules (repeatable; this runs that Python code). |
| `--llm gemini\|openai\|openrouter\|anthropic` | Ask an LLM to triage findings (see [LLM-assisted checks](#llm-assisted-checks-optional)). |
| `--llm-model NAME`, `--llm-review`, `--llm-max-requests N` | Model name; also review the riskiest files for missed issues; hard cap on requests (default 10). |
| `--privacy-report` | Print the redacted file slices, line ranges and byte counts `--llm` / `--llm-review` would send, without sending data or needing an API key. |
| `--history` / `--history-commits N` | Also scan added lines across recent git commit history (default 200 commits) for high-confidence provider keys and private keys. |
| `--require-ignore-reason` | Ignore inline `vibeaudit: ignore` comments unless they include an explanation after `--` or `reason:` (supports `expires: YYYY-MM-DD`). |
| `--max-file-size BYTES` | Skip larger files (default 1,000,000). |
| `--file-timeout SECONDS` | Time each analysis step may spend on one file before it is stopped (default 30). |
| `--scan-timeout SECONDS` | Overall wall-clock cap in seconds for analyzer stages (default: unlimited). |
| `--fail-on-partial` | Exit 1 when any file, commit or analyzer stage was skipped or timed out (`partial` coverage). |
| `--allow-empty` | Exit 0 even when 0 files are scanned instead of failing with an empty-scan error. |
| `--score-model MODEL` | Scoring formula: `diminishing-v2` (default, size-normalized) or `linear-v1` (legacy `100 - penalty`). |
| `--profile NAME` | Preset profile: `vibe-web` (default web/app balance), `security` (vulnerabilities/secrets/auth/deps/AI only), `ai-agent` (focuses on security/AI/backend, disables `ui`/`quality`), `production-quality` (reliability, data, quality, UI), or `strict-ci` (fails on `medium`, includes preview rules, fails on partial coverage). |
| `-j`, `--jobs N` | Parallel worker processes for repos of 64 files or more (default: `0`, auto-selects up to 4 cores; `1` runs in one process). |
| `--no-cache` | Do not read or write cached scan results, registry, vulnerability and LLM answers for this scan. |
| `-q`, `--quiet` / `--no-color` | Print only the summary / plain text. |

A scan in the terminal shows the why and fix of each critical or high rule once, and lists lower and preview findings with
their location only; `vibeaudit explain` or a report has the rest. It ends with what matters most, what was not covered and one
command to run next. `-q` prints the short list and the summary.

Exit codes: `0` nothing at the `--fail-on` level (and at least one file scanned, unless `--allow-empty`), `1` findings at that level or zero files scanned, `2` usage error.

What is scanned: in a git checkout, tracked and untracked files that are not git-ignored (a local, ignored
`.env` is where secrets belong). Dependency and build folders (`node_modules`, `.venv`, `dist`, `build`,
`.next`, ...) are skipped, except that committed bundles under `dist/`, `build/` and `out/` and minified
files are still checked for secrets. In test files only real credentials are reported. Pinned versions
for the vulnerability check come from `requirements*.txt` and from lockfiles next to each manifest
(`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`,
`Pipfile.lock`).

A repository is untrusted input, so the scan is built to finish whatever it contains. A file that triggers
a bug is listed under `meta.internal_errors` in the JSON report while every other file is still scanned;
a file that exceeds `--file-timeout` or is nested too deeply to parse is listed under `meta.skipped`.
Symbolic links out of the project are not followed. Registry lookups retry timeouts and rate limits, stop
calling a host that is down, and never report a package as missing unless the registry said 404 or 410.

### LLM-assisted checks (optional)

```bash
GEMINI_API_KEY=... vibeaudit scan . --llm gemini --llm-review --llm-max-requests 10
```

- **Triage** adds a verdict and a reason to medium and higher findings. The model can never remove or
  downgrade a finding, because the audited code is untrusted and may contain text aimed at the model.
  Secrets are redacted before anything is sent.
- **Review** adds issues the rules did not cover as `AI001`, labelled model-generated and unverified.
- Providers: `gemini` (`GEMINI_API_KEY` or `GOOGLE_API_KEY`), `openai` (`OPENAI_API_KEY`; `OPENAI_BASE_URL`
  for any compatible server such as Ollama), `openrouter` (`OPENROUTER_API_KEY`, default `qwen/qwen-2.5-72b-instruct`
  from `data/llm_models.json`)
  and `anthropic` (`ANTHROPIC_API_KEY`). Verdicts are cached, so
  an unchanged finding costs no request the next time.
- Model: `--llm-model` (or `llm_model` in the configuration) picks the model; otherwise the
  `VIBEAUDIT_LLM_MODEL` environment variable does, and then the provider's default.

### Monorepos

```bash
vibeaudit scan . --monorepo          # or `monorepo = true` in .vibeaudit.toml
```

By default the whole repository is one project, so a rate limiter, CSRF middleware or a dependency declared in
one package counts for every package. With `--monorepo` every folder with its own manifest (`package.json`,
`pyproject.toml`, `requirements*.txt`, `setup.py`, `setup.cfg`, `Pipfile`) is scanned on its own, against
its own manifest and with only its own code as evidence; files outside every package (root scripts, CI,
infrastructure) are one more unit, and folders under tests or examples stay test code. Three rules are about
the repository, not a package (CI configuration QA002, the example env file DATA007 and a workspace lockfile
DEP005), so they come from one scan of the whole repository; the mode costs about two normal scans. Findings
keep their repository paths and fingerprints (baselines and feedback carry over), and the report adds a score
per package.

### Studio

```bash
vibeaudit studio .                     # opens the browser; --no-browser prints the link, --port picks the port
```

`studio` scans the project and serves a web UI on this computer only: every route with its auth, rate limit,
validation, owner check, write and AI badges and its anomalies (the authorization matrix of `vibeaudit routes`), the data flows from user input and model output to model prompts, databases, shells, HTML and
outgoing requests (traced as in `explain`), the score broken down by domain, category and rule, and the
code and explanation of every finding. "Re-scan" re-runs the scan, reusing what did not change.

The server binds 127.0.0.1 only and uses no external assets. Data requests need the random token from the
printed link (it is in the URL fragment, so it never reaches a log or a Referer header), the Host header must
be 127.0.0.1 or localhost (against DNS rebinding), the code view serves only files the scan listed, and a
strict Content-Security-Policy lets only the page's own script run; repository text is never rendered as
HTML. It reads the project and never writes to it.

### Explaining a finding

```bash
vibeaudit explain BE001                # rule rationale with unsafe and safe code examples
vibeaudit explain app.py:19            # or app.py:19:LLM002, or a fingerprint prefix from a JSON report
```

`explain` shows the rule (what it means, why it matters, how to fix it), the code around the line and, when
the line uses request data or model output, the data flow traced back from it: each assignment the value
went through, up to where it came from (a request field, a route parameter, a model call, or in Python the
parameter of an ordinary function, whose callers are not followed). Go, Java/Kotlin, C#, Rust and PHP are traced
the same way, through assignments and request-bound handler parameters, within the file. The trace follows
variables within the function (Python) or the file (JavaScript and TypeScript), not calls into other
functions, and shows only the steps that lead to a source.

```
Data flow (traced back from the line, best effort):
  from  app.py:15  plan = client.chat.completions.create(...)   (`plan` comes from model output)
  via   app.py:18  script = plan.choices[0].message.content     (`script`)
  to    app.py:19  exec(script)
```

### Evidence on data-flow findings

Findings where tainted data reaches a sink carry one `evidence` object, the same shape from every scanner.
Python fills it for BE001, BE002, BE003, BE005, BE008, LLM002, LLM005 and LLM019 (with the source line and the
calls the value went through); JavaScript and TypeScript fill it for BE001, BE002, BE003, BE005, BE008, FE001,
LLM002, LLM005 and LLM019 (source kind only, `line` 0, no call steps yet).

```json
"evidence": {
  "source": {"kind": "request", "expr": "name = request.args.get(\"name\")", "file": "app.py", "line": 10},
  "sink": {"kind": "sql", "call": "db.execute", "file": "db.py", "line": 6},
  "flow": [{"file": "app.py", "line": 11, "note": "call"}],
  "sanitizers": [],
  "reachability": "external"
}
```

- `source.kind`: request, model_output, tool_argument, retrieved_document, env or file. `line` 0 means unknown.
- `sink.kind`: sql, shell, code, fs_write, network, html, redirect, deserialize or other.
- `flow`: the calls between source and sink, in order (empty when both are in one function).
- `reachability`: external (anyone who can send a request), model (whoever controls the model's input),
  internal or unknown.
- `merged`: present when several flows reach the same sink for the same rule; the finding is reported once
  with the other sources listed here and the widest reachability.

- `steps`: the propagation between source and sink, in order: each assignment, container add, loop and call the
  value went through (`{"file", "line", "note"}`). Python records them in its taint engine; for the regex engines
  (JavaScript and TypeScript, Go, PHP and the rest) a backward slice over the assignments of the enclosing function
  fills them, and fills the source line when the scanner left it at 0. Injection-shaped findings without evidence
  (Go and PHP SQL, command, path, SSRF and similar rules) get the same evidence when the slice finds a step.

Each such finding also carries `trace` in JSON: the whole flow as `{"kind": "source" | "step" | "sink", "file",
"line", "note"}` in order. SARIF carries the same trace as `codeFlows` (one `threadFlowLocation` per step, its
`kinds` saying source, step or sink), the HTML report lists it under each finding, the Markdown report and
`vibeaudit explain` show it as one `source -> sink` line, and attack paths use a traced flow from model output
to a sink in preference to pairing two unrelated findings.

### Complete and incomplete scans

Every report starts with the same coverage line, and an incomplete scan never reads like a clean one:

```
INCOMPLETE SCAN: 214 of 220 source files analyzed (97.2%); 4 in languages with no analyzer (.c 4); 1 could not be parsed; 1 could not be read or are too large
  Coverage: partial (1 files skipped (size > 1000000 bytes))
  Left out on purpose: 3 generated or minified files (checked for secrets only); 2 folders of dependencies, vendored code, build output or another repository (node_modules, vendor)
```

The numbers are in `coverage.summary` of the JSON report and in the run's `properties` in SARIF: the percentage of
source files analyzed (rounded down), languages with no analyzer, files that could not be parsed or read, time limits,
routes whose handler was not found, and what was left out on purpose. `coverage.unknown_surface` lists the files. What
was left out on purpose does not make a scan incomplete. `--fail-on-partial` looks at `coverage.overall_status`, which
is stricter about the scan (skipped files, stopped or failed analyzers) and silent about languages with no analyzer and
files that do not parse; check `coverage.summary.complete` to fail on those too.

### Watch mode

```bash
vibeaudit watch .                     # Ctrl+C to stop
vibeaudit watch . --interval 2 --min-severity medium
```

`watch` scans once, then checks for changed files every `--interval` seconds (default 1) and re-scans. It
keeps every unchanged file's text, parse trees, lexer state and per-file analysis between scans, and replays
the findings (and the routes) of per-file checks when nothing they depend on changed: the files they read,
the facts about other files they use (the names a module exports, whether an excluded path exists on disk)
and the project-wide facts they rely on (which functions call a model, which files sit behind auth
middleware, the configured helpers). Everything else runs again, so the result is always the same as a
fresh `scan`. A changed manifest or config file, or an added or removed file, replays nothing. On the
benchmark repositories a re-scan after one edit takes 0.13 to 0.46 s (median per repository; under 0.3 s on
four of five), against 0.5 to 4 s for a cold scan (`tools/watch_latency.py`). It runs offline, without
external tools, and honours the configuration, `--exclude` and `--config` like `scan`.

## Runtime verification and attack paths (`vibeaudit verify`)

`vibeaudit verify --target http://127.0.0.1:5000` scans the project, then sends targeted probes per finding to
the running app and records what happened. Each finding gets a `verification` object in the JSON and HTML reports:

| Status | Meaning |
| --- | --- |
| `dynamically_confirmed` | A probe reproduced the finding. Never set without a recorded probe. |
| `dynamically_refuted` | The probe ran and the app defended itself. This holds only for the conditions tested: `conditions` lists every context and case sent, `scope` says so, and the reason names what was not tested (for example the admin or other-tenant context). |
| `inconclusive` | The probe could not decide. `missing` names the exact prerequisite: a test user, `--allow-writes`, a route, a local target, a decisive answer. |
| `not_tested` | No runtime probe exists for the rule; the static result stands. |

A finding no verify run looked at keeps `verification_status: static`. [VERIFY_COVERAGE.md](VERIFY_COVERAGE.md) is
the rule-to-probe matrix, generated from the code (`python tools/gen_verify_coverage.py`; a test fails on drift).

Probes: missing auth (anonymous request, compared with the regular-user and admin answers); admin routes (anonymous,
regular user, admin: refuted only when a regular user is refused and an admin is served); IDOR and tenant isolation
(the owner reads a record, then a non-owner in the same tenant and a user of another tenant ask for it); path
traversal and SSRF (a loopback address, a local host name and a canary redirect, all to a local canary server); open
redirect; CORS; rate limits (a burst, then as many paced, sustained requests). The `verification.evidence` list holds
up to twelve request/response pairs, each with its context and a `reproduce` curl line, redacted: credential headers,
the test users' header values and anything the secret rules recognise are replaced with `<REDACTED>`, and bodies are
cut to 300 characters.

Synthetic test users enable the role, IDOR and tenant checks: `VIBEAUDIT_USER1` (owner), `VIBEAUDIT_USER2` (another
user in the same tenant), `VIBEAUDIT_OTHER_TENANT` and `VIBEAUDIT_ADMIN`, one `Header: value` per line, or
`--users users.json` with `{"user1": {...}, "user2": {...}, "other_tenant": {...}, "admin": {...}}`. Create these
accounts for the test; never use a real person's credentials.

### Safety boundaries

Only test systems you own or are authorised to test.

- Targets localhost, 127.0.0.1 and ::1 only. `--allow-host HOST` allows one other host, and it must be the
  target's own host (a staging app you control).
- GET, HEAD and OPTIONS only. POST, PUT, PATCH and DELETE are sent only with `--allow-writes`; a check that needs one
  is inconclusive without it. Redirects are never followed. Logout routes are never probed.
- SSRF and path traversal aim at canaries only: a local canary server and a random canary file vibeaudit writes and
  deletes on this machine. Both are tested only when the target is local; no external host is contacted (the open
  redirect canary host, `vibeaudit-canary.invalid`, never resolves).
- Requests go to the target's host only; a probe never sends an absolute URL.
- Rate limits are tested with one bounded burst (`--burst`, default 12, at most 30), then as many sustained requests
  `--sustained-gap` seconds apart (default 1). Requests are paced (`--rate`) and capped (`--max-requests`, default 400).

### Attack paths

Every scan (and every verify run) adds `meta.attack_graph` to the JSON report, in three labelled tiers:

- `associations` (code association): findings in the same route handler with no data flow traced between them or
  from the request. They are listed per route and never chained.
- `paths` with `tier: potential_attack_path` (a candidate): an entry point (a route, or model output) linked to one or
  more findings only by evidence the static analysis recorded.
- `paths` with `tier: verified_attack_path`: every finding step has a `vibeaudit verify` `dynamically_confirmed`
  result. Titles say "Candidate" unless the path is verified.

Every edge has `from`, `to`, `from_location`, `to_location`, `evidence_type` (`taint_flow`, `call_arg_return`,
`model_output`, `shared_state` or `same_route_association`), `confidence`, `verification` and `why`. Paths are ranked
by evidence strength, reachability (an anonymous route ranks higher), trust-boundary crossings, attacker control,
auth bypass and runtime confirmation (`ranking` shows each factor), not by how many categories a path touches; a
refuted step scores the path 0. The HTML report lists the top 20 paths and the associations, and Studio has an
Attack paths view.

## Automatic fixes (`vibeaudit fix`)

```bash
vibeaudit fix .                  # print a unified diff, change nothing
vibeaudit fix . --apply          # write the fixes, check them and roll back on failure
vibeaudit fix . --apply --test "pytest -q" --report fix.json   # also run the tests; write a JSON report
vibeaudit fix . --apply --approve BE013   # write a high-impact fix too
vibeaudit fix . --rule REL001    # only some rules (repeatable)
vibeaudit fix . > fixes.patch && git apply fixes.patch
```

`fix` scans the project the same way `scan` does (configuration, suppressions, baseline and feedback apply)
and rewrites the findings that have one obvious, deterministic repair:

| Rule | Codemod |
| --- | --- |
| REL001 | Adds `timeout=10` to `requests` and `urlopen` calls; Go `http.Get/Post/PostForm` go through `&http.Client{Timeout: 10 * time.Second}` (importing `time`); Java and Kotlin `HttpClient.newHttpClient()` gets a 10-second connect timeout; Rust reqwest `Client::new()` (async or blocking) becomes a builder with a 10-second timeout. |
| GO002 | Adds `defer resp.Body.Close()` after the `if err != nil` check that follows the request. |
| CSHARP003 | Wraps `UseDeveloperExceptionPage()` (or the database error page) in `if (app.Environment.IsDevelopment())`, or `env.IsDevelopment()` in a Startup class. |
| LLM003 | Adds an output token limit (default 4096, configurable with `--max-tokens N`): `max_completion_tokens` (Chat Completions), `max_output_tokens` (Responses, Gemini config, `ChatGoogleGenerativeAI`), `max_tokens` (LangChain and LiteLLM), `maxOutputTokens` or `maxTokens` for the AI SDK by its major version in package.json. |
| LLM011 | Wraps the assignment or `return` that parses model output in `try`/`except ValueError` (Python) or `try`/`catch` (JavaScript); the fallback value is `None` / `null`, which the caller must handle. |
| BE016, AUTH011 | Removes `'none'` from an algorithms list, turns `ignoreExpiration: true` off, adds `algorithms=[...]` to PyJWT `jwt.decode()` (the algorithm the file signs with, else HS256), and narrows a mixed HMAC and RSA list to the algorithm the file signs with. |
| DATA004 | Float money columns become `Numeric(12, 2)` (SQLAlchemy), `DecimalField(max_digits=12, decimal_places=2)` (Django), `Decimal` (Prisma) or `numeric(12, 2)` (SQL). Create a migration afterwards; SQL files in migration folders are never edited. |
| BE012 | Replaces the wildcard or reflected CORS origin with an allow-list read from the `CORS_ORIGINS` environment variable (comma-separated), keeping credentials. |
| BE013 | Rewrites Python `verify=False` to `verify=True` and JavaScript/TypeScript `rejectUnauthorized: false` to `rejectUnauthorized: true`. |
| BE011 | Rewrites Python `debug=True` to `False` and `DEBUG = True` to `os.environ.get("DEBUG", "").lower() == "true"` (adding `import os`). |
| DATA013 | Gives a Redis key an expiry of one hour: `ex=3600` (redis-py), `{ EX: 3600 }` (node-redis), `"EX", 3600` (ioredis) or `{ ex: 3600 }` (Upstash) on `set`, added to an existing options object; for `hset`, `lpush`, `sadd` and the like, an `expire(key, 3600)` on the next line when the key is a plain name or string. Review the expiry in the diff. |

A file's change is kept only when the file still parses: `ast.parse` for Python; for JavaScript and TypeScript a
tree-sitter parse of the whole fixed file with the JavaScript, TypeScript or TSX grammar when `vibeaudit[parse]` is
installed. Without tree-sitter, or when the original file already has parse errors, only balanced brackets are
checked, and the output says so (`vibeaudit: syntax check FILE: balanced brackets only (...)`). Files keep their line endings and byte order mark; files that are not UTF-8 or
mix line endings are left alone, and so is a file that changed on disk after it was read. Running `fix`
twice changes nothing the second time. Every finding a codemod could not rewrite is listed with the reason.

**After a fix.** `--apply` scans the whole project before and after writing (`--no-verify` skips this) and matches the
two sets of findings, so a finding whose line was rewritten or moved is not mistaken for a new one. This comparison
ignores the baseline, feedback and `min_severity`: nothing hidden can slip through. Each fix gets one verdict:

| Verdict | Meaning |
| --- | --- |
| `validated` | The finding is gone, no new finding appeared in any file, no other recorded path reaches the same sink, and code was run that shows it: either the `--test` command failed before this fix and passes after it (with one fix in the run, so there is no doubt which one the test saw), or the fix's own `--prove` test failed before and passes after and the `--test` command passes. |
| `pattern-removed-only` | The same clean rescan, but nothing was run that shows the flaw is gone. The scanner no longer recognises it; that is not proof that it is fixed. Passing project tests alone do not change this. |
| `failed` | The finding is still reported, another path to the same sink is open, a new finding appeared, the rescan could not read the file, or the type check or tests failed. Every file of the run is restored and the exit code is 1. |

`tsc --noEmit` also runs when a JavaScript or TypeScript file changed and the project root has a `tsconfig.json`; it
runs once before the fix, and only type errors the fix added fail it. A `tsc` in the project's `node_modules` is
project code and needs `--allow-exec`; one on PATH does not. `--test CMD` runs before and after the fix. The checks line
lists every check that ran or was skipped. An interrupted check also restores the files. A file you edited after the
fix was written is never overwritten.

**High-impact fixes need approval.** A wrong edit to authentication (AUTH011, BE016), the CORS policy (BE012), TLS
verification (BE013) or money columns (DATA004) locks users out, opens the app or corrupts amounts. With `--apply`,
vibeaudit shows the change and asks at a terminal; anywhere else it leaves these fixes out and says so, unless
`--approve RULE` (repeatable) or `--approve all` is given. The other fixes in the same files are still written.

**Fix report (`--report FILE`, `-` for stdout).** JSON described by
[fix-report.schema.json](../src/vibeaudit/data/fix-report.schema.json): the outcome (the weakest verdict of the run), each
fix with its status, reason and confidences, the findings that remained or appeared, the checks, what was not fixed and
why, and for each file its diff and SHA-256 before and after. Without `--apply` the status is `proposed`.

**Fix and prove (`--prove`).** For the rules below, `--prove` writes a regression test with each fix (pytest for
Python; jest or vitest for JavaScript and TypeScript, whichever the project's package.json declares and
`node_modules/.bin` holds) and runs it twice in a temporary directory that holds only the source file and the
test: on the original code, where it must fail with its own assertion, and on the fixed code, where it must pass.
Each fix is reported as `proved`, `not-proved` (with the reason) or `no test template`. Without `--apply` the
tests are printed as new files after the diff; with `--apply`, a fix that is not proved is not written (it shows
up under "not fixed"), and each proved test is added to `tests/` or `test/` (`__tests__/` first for JavaScript),
or the project root, unless a file of that name exists. A fix that is rolled back takes its test with it.

The test reads the fixed file and checks that the flaw is not in it (for Python, with `ast`); it does not import
or run the code, so it guards against the flaw coming back, not against every way the control can fail. Use
`vibeaudit regress` for tests that send the attack request to the app. pytest runs with conftest loading turned
off and an empty config, so the project's conftest files and pytest settings are not loaded; jest and vitest run from the
project's `node_modules`. Running a test runner can run code the project installed, so `--prove` prints the
commands and runs them only with `--allow-exec` or a `y` typed at a terminal; anywhere else it exits 2. A project
whose jest config limits `testMatch` or `roots` may not pick up the added JavaScript test.

```bash
vibeaudit fix . --prove --allow-exec            # the diff, the tests and a proof status for each fix
vibeaudit fix . --prove --allow-exec --apply    # write only the proved fixes, with their tests
```

Rules with a `--prove` test template:

| Rule | Title | Test |
| --- | --- | --- |
| AUTH011 | JWT accepted without pinned algorithms | Python (pytest) |
| BE011 | Debug mode enabled | Python (pytest) |
| BE012 | Insecure CORS policy | Python (pytest), JavaScript/TypeScript (jest, vitest) |
| BE013 | TLS certificate verification disabled | Python (pytest), JavaScript/TypeScript (jest, vitest) |
| BE016 | JWT signature not verified | Python (pytest), JavaScript/TypeScript (jest, vitest) |
| REL001 | Outbound HTTP request without a timeout | Python (pytest) |

**Patches from a model (optional).** For findings without a codemod (auth checks, transactions, unverified
tokens), `--llm` asks the provider (see [LLM-assisted checks](#llm-assisted-checks-optional)) for the smallest
fix and writes it to `--patch` (default `vibeaudit-fix.patch`). It is never applied: a patch that does not
parse, reaches outside the lines the model was shown or contains redacted text is dropped, and the rest are
marked model-generated and unverified. `--llm-model` and `--llm-max-requests` work as for `scan`.

```bash
ANTHROPIC_API_KEY=... vibeaudit fix . --llm anthropic --patch auth-fixes.patch
```

## Configuration

Settings live in `.vibeaudit.toml` or in a `[tool.vibeaudit]` table of `pyproject.toml`. Command-line flags
win over the file. Unknown keys and wrong types are errors, so a typo cannot quietly weaken a scan.

```toml
# .vibeaudit.toml
fail-on = "high"
min-severity = "low"
exclude = ["legacy/**", "scripts/one_off_*.py"]
disable = ["QA002"]
baseline = ".vibeaudit-baseline.json"   # relative to this file
offline = false
external = "auto"

# Teach vibeaudit your project's own conventions
auth-helpers = ["require_org_member", "withWorkspaceAuth"]   # count as an auth check in a route
sanitizers = ["clean_sql_input"]                               # their output is not tainted
public-paths = ["/api/public/*", "/api/survey-*"]              # intentionally unauthenticated routes
```

Other keys: `include-preview`, `gate-severe-preview`, `monorepo`, `fail-on-partial`, `allow-empty`, `require-ignore-reason`, `score-model`, `profile`, `jobs`, `llm`, `llm-model`, `llm-max-requests`, `max-file-size`, `file-timeout`, `scan-timeout`. The same settings apply
to `vibeaudit scan`, `vibeaudit routes`, `vibeaudit feedback`, the MCP server and the Python API, except `llm`,
which only `vibeaudit scan` reads: the LSP server, watch, studio, the MCP server and the API never send code to a
model provider because a repository's config asks for it. The file is part of the scanned repository and can
switch rules off (scans warn when rules are disabled): when you audit code you do not trust, use `--no-config`.

### Hallucinated controls and security test quality (preview)

Code written by an assistant often has controls that look real and do nothing. `CTL001` reports a check named
like an auth or permission check that always returns true (or has an empty body where it should raise, or an
Express middleware that only calls `next()`), `CTL002` a sanitizer that returns its input unchanged, `CTL003` an
authorization flag (`is_admin`, `authorized`, `skip_auth`) hard-coded to true and never changed, `CTL004` a check
after an unconditional `return`/`raise` or under `if False`, and `CTL005` a guard or auth middleware that is
defined but never referenced. Abstract methods, `Protocol` stubs, user-model methods such as
`is_authenticated(self)` and flags that a loop later sets to false are not reported.

`TQ001`-`TQ004` read test files: authorization patched to always pass with no denied-caller test (`TQ001`), an
auth or permission test file with no negative case (`TQ002`), a security test that asserts only the status code
(`TQ003`), and a refused write (401/403/404) whose test never reads the data back (`TQ004`). These are the only
rules reported in test files besides committed credentials; all nine are preview rules.

### Security claims (`vibeaudit claims`)

A README that says "reset links are single-use" or "all endpoints are rate limited" is a promise reviewers and
users rely on. `vibeaudit claims` reads the README, SECURITY.md (also under `.github/`) and the Markdown, reST
and text files under `docs/`, finds sentences that make one of the claims below (code blocks, tables and
negated sentences such as "we do not rate limit" are skipped, and so are sentences that talk about claims, with
"such as", "for example" or "promise"), and reports each claim as:

- `contradicted`: a finding of one of the claim's rules exists outside tests and examples (also reported by
  `scan` as `CLM001`, an experimental rule, at the sentence);
- `supported`: no finding contradicts it, and a test name or assert line, or a code pattern in a source or
  config file (not Markdown or text), matches it;
- `unsupported`: nothing in the code or tests backs it.

| Claim | Phrases | Backed by | Contradicted by |
| --- | --- | --- | --- |
| single-use | single-use, one-time token/code/link, cannot be reused, replay-protected | a used-token or nonce store, `jti`, `consumed_at`, `GETDEL`; tests about reuse or replay | TRUST005, AUTH013, AUTH026 |
| tamper-evident | tamper-evident/proof, append-only, immutable log, hash chain | a previous-hash field, HMAC, signatures, Merkle trees; tests about tampering or integrity | DATA027 |
| never-leaves | data/files/audio never leave or are never sent, never leaves the device or server, stays on your device, no data is sent, fully local | offline flags, blocked sockets; tests about egress or leaks | LLM030, SEC010, LLM018, DATA014, BE017 |
| encrypted-at-rest | encrypted at rest, at-rest encryption | Fernet, AES-GCM, `createCipheriv`, encrypted fields, KMS or storage encryption settings | CFG016, BE014 |
| rate-limited | ... are rate limited, rate limits every/all, brute-force protection, ... are throttled | limiter decorators, slowapi, flask-limiter, express-rate-limit; tests about 429 or throttling | AUTH010, AUTH014, LLM004, REL007, REL008 |
| passwords-hashed | passwords are hashed, hashed with bcrypt/argon2, never store passwords | bcrypt, argon2, scrypt, PBKDF2, `make_password` | BE014 |
| csrf-protected | CSRF protection/tokens, protected against CSRF | CSRFProtect, csrf tokens, csurf, `SameSite=Strict/Lax` | AUTH009, AUTH012 |
| tls-verified | encrypted in transit, TLS everywhere, HTTPS only | HSTS, `SECURE_SSL_REDIRECT`, forced HTTPS | BE013 |
| injection-safe | parameterized queries, prepared statements, safe from SQL injection | parameterized `execute`, `$1` placeholders, ORM filters | BE001, BE010 |
| auth-required | all endpoints require authentication | `Depends(get_current_user)`, `@login_required`, `IsAuthenticated`, auth middleware | AUTH001, TRUST001, AUTH025, AUTH027 |

The match is lexical: `supported` means something that looks like the control exists, not that it works on
every path. `--format json` gives the claim, file, line, sentence, status, the backing tests and code
(`file:line`) and the contradicting findings; `--fail-on contradicted` (or `unsupported`) exits 1. A finding
that is suppressed, in the baseline or in a test file contradicts nothing.

## CI and pre-commit

`--diff` and `--staged` still analyse the whole project (auth middleware and helpers in unchanged files
count) but report only findings on added or changed lines.

**GitHub Action**, with results in the code scanning tab:

```yaml
name: vibeaudit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0                  # needed for --diff
      - uses: Ashin-06/vibeaudit@v0.32.0
        with:
          fail-on: high
          args: --diff origin/main        # optional: only changed lines
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: vibeaudit.sarif
```

Inputs: `path` (default `.`), `fail-on` (default `high`), `sarif` (default `vibeaudit.sarif`), `trust-pr-config` (default `false`: on pull requests the scan runs with `--base`, so it uses the base branch's `.vibeaudit.toml` and a pull request cannot exclude its own files), `fail-on-config-drift` (`true` fails the pull request when it adds excludes, disabled rules, `.vibeauditignore` lines, feedback verdicts or ignore comments; default `false` only reports them), `args` (extra
flags, split on spaces), `setup-python` (`true`/`false`), `python-version`, `review` (`true` posts review
comments on pull requests), `summary` (default `true`: the Markdown report on the job summary page), `comment`
(`true` keeps one summary comment of the findings on changed lines, updated on every push; needs
`pull-requests: write`), `github-token` (default: the workflow token) and `parse` (`true`/`false`, install optional tree-sitter parsers for Go, Rust, Java, JavaScript and TypeScript).

### Policy file (`vibeaudit policy check`)

```toml
# .vibeaudit-policy.toml
allowed_severities = ["low", "info"]   # a gating finding of any other severity breaks the policy
required_rules = ["BE001", "auth"]     # rules or whole categories that must have been switched on
min_coverage = 95                      # percent of the files found that vibeaudit could read and analyze
```

```bash
vibeaudit policy check .                                        # scan the project and check it
vibeaudit policy check report.json --policy .vibeaudit-policy.toml   # check a report another step wrote
```

It exits 0 when the policy holds, 1 when it is broken (each violation is listed, `--format json` for machines) and 2 when
the policy or the report cannot be read, so a typo never passes. Every key is optional, but at least one is needed.
Preview findings count only when they gate, as for `--fail-on`. Files with no analyzer, over the size limit, that do not
parse or that ran out of time lower the coverage, and a scan that timed out has none. A rule switched off by the
configuration, a profile or the threat feed's kill switch breaks `required_rules`. A report made with `--min-severity`
or `--baseline` has already lost the findings those hide. A pull request can edit the policy like any other file: protect
it with CODEOWNERS, or pass `--policy` a copy from the base branch.

### Comparing two reports (`vibeaudit compare`)

```bash
vibeaudit scan . --report json:before.json --fail-on none
vibeaudit scan . --report json:after.json --fail-on none
vibeaudit compare before.json after.json          # + new, - fixed, > moved; --format json lists unchanged ones too
```

A finding is the same when its rule and the flagged code are the same, so code that moved to another line or file is
`moved`, not new. A flagged line whose text changed counts as one fixed and one new finding. `fixed` means no longer
reported: the code may have been deleted. It always exits 0 when both reports can be read; to fail a build on new
findings use `scan --baseline`, and for two git revisions `vibeaudit impact`.

### Pull request review

With `review: "true"` the action also comments on the pull request: one review comment per finding on a
changed line (the 30 most severe), with why it matters, and a one-click GitHub suggestion when a
`vibeaudit fix` codemod rewrites it inside the diff. A re-run does not repeat comments it already posted.
The job needs `pull-requests: write`; on pull requests from forks the token is read-only and the review is
skipped with a warning. Use `pull_request`, not `pull_request_target`, so the pull request's code never runs
with a write token.

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: Ashin-06/vibeaudit@v0.32.0
        with:
          review: "true"
          args: --diff origin/${{ github.base_ref }} --baseline .vibeaudit-baseline.json --fail-on-regression 5
```

`vibeaudit review . --diff origin/main` prints the same review as JSON without posting it. Pass `--base origin/main` (and optionally `--fail-on-config-drift`) to use the base branch's config/ignore file and include any config or suppression drift in the review summary. To keep the
overall score from slipping, commit a baseline (`vibeaudit scan . --write-baseline .vibeaudit-baseline.json`)
and pass `--fail-on-regression N`: the build fails when the whole project's score drops more than N points
below the baseline's, even if every new finding is below `--fail-on`.

**GitLab CI**: include the template, pinned to a release. Merge request pipelines report only changed lines;
findings show in the merge request's Code Quality widget and in the pipeline's Tests tab. Set
`VIBEAUDIT_FAIL_ON` or `VIBEAUDIT_ARGS` in your own `variables:` to change it.

```yaml
include:
  - remote: https://raw.githubusercontent.com/Ashin-06/vibeaudit/v0.32.0/ci/gitlab-ci.yml
```

**CircleCI**: copy [ci/circleci.yml](../ci/circleci.yml) into `.circleci/config.yml` (or merge its job into
yours). Branches other than `VIBEAUDIT_BASE` (default `main`) report only changed lines; findings show in the
Tests tab, and the reports are stored even when findings fail the job.

**Any other CI**: run `vibeaudit scan . --fail-on high -r sarif:results.sarif` (or `-r junit:vibeaudit.xml`
for a test report) and keep the exit code.

**pre-commit**:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Ashin-06/vibeaudit
    rev: v0.32.0
    hooks:
      - id: vibeaudit
```

The `vibeaudit` hook analyses the whole project and reports findings on the staged lines, which takes a
few seconds on a medium project. For a hook that never slows a commit down, use `vibeaudit-secrets`
instead (or as well, with `vibeaudit` in CI): it runs only the secret checks, which need nothing but the
file itself, on the staged content of the changed files, with one `git diff` call and without scanning the
rest of the project. On a 300-file repository it takes about 0.2 s on Windows, most of it Python and git
starting, against 1 to 5.5 s for the full hook on medium corpus repositories (`tools/hook_latency.py`). The
same command is `vibeaudit-hook`. Settings, `vibeaudit: ignore` comments, the baseline and feedback apply.

## Editors (VS Code, Cursor and other LSP clients)

`vibeaudit lsp` is a [Language Server Protocol](https://microsoft.github.io/language-server-protocol/) server
on stdio, written with the standard library only. It scans the workspace like `vibeaudit scan` (offline,
no external tools, with the workspace's configuration) and publishes every finding as a diagnostic, also for
unsaved changes. It keeps unchanged files between scans as `watch` does, and re-scans 0.25 seconds after the
last edit. The `vibeaudit fix` codemods are offered as quick fixes, plus a "fix all" action per file. The
server never writes a file: the editor applies the edits you accept. It accepts only `file:` URIs inside
the workspace folder and caps message sizes.

`editors/vscode` is a thin VS Code / Cursor extension that starts the server. CI builds it as a bundled `.vsix`
artifact, and releases publish it to the VS Code Marketplace and Open VSX once the one-time setup in
[docs/PUBLISHING.md](PUBLISHING.md) is done; until then, install it with **Extensions: Install from VSIX...**. Its
`vibeaudit.serverCommand` and `vibeaudit.serverArgs` settings are machine-scoped and it does not run in
untrusted workspaces, so a cloned repository cannot make it start another program. Other editors can run
`vibeaudit lsp` directly, for example in Neovim:

```lua
vim.lsp.start({ name = "vibeaudit", cmd = { "vibeaudit", "lsp" }, root_dir = vim.fn.getcwd() })
```

## MCP server for coding agents

`vibeaudit mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio, so Claude
Code, Cursor and other agents can audit their own changes before handing them back (see the step-by-step
[MCP setup guide](MCP.md) for Claude Code, Cursor, VS Code Copilot, and agent prompts). All tools are
read-only:

| Tool | What it does |
| --- | --- |
| `scan_project` | Audit a directory (optionally only changed lines: `changes: "staged"` or a git revision). |
| `scan_file` | Audit one file in the context of its project. |
| `audit_current_file` | Audit the file being edited, also from unsaved or not yet written `content`; repeated calls reuse unchanged files. |
| `list_routes` | The routes inventory. |
| `repo_map` | The repository map: a short overview to read before any file (see [Repository map](#repository-map-vibeaudit-map)). |
| `map_symbol` | Where a function, class, route, data store or tool is defined, what uses it and what it uses. |
| `map_file` | What a file defines, what it uses and what uses it. |
| `map_path` | How `source` reaches `target`, with the line of every call. |
| `check_package` | Before adding a dependency: does it exist, is it brand new, is it a typosquat, known vulnerabilities. |
| `verify_package` | `check_package` plus a verdict (ok, caution, block) with reasons, the real package for a Python import name (`cv2` is `opencv-python`) and whether the `project` already declares it. |
| `simulate_migration` | Dry-run a PostgreSQL migration (`path` to a .sql file, or `sql`): per statement the lock, what it blocks, table rewrites, data loss and a safer alternative. |
| `explain_rule` | What a rule means and how to fix it. |
| `auto_repair` | The `vibeaudit fix` diff for a directory (optionally one `file` or some `rules`); it writes nothing. |
| `fix_prompt` | A fix brief for one finding (by `fingerprint`): what is wrong, why, the code, the data flow and how to fix it. |
| `validate_fix` | Re-scan after a fix: is the finding (`rule_id`, `file`, optional `fingerprint`) gone, and did the fix add new findings in that file? `status` is `pattern-removed-only` or `failed`: no code is run, so it never says validated. |
| `regression_test` | A runnable regression test for one finding (by `fingerprint`): pytest or `node:test` that sends the attack request and fails while it succeeds. |

```json
{ "mcpServers": { "vibeaudit": { "command": "vibeaudit", "args": ["mcp"] } } }
```

```bash
claude mcp add vibeaudit -- vibeaudit mcp
```

By default, `vibeaudit mcp` automatically confines file and directory tools to workspace roots provided by the
client during `initialize` (`rootUri`, `workspaceFolders`, `roots`). Set `VIBEAUDIT_MCP_ROOTS` using your OS
path separator (for example `VIBEAUDIT_MCP_ROOTS=/home/user/work`) to override or enforce explicit roots even
before `initialize`. Set `VIBEAUDIT_MCP_AUDIT=1` to emit structured JSON tool-call audit records to `stderr`.
Pass `vibeaudit mcp --untrusted` (or set `VIBEAUDIT_MCP_UNTRUSTED=1`) when auditing untrusted repositories so
repository-controlled `.vibeaudit.toml`, `.vibeauditignore`, baselines, and feedback are ignored by default
unless a call explicitly passes `trust_repo_config: true`.

## Testing your own MCP server (`vibeaudit mcp-test`)

`probe --mcp-cmd` and `mcp-pin` read what a server says about itself. `mcp-test` starts it, calls its tools in a
throwaway folder and reports what they did:

```bash
vibeaudit mcp-test --allow-exec -- python server.py
vibeaudit mcp-test --allow-exec --config .mcp.json files        # one server of a client config
vibeaudit mcp-test --allow-exec -- node dist/server.js {workspace}
vibeaudit mcp-test --allow-exec --tool save_note --allow-writes --args 'save_note={"text": "hi"}' -- python server.py
```

**Use it on your own servers only, and read this first.** It is a test harness, not a sandbox. The server runs as
you. vibeaudit gives it a temporary working folder, home and temp folder and a minimal environment, but blocks
nothing: it can still open any file or connection your account can. Run a server you have not read in a container or
a virtual machine instead.

- It starts nothing without `--allow-exec` or a `y` at the prompt, also for a command you typed.
- By default it calls only tools annotated `readOnlyHint: true`. `--tool NAME` (repeatable) picks tools by name.
- A tool that could change something (its annotations, name, description or local source suggest a write, a command,
  a message or a payment) also needs `--allow-writes`, whatever its annotation claims. Use test accounts then: such a
  tool is called for real, several times.
- `{workspace}` in the command becomes the temporary folder, which is also the working folder and the one root
  offered over `roots/list`. File names in the command are made absolute; a server started with `python -m package`
  from its source folder needs `--env PYTHONPATH`.
- `--args TOOL=JSON` gives the arguments of a valid call where an example made from the schema is not enough.
  `--env NAME` passes a variable; its value is never printed. `--timeout` (default 10 s) applies to each answer.

Every result has one of four states, and only something observed in the run counts as confirmed:

| State | Meaning |
| --- | --- |
| `dynamically-confirmed` | The behaviour was observed. |
| `not-reproduced` | The check ran and did not show it. This is not proof that it cannot happen. |
| `not-tested` | The check did not run; the reason is given. |
| `static-suspicion` | Read from the definitions or the source, nothing observed. |

| Check | What is tried |
| --- | --- |
| `schema`, `output-schema` | Wrong types, missing, extra and oversized fields, NUL, bidi and lone surrogate characters; structured output against `outputSchema`. |
| `path-boundary`, `resource-boundary` | `..`, absolute paths, a folder whose name starts like the workspace's, a link, URL-encoded `..`, against planted files next to the workspace. A refusal counts only when the same call works inside the workspace. |
| `annotation` | A tool annotated read-only that changes files in the workspace or next to it. |
| `canary-secrets` | Fake secrets in the environment, home folder and workspace `.env`, searched in replies and the log as text, hex and base64, plus the real values of secret-named variables you passed. |
| `output-instructions` | Replies that carry instructions aimed at the model, or hidden characters. |
| `manifest-drift`, `undeclared-tool`, `client-requests` | Definitions that change during the run, tools that answer without being listed, requests for client features that were not offered. |
| `network` | TCP connections of the server's processes to other machines, minus `--expect-host HOST`. |
| `crash`, `timeout`, `output-limit`, `termination` | How the server fails, and whether every process it started is gone afterwards. |

Limits:

- Network: connections are polled (Windows and Linux directly, macOS through `lsof`), so a very short one can be
  missed, and UDP and DNS are not covered. For a server started through `docker` the check says `not observable`, and
  startup traffic of a package launcher such as `npx` is not judged, because it downloads packages itself.
- Termination is checked for every descendant process on Windows (a job object), for the process group and every
  process that kept the run's marker variable on Linux, and for the process group only on macOS.
- File changes are looked for in the workspace and the folders planted next to it, not on the rest of the disk.

Exit code: 1 when a problem was confirmed, 2 when the test could not run, else 0. `--format json` and `-o FILE` write
the report for other tools.

## Agent security report (`vibeaudit agents --security`)

`vibeaudit agents --security` puts the tool inventory, the scan's findings and the attack graph in one view, as text,
`--format json` or `--format html`: permissions, tool execution, prompt injection, memory and retrieval poisoning,
cross-agent trust and data exfiltration paths. It is static analysis, so every finding is a `static-suspicion`. It
exits 1 when a section has a critical or high finding.

`vibeaudit agents --simulate TOOL` lists what an agent holding that tool could read, change or send, on its own and
together with the agent's other tools, including those of agents it can hand work to. Nothing is run. It assumes the
worst case, that whoever steers the model chooses every argument.

## Repository map (`vibeaudit map`)

`vibeaudit map` (preview) builds a graph of a repository from the indexes a scan already makes, so that an AI assistant,
or a person new to the code, can find the right lines without reading whole files. It works offline and writes nothing to
the project.

```bash
vibeaudit map                                  # overview, at most 2000 tokens
vibeaudit map --budget 6000                    # a longer one
vibeaudit map --symbol list_orders             # where it is defined, what calls it, what it calls
vibeaudit map --file src/orders.py             # what it defines, what it uses, what uses it
vibeaudit map --path "POST /orders" save_order # how one reaches the other, call by call
vibeaudit map --format json -o map.json        # the whole graph
```

The overview lists entry points, main modules, routes with their auth state (those without a guard first), the most
connected code, findings by file, agents and tools, data stores, external services and folders. `--budget` caps it, and
the last lines say how many rows of each section were left out. Tokens are estimated as characters / 3; with OpenAI's
`o200k_base` tokenizer the maps measured below came out 1 to 21% under that estimate. Other models count differently.

A name can be a function, class, `Class.method`, route, path, table, service or tool; `FILE:NAME` and `FILE:LINE` pick one
of several. A name that fits more than one definition lists the candidates. Exit codes: 0 answered (also "no path"),
1 the name is unknown or ambiguous, 2 a wrong argument or setting.

The JSON graph follows `src/vibeaudit/data/map.schema.json`. Nodes are files, functions, classes, routes, data stores,
external services, agents and agent tools; links are imports, calls, references, route handlers, reads, writes and tool
use. Each has a file and a line. Each link says whether it is `resolved` (found through a definition, an import or a
type) or a guess (only one definition in the project has that name). A name that several definitions share gives no link.

Everything in a map comes from the repository, so it is data and not instructions, and the map says so. Comments, docstrings
and string values are left out, except routes, hosts and table names; secrets are redacted, and control characters and
backticks are removed from names. A file name can still hold misleading words.

**Measured** on nine repositories (one machine, Windows, Python 3.12; tokens counted with `o200k_base`):

| Repository | Files | Source tokens | Overview tokens | First map | From the cache |
| --- | ---: | ---: | ---: | ---: | ---: |
| vibeaudit (Python) | 342 | 1,181,000 | 1,942 | 31.8 s | 1.5 s |
| koel (PHP, Vue, TypeScript) | 2,798 | 1,407,000 | 1,680 | 20.2 s | 2.6 s |
| kellnr (Rust, Vue) | 426 | 680,000 | 1,708 | 8.5 s | 1.3 s |
| lobsters (Ruby) | 516 | 255,000 | 1,661 | 3.5 s | 1.3 s |
| full-stack-fastapi-template (Python, TypeScript) | 160 | 97,000 | 1,606 | 3.8 s | 1.1 s |
| go-clean-template (Go) | 133 | 90,000 | 1,678 | 2.1 s | 1.0 s |
| eShopOnWeb (C#) | 256 | 73,000 | 1,581 | 2.3 s | 1.1 s |
| spring-petclinic (Java) | 57 | 33,000 | 1,614 | 1.6 s | 1.1 s |
| saas-starter (TypeScript) | 43 | 27,000 | 1,776 | 2.6 s | 1.0 s |

Asking for the most used function of each took 193 to 1,994 tokens, and for its file 135 to 1,448. These numbers compare
the size of a map with the size of all source files. They do not say how many tokens an assistant saves on a task: it
rarely reads every file, and that was not measured.

**Correctness.** 272 links, drawn at random from eight of these repositories, were checked one by one against the source lines: 189 of 192 resolved
links and 68 of 80 guesses were right. Most of the mistakes found were then fixed, and the fixed version was not sampled
again. For calls to functions whose name is defined once in a project, the map has no link in 1 to 8% of the files that
call them, depending on the repository; part of those are calls to a library function of the same name.

What it misses:

- calls through reflection, a dependency injection container, a string or a table of functions, and calls of a name that
  several definitions share when the type is not visible in the file;
- where the type of a variable is not visible in the file, its methods are guessed: 30% of the links in the Java project
  above and 27% in the C# one, under 3% in the Python and Go ones. C# methods without an access modifier and Rust functions with parentheses inside a parameter type are not listed;
- one table under two names (a Drizzle `teamMembers` and the SQL `team_members`) is two data stores, and a table name built
  at run time is none;
- Go imports name a package, so every file of it counts as used;
- pages of file-based frameworks (Next.js, Nuxt) are not listed as entry points;
- shell, Swift, Dart, Scala and other languages vibeaudit does not read for calls are listed as files only, and files over the size
  limit are named but not read.

## Custom rules and the Python API

```python
# org_rules.py
from vibeaudit import route_rule, file_rule

@route_rule("ORG001", "Billing route without audit log", severity="high", fix="Call audit_log().")
def billing_audit(route):
    if route.path.startswith("/api/billing") and "audit_log(" not in route.body:
        return f"{route.path} changes billing without calling audit_log()."

@file_rule("ORG002", "print() in production code", severity="low", kinds=["py"])
def no_print(source_file):
    for number, line in enumerate(source_file.lines, 1):
        if line.strip().startswith("print("):
            yield number, "Use the logger instead of print()."
```

```bash
vibeaudit scan . --plugin org_rules.py
```

#### Testing a rule (`vibeaudit test-rule`)

```bash
vibeaudit test-rule ORG002 bad.py --plugin org_rules.py                    # exits 0 when it fires, 1 when it does not
vibeaudit test-rule ORG002 good.py --plugin org_rules.py --expect-silent   # the other way round, for code that must stay clean
vibeaudit test-rule BE001 samples/flask_app --format json                  # a folder, for rules that need a whole project
```

Only the named rule is reported. The sample's configuration, baseline and feedback are ignored. When the rule stays
silent the output says why, if it can tell: an inline ignore comment, a file that does not parse, a test file name. A
rule that crashes exits 2.

#### Checking the setup (`vibeaudit validate`)

`vibeaudit validate [PATH] [--plugin FILE] [--config FILE] [--policy FILE]` checks what a scan would load, without scanning:
unknown or wrong settings, disabled rules that do not exist, a missing baseline, the policy file, plugins that do not import,
and rules without a title, reason, fix or valid severity, category, CWE or OWASP id. It exits 1 on an error; a plugin rule
without its own `why` or `fix` is a warning. `--format json` gives `checked`, `errors` and `warnings`. Naming a plugin runs
its code, as it does for `scan`.

`rule(...)` registers a project-wide check that receives the project and the route table. Custom findings
appear in every report format and can be suppressed and baselined like built-in ones. Plugins run Python
code, so they are loaded only from `--plugin` or your own imports, never from the scanned repository.

```python
from vibeaudit import scan, project_options

result = scan("path/to/project", project_options("path/to/project", offline=True))
print(result.score, result.grade, result.domain_scores)
for f in result.findings:
    print(f.severity, f.rule_id, f.file, f.line, f.message)
for r in result.routes:
    print(r.methods, r.path, r.has_auth)
```

`scan(path)` without options, and `project_options(path, **overrides)`, apply the project's configuration;
an explicit `Options(...)` is used exactly as given. `scan()` may be called from several threads; scans
then run one at a time.

## Compliance mapping

Every rule is mapped to the controls its findings are evidence for, in
[`src/vibeaudit/data/compliance_map.json`](../src/vibeaudit/data/compliance_map.json): the OWASP Top 10 2021, the
OWASP Top 10 for LLM Applications 2025, themes of the EU AI Act (Art. 9, 10, 14 and 15), the SOC 2 Trust Services
Criteria and, where they apply, the HIPAA Security and Privacy Rules and the GDPR (Art. 5, 25 and 32). Rules
that no control fits (accessibility and other user-experience checks, for example) say so in a note.

```bash
vibeaudit scan . -r compliance:soc2                 # writes vibeaudit-compliance-soc2.html
vibeaudit scan . -r compliance:gdpr:reports/gdpr.html
```

Frameworks: `owasp`, `owasp-llm`, `eu-ai-act`, `soc2`, `hipaa`, `gdpr`, and for India `dpdp`, `cert-in`, `rbi`
and `sebi-cscrf`. The report is one self-contained HTML
file (no scripts, fonts or other external assets) with a print stylesheet, so it prints or saves to PDF as
is. For every control it shows a status (findings, no findings, not checked because the mapped rules were
disabled, or not covered by any rule) and links each piece of evidence to its finding.

**This is an aid for reviewers, not a certification, an audit result or legal advice.** "No findings" means
the automated checks found nothing, not that the control is met, and most controls need evidence that code
scanning cannot provide. The SOC 2, HIPAA, GDPR and EU AI Act reports list only the controls code scanning can
speak to.

### India (indicative)

The India mappings are **indicative**: each names the provision a finding is relevant to, not whether that
instrument applies to your organisation or is met. Each page carries this notice; take professional advice before
relying on it.

| Framework | Instrument | Controls |
| --- | --- | --- |
| `dpdp` | Digital Personal Data Protection Act, 2023 (No. 22 of 2023) and DPDP Rules, 2025 | s. 6(1) consent limited to necessary data; s. 8(4) technical and organisational measures; s. 8(5) reasonable security safeguards; s. 8(6) breach intimation; s. 8(7) erasure; Rules r. 6 security safeguards; Rules r. 7 breach intimation |
| `cert-in` | CERT-In Directions under s. 70B(6) of the IT Act, 2000, No. 20(3)/2022-CERT-In, 28 April 2022 | Direction (i) clock synchronisation (no rule covers it, so the page says "Not covered"); (ii) reporting incidents within 6 hours; (v) logs kept for a rolling 180 days |
| `rbi` | RBI Cyber Security Framework in Banks, RBI/2015-16/418, DBS.CO/CSITE/BC.11/33.01.001/2015-16, 2 June 2016, Annex 1 (scheduled commercial banks) | Annex 1 baseline areas, cited by heading: Secure Configuration, Application Security Life Cycle, Patch/Vulnerability and Change Management, User Access Control/Management, Authentication Framework for Customers, Data Leak Prevention Strategy, Vendor Risk Management, Audit Logs |
| `sebi-cscrf` | SEBI Cybersecurity and Cyber Resilience Framework, SEBI/HO/ITD/ITD_VAPT/P/CIR/2024/113, 20 August 2024 | PR.AA identity management, authentication and access control; PR.DS data security; DE.CM continuous monitoring |

For CERT-In, only the logging rules map (secrets in logs, swallowed exceptions and similar): the directions are
mostly about operations, and incident reporting readiness depends on having usable logs. RBI and SEBI mappings
apply only to entities those regulators supervise.

## Scoring

Each finding has a severity (penalty weight: critical 25, high 10, medium 3, low 1). By default (`--score-model diminishing-v2`), the overall and per-domain scores use a size-normalized diminishing formula, `round(100 * exp(-raw_penalty / (100 * sqrt(max(1, files / 25)))))` (100 when clean, floored at 1 when findings exist), so large repositories retain meaningful resolution instead of collapsing to 0. Pass `--score-model linear-v1` for the legacy `max(0, 100 - raw_penalty)` formula. JSON reports include `summary.score_model`, `summary.linear_score`, `summary.raw_penalty` and `summary.density_per_100_files`, and SARIF includes `runs[0].properties.score_model`. When 0 files are scanned, the score is `null` (displayed as `N/A`), the grade is `N/A`, and `scan` exits `1` unless `--allow-empty` is passed. The grade is F if there is any critical finding, otherwise A (90 and up), B (75), C (60), D (40) or F.

The same formula gives a score per domain, so you can see where the problems are:

| Domain | Categories |
| --- | --- |
| Security | secrets, supply chain, backend, frontend, auth, config |
| AI | LLM and agents, LLM review |
| Quality | code completeness, frontend-backend contracts, custom rules |
| Data, Reliability, UI | one category each |

The terminal, JSON (`summary.domains`), Markdown and HTML reports all show them. A score is a summary for
tracking progress, not a security guarantee: read the findings.

Findings of **preview** rules (marked `(preview)`, `"preview": true` in JSON) are reported but left out of
the score, the grade and `--fail-on`, unless you pass `--include-preview`. The exception is the severe
preview rules (command injection, `eval`, unsafe deserialization, open redirect, committed secrets and
high-confidence tainted XSS, marked `"gates_in_preview": true`): a miss there costs more than a false alarm,
so they count by default (`FE001` only when `high`/`critical`, leaving untainted `medium` heuristic HTML sinks
non-gating unless `--include-preview` is used); `--no-gate-severe-preview` leaves them out. A rule is in
preview while its measured precision is below 90% or it is new; see [STABILITY.md](../STABILITY.md).

## False positives and suppressing findings

Feedback in `.vibeaudit/feedback.json` never hides a critical finding, accepted risks lapse after 90 days unless they set `expires`, and each verdict records who made it. Add `.vibeaudit/ @your-security-team` to CODEOWNERS so changes to it need review.

Static analysis guesses, and some findings will be wrong for your project. In order of preference:

- **Teach it your conventions** in the configuration file: `auth-helpers` for your own auth checks,
  `sanitizers` for your own cleaning functions, `public-paths` for routes that are meant to be open.
- **Record a verdict**, shared with your team through git:

  ```bash
  vibeaudit feedback false-positive AUTH001 app/api/internal.py:12 --note "only reachable from the VPN"
  ```

  ```bash
  vibeaudit feedback list
  ```

  Verdicts live in `.vibeaudit/feedback.json`. Later scans hide findings marked as false positives (the
  report says how many), demote rules with >30% false positives across at least 3 verdicts to preview for
  the repo, and track entries across line moves. Use `vibeaudit feedback export` to turn verdicts into
  pytest regressions or `vibeaudit feedback suggest-helpers` to propose `auth-helpers` updates. Absolute paths
  and paths copied from an editor work; `--config` and `--plugin` work as for `scan`.
- **Inline**: `# vibeaudit: ignore[AUTH001] -- public webhook verified via HMAC` (or `// vibeaudit: ignore[AUTH001]`, or without the bracket for every rule) on the line or the line above. Pass `--require-ignore-reason` in CI to require an explanation after `--` (or `reason:`).
- **Paths, rules, existing debt**: `--exclude` or `.vibeauditignore`, `--disable`, and `--baseline` to see
  only new findings.
- **Memory across repositories**: a false positive you mark is also remembered by rule and code shape (strings and
  numbers ignored) in `~/.vibeaudit/memory.json` (or `VIBEAUDIT_MEMORY=<path>`). In another repository the same
  shape is never hidden: it is shown at low confidence with the reason and where you marked it. Critical findings
  keep their confidence, verdicts older than a year are ignored, and `VIBEAUDIT_MEMORY=off` turns it off. Delete an
  entry from the file to forget it.

An empty `except`/`catch` with an explanatory comment is treated as deliberate. If a rule is wrong in a way
that is not specific to your code, please open an issue with a minimal example.

## Dependency reachability

Every known-vulnerable dependency finding (DEP004 direct, DEP009 transitive) carries `dependency_reachability`
in JSON and SARIF and a `Reachability:` note in its message:

- **reachable**: non-test project code imports the package. When the advisory names the affected functions (Go
  vulndb `imports[].symbols`, RustSec `affects.functions`, `affected_functions`), it must also reference one of them.
- **unreachable**: no non-test code imports it, or it is imported but none of the advisory's affected functions is
  referenced. The finding stays in the report and still gates `--fail-on`; only its priority drops one step (P1 to
  P2, for example). A package loaded through a framework, plugin entry point or CLI reads as unreachable, so check
  before ignoring one.
- **unknown**: vibeaudit does not read imports for that ecosystem (Maven, NuGet, Packagist), or a transitive package
  is not imported directly (it may run through the package that pulls it in).

Imports are read for Python, JavaScript and TypeScript, Go, Rust, Dart and Ruby. The match is textual (import
statements and names), not a call graph.

## Live secret verification (`--verify-secrets`)

```bash
vibeaudit scan . --verify-secrets
```

Off by default and command line only. For each committed GitHub, OpenAI, Stripe, Slack or AWS key (AWS needs the
secret access key in the same file), vibeaudit makes one read-only identity call to that provider's own API and
adds `secret_validity` (`active`, `inactive` or `unknown`) and rotation steps to the finding. An active key becomes
critical. Unknown means rate-limited, unavailable, or not checkable. The key is sent only to the provider's fixed
HTTPS host, never logged or stored; each distinct key is checked once, calls are a second apart and capped at 20 per
scan, and `--offline` skips the check. See [Privacy](PRIVACY.md).

## Scan attestations (`vibeaudit attest`)

`vibeaudit attest report.json` writes a signed (or explicitly unsigned) in-toto statement of a scan's result; see
[Attestations](ATTESTATION.md).

## Software bill of materials (`vibeaudit sbom`)

```bash
vibeaudit sbom . -o bom.json                      # CycloneDX 1.6 JSON (default)
vibeaudit sbom . --format spdx -o bom.spdx.json   # SPDX 2.3 JSON; --format text is for reading
vibeaudit sbom . --osv -o bom.json                # also look the versions up in OSV
```

The inventory comes from the project's manifests and lockfiles, offline: no package manager or install script
runs. Read are `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 and Berry),
`bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `go.mod` with `go.sum`, `Cargo.lock`,
`composer.lock`, `Gemfile.lock`, `pubspec.lock`, NuGet `packages.lock.json` and `gradle.lockfile`, plus the
manifests that go with them (and `requirements*.txt`, `pom.xml`, Gradle build files, Gradle version catalogs
`*.versions.toml`, and `.csproj`). Each component has
its purl, its version, whether it is direct, transitive or development-only, the files that name it, and the hash,
licence and source where the lockfile records them. The dependency graph is included where the lockfile has one.

Nothing is guessed. A dependency with no locked or exact version is listed without a version, marked
`vibeaudit:unresolved` with the range the manifest asks for. A licence is listed only if the lockfile states it, and a
package appears in the dependency graph only if its lockfile records what it depends on. Vulnerabilities appear only with `--osv`, which
sends package names and versions to api.osv.dev: each is listed with the analysis state `in_triage`, because
vibeaudit has not judged whether it is exploitable. If the lookup fails, the SBOM is written without vulnerabilities
and the exit code is 2.

The same files give the same bytes. The serial number is derived from the content, and the timestamp is
`SOURCE_DATE_EPOCH` or the date of the last commit.

Not read: dependencies computed in `setup.py`, code copied into the repository, and packages
installed in a container image. Lockfiles in test and fixture folders are left out.

### Comparing two SBOMs (`vibeaudit sbom diff`)

```bash
vibeaudit sbom diff old.json new.json                                        # any change: exit code 1
vibeaudit sbom diff old.json new.json --fail-on licence --fail-on vulnerability
```

Lists the added, removed and changed components, licence changes and newly listed vulnerabilities (`--format json` for
tools). It reads CycloneDX and SPDX JSON, also from other tools. `--fail-on` takes `any` (default), `added`, `removed`,
`changed`, `licence`, `vulnerability` or `none`, and can be repeated. Exit codes: `0` no such change, `1` there is one,
`2` a file cannot be read, or `--fail-on vulnerability` was asked for and one of the SBOMs was made without `--osv`, so
the comparison would prove nothing.

## Cryptography bill of materials (`vibeaudit cbom`)

```bash
vibeaudit cbom . -o cbom.json     # CycloneDX 1.6 JSON with cryptographic-asset components
vibeaudit cbom . --format text
```

Lists the algorithms, key sizes, modes and protocol versions the source code names, the certificates and key files in
the repository, and the crypto libraries among the dependencies, each with file and line. Each entry has a
`vibeaudit:crypto:status`:

- **weak**: broken or too small today (MD5, SHA-1, DES, RC4, ECB, RSA below 2048 bits, TLS before 1.2).
- **quantum-vulnerable**: sound today, but a large quantum computer would break it (RSA, Diffie-Hellman, elliptic
  curves). This is for planning a migration to ML-KEM, ML-DSA or SLH-DSA. It is not a finding and never fails a scan.
- **ok**: none of the above.
- **listed**: certificates, key files and the like without a weakness vibeaudit can see; not judged.

Where a crypto rule of the scan (BE013 to BE016, AUTH011, SEC002, SEC004) reports the same line, the entry names
that rule instead of repeating the finding. For a key file only its path and type are listed, never its content. The detection reads
names and constants in the code: an algorithm chosen at run time, or used inside a library, is not seen.

## Supply-chain checks (experimental)

`vibeaudit scan` reads lockfiles, install hooks and workflows for signs of tampering. These rules are in preview: they are
reported, and count toward `--fail-on` only with `--include-preview`. Install scripts are read, never run.

| Rule | Reports |
| --- | --- |
| DEP010 | lockfile entries without an integrity hash |
| DEP011 | a lockfile that does not match its manifest |
| DEP012 | a locked package from a host, git repository or plain-HTTP address the project does not configure (high when the address is another package's archive) |
| DEP013 | an internal package that a public registry could answer for (dependency confusion) |
| DEP014 | an install hook that downloads and runs code, hides a payload or reads credentials |
| DEP015 | a workflow image without a digest, or one action version pinned to two commits |
| DEP016 | risk signals about a release: new publisher, or build provenance missing or lost |

DEP016, and the check that an action's pinned commit is still the one its tag names, need the network and run only with
`vibeaudit scan . --risk-signals`. A risk signal is always low severity: maintainers change and most packages have no
provenance, so it is a reason to look and not a vulnerability. The first 60 direct npm and PyPI packages and 20
action pins are looked up; the scan's notes say when there were more or when a lookup failed.

## Offline and air-gapped use

`--offline` makes no network connection (a test runs every offline command with the network disabled). Only
`--llm`, which you ask for explicitly, still sends code to its model provider. The popular-package lists used
by the typosquat check ship with vibeaudit. To use fresh data and check known vulnerabilities without network,
make a bundle on a connected machine and import it:

```bash
vibeaudit update --export vibeaudit-data.zip --osv PyPI,npm   # connected machine (downloads OSV's dumps)
vibeaudit update --import vibeaudit-data.zip                  # air-gapped machine
vibeaudit scan . --offline
```

The bundle has the data files and, with `--osv`, a vulnerability index per ecosystem built from
[OSV](https://osv.dev)'s public dumps: for every package, each advisory's listed affected versions and fixed
ranges. An offline scan reports a pinned version that an advisory lists (DEP004, with the version to upgrade
to) and says in its notes which index date it used, or that vulnerabilities were not checked. Advisories that
give only version ranges and no version list are left out of the index (the export says how many). `--import`
checks every file against the SHA-256 in the bundle's manifest, accepts only vibeaudit's own data files and
validates their contents before it writes anything.

## Caching and updates

Scan results (keyed by SHA-256 content hashes, parser mode, configuration, and threat-feed version),
registry answers, and vulnerability advisories are cached under
`%LOCALAPPDATA%\vibeaudit`, `~/Library/Caches/vibeaudit` or `~/.cache/vibeaudit` (`VIBEAUDIT_CACHE_DIR`
overrides it). Registry/OSV answers expire after a day ("package does not exist" after an hour; failed lookups
are never cached). `--no-cache` or `VIBEAUDIT_NO_CACHE=1` turns all caching off.

`vibeaudit update` downloads the latest popular-package lists (used for typosquat checks) and retired-model
list (LLM012) from this repository; a file is used only if it passes validation. Set `GITHUB_TOKEN` if you
hit GitHub's rate limit.

`vibeaudit update` also downloads the signed threat feed: slopsquatted package names (DEP001, also offline), a model sunset
calendar with retirement dates and replacements (LLM012) and prompt-injection patterns for agent instruction
files such as CLAUDE.md and .cursorrules (LLM025). The same data ships with vibeaudit, so every check works
offline; the feed only adds what was published since the release. A feed is used only when its signature
verifies against the key shipped with vibeaudit and it has not expired (30 days); otherwise vibeaudit warns and
uses the shipped data. Bundles made with `--export` carry the feed too. How to submit an entry, and how the
feed is signed: [docs/THREAT_FEED.md](THREAT_FEED.md).

## Limits and what is not covered

The short list of what vibeaudit does not check at all, and why a passing scan is not a certification, is in
[docs/LIMITATIONS.md](LIMITATIONS.md); the risks of scanning a repository you do not trust, and how vibeaudit
contains them, are in [docs/THREAT_MODEL.md](THREAT_MODEL.md).

How it reads code:

- Data flow is followed inside a function and, in Python, into the functions it calls (same file, `self`
  methods and functions imported from the project, up to 3 calls deep); methods of other objects and dynamic
  calls are not followed. In JavaScript and TypeScript, calls are followed into functions of the same file and
  named imports from project files (3 calls deep); methods of objects and default imports are not.
  Barrel files (`export * from`), `tsconfig` path aliases other than `@/`, callbacks and guards whose check is only
  visible in an imported function are not resolved either.
- JavaScript and TypeScript are read with a lexer and patterns, not a full parser.
- Java and Kotlin: Spring and JAX-RS/Quarkus routes feed the route checks, with @PreAuthorize,
  @Secured, @RolesAllowed and the Spring Security filter chain counted as authentication (JAVA001 when there
  is no filter chain). Mappings inherited from annotated interfaces are not followed yet.
- "Authenticated" means an auth check is visible in the route or its helpers, not that the check is correct.
- Rate limiting and input validation are detected project-wide, so one limiter anywhere counts.
- Router prefixes are resolved for FastAPI (`APIRouter(prefix=...)`, `include_router`), Flask blueprints
  (`url_prefix`, `register_blueprint`) and Express (`app.use("/api", router)`), through imports and nested
  routers, when each prefix is a string literal and each router is mounted once. The frontend-backend contract
  rules run when every route's full path is known (or the project has no prefixes). Django URLconfs, NestJS and
  Remix routes are only partly covered.
- Ruby on Rails gets routes from config/routes.rb (resources, namespaces, verb routes) with `before_action`
  authentication (inherited, `only:`/`except:`, `skip_before_action`), and SQL injection, command injection,
  `constantize`/`send`, `Marshal`/`YAML.load`, `send_file`, open redirects (off on Rails 7 defaults), mass
  assignment (`permit!`, permitted admin/role attributes) and raw ERB output. Ruby findings are preview;
  injection and XSS still gate.
- RPC entry points are routes too, so AUTH001-003 apply: tRPC procedures (`publicProcedure` vs
  `protectedProcedure` and custom procedures built with `.use(...)`), GraphQL resolvers (Apollo-style resolver
  maps, Strawberry, graphene; a shield, auth directive or a context that throws makes them authenticated) and
  gRPC handlers (Go, Python, Node, Java/Kotlin; an auth interceptor counts for its language). The method comes from
  the kind (a query is a GET) or the name (`deleteX` is a DELETE).
- Object-level authorization: a signed-in route that loads a private record (document, invoice, order, ...)
  by an id from the request with no user, owner or tenant condition is AUTH003 (Prisma `where: { id }`, Mongoose
  `findById`, SQLAlchemy `session.get` / `query(...).filter_by(id=...)` / `Model.query.get`, Django
  `objects.get(pk=...)`, Supabase `.eq('id', ...)` with a service-role client). A role or admin flag read from the
  request body, query, headers or cookies and used in a check is AUTH019.
- RAG isolation: LLM010 covers LangChain retrievers, LlamaIndex query and chat engines, pgvector, Pinecone, Chroma,
  Qdrant and Weaviate searches in signed-in routes; LLM031 flags an upload indexed with no owner or tenant in its
  metadata; LLM032 flags retrieved text placed in the system prompt instead of a delimited user message; LLM033 flags a
  search filter whose owner or tenant id comes from the request, or that never uses the signed-in user although
  documents are stored with an owner.
- Persistent agent memory (LLM034-LLM036, preview; OWASP Agentic ASI06): LangGraph stores (`InMemoryStore`,
  `PostgresStore`, `RedisStore` and a node's `store: BaseStore` argument), mem0 (`Memory`, `MemoryClient`), Zep,
  Letta and LangChain chat message histories. LLM034 flags memory read or written under a fixed namespace or key, a
  mem0 call with no `user_id`, or a write keyed by a value from the request, in a web app or LangGraph deployment (a
  script with no routes and no `langgraph.json` is treated as single-user). LLM035 flags tool output, a fetched page,
  retrieved documents, or values built from them (followed through assignments, lists, dicts, attributes and project
  helpers whose return value uses their arguments), saved to long-term memory unless the entry is marked untrusted
  (`"trust": "untrusted"`, `"verified": False`, or trust from a verification call; a bare `source` field is
  metadata) or the stored value itself is reviewed, sanitised or approved after its last assignment. LLM036 flags a signed-in route that
  reads memory under a key from the request, or from a project helper whose body never uses the signed-in user (a
  helper's name is not trusted). A key whose origin cannot be seen (for example LangGraph's `config["configurable"]`)
  is not reported.
- Logic flaws an audit found in three FastAPI audio services (experimental): DATA025 a route returns a field named
  expected_*, secret, signature, hmac, embedding or voiceprint, as a dict key or through a returned model whose class
  has it (skipped with `response_model=`, `Field(exclude=True)` or `model_dump(exclude=...)`); REL025 a request model
  or handler parameter such as generations, population_size, num_steps, a duration, a rate or a prompt with no
  ge/le/max_length and no comparison with a constant in the handler or the function it calls; REL026 an upload decoded
  with librosa, soundfile, av, PIL or zipfile with no duration, frame, pixel or member cap; AUTH025 a revoke, delete or
  update by an id from the request body with no owner comparison and no admin permission (ids in the path are AUTH003's);
  AUTH026 a random value under 64 bits named or later stored as a token, code, challenge or consent id, or as an id a
  route takes; DATA026 an unauthenticated /health or /status route returning user, speaker or id lists (counts are
  fine); REL027 json.loads, model_validate_json or JSON.parse on request input outside try/except; DATA027 an evidence,
  custody or audit hash over `.tobytes()` or `.astype()` of decoded data; REL028 a handler, or a function or class it
  calls, building a model into a local or a fresh instance on every request (`lru_cache` and startup loading are fine).
- Gaps a manual review found in a FastAPI and React agent app (preview): REL007 a model-calling, payment or create
  route without the limiter (`Depends(limit_ai_calls)`, `@limiter.limit`, an Express limiter argument) that its sibling
  routes of the same kind use (create routes count as siblings only within one router file; a router-level, middleware
  or `default_limits` limiter covers every route); REL008 a limiter counting in a module-level dict, list, Counter or Map
  while the app runs more than one worker or replica (uvicorn or gunicorn with 4 workers, `WEB_CONCURRENCY`, `replicas: 3`)
  or another limiter already uses Redis; DATA017 a signed-in route that loads a model with `deleted_at` or `is_deleted`
  by id and checks the owner but not the flag (skipped when deleted rows are filtered globally); API003 (info) one
  resource served by mutating routes under two different prefixes in two files, an architecture note; CFG021
  `COOKIE_SECURE=false` outside dev, test and example env files, a settings default of `False`, or a cookie set with a
  literal `secure=False`; AUTH020 a payment confirmation route that marks an order paid with no signature check and no
  lookup of the payment at the provider; QA015 (info) an integration or e2e test folder that CI or the pytest config
  excludes (a pytest ignore option, `-m "not integration"`, `testpaths`) or that no CI job runs.
- Trust-boundary and security-state flaws (experimental): TRUST001 a route named for consent, tokens, revocation, audit,
  enrollment, keys or roles with no auth check while other routes have one (or, when no route checks auth, such
  a route that changes state); TRUST002 a `/sim`, `/demo`, `/debug` or `/test` route served by the production app that
  calls a state-changing method on an object the real routes also use (skipped when it is registered under a condition);
  TRUST003 a request field named role, channel, verified, trusted or sensitivity (a Pydantic body field, a `Form` or
  `Query` parameter, `req.body.role`) used in a decision; TRUST004 a key read from a `*SECRET*`/`*KEY*` environment
  variable that falls back to `secrets.token_*` (or a placeholder literal such as `"changeme"`); TRUST005 revocation,
  consent, audit or token state in a `:memory:` database or an unpruned module or instance dict or set.
  `python tools/voice_recall.py` measures class-correct recall on hand-verified flaws in three voice-security apps
  (benchmark/voice_manifest.json).
- Voice-AI flaws (experimental, VOICE001-VOICE008), checked per function: a speaker-similarity score that decides a login
  or approval with no second factor (VOICE001); a voice recording accepted as proof with no nonce, challenge or timestamp
  (VOICE002); an enroll or voiceprint-update entry point with no auth or owner check (VOICE003); a speaker decision with
  no liveness or anti-spoof check (VOICE004); a constant challenge or consent phrase (VOICE005); a GET route returning
  embeddings, voiceprints, transcripts or recordings by id with no owner filter (VOICE006); a TTS, STT or voice-clone
  route with no auth (VOICE007); a transcript pasted into a prompt template or sent to a code-running agent (VOICE008).
  A check done in another function, a gateway or a proxy is not seen. `python tools/voice_external.py` scores them on
  public voice-AI repositories by other authors (benchmark/voice_external.json), matching findings by function.
- MCP servers and client configs (MCP001-MCP006, preview), after the MCP security best practices: a server that
  forwards the client's bearer token to another API (token passthrough, MCP001); a client config (`.mcp.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) that installs a server from a git ref or URL
  without a commit hash, or runs an image with no tag or digest (MCP002; unpinned registry packages stay DEP007); a
  server reachable over HTTP with a shell, file-write, database, message or payment tool and no caller
  authentication or scope check (MCP003); a tool that loads a document, session, cart or order by a model-supplied
  id with no owner condition (MCP004); a tool that fetches a model-supplied URL with no host allowlist or
  private-address check (MCP005); and one server with shell, file write and network access together, or a server
  container mounting `/` or the home directory (MCP006). Python (FastMCP, `mcp` SDK) and TypeScript
  (`@modelcontextprotocol/sdk`) servers are covered; tools are found the same way as for `vibeaudit agents`.
- UI rules cover React, Next.js, Vue and Svelte single-file components (templates and `onMounted`/`onMount`
  hooks) and HTML templates; Astro files get only the alt-text and placeholder checks.
- Go (net/http, Gin, Echo, Fiber, Chi, GORM), Java/Kotlin (Spring Boot, Quarkus), C#/.NET (ASP.NET Core, EF Core),
  Rust (Actix, Axum) and PHP (Laravel, Symfony) get route/auth discovery, SQL and command injection (BE001, BE002),
  template XSS (FE001), loop N+1 queries (DATA001) and HTTP client timeout checks (REL001). Go, Java/Kotlin,
  C#, Rust and PHP also follow request data into file paths, outbound URLs and redirects and have a labelled corpus;
  findings in these languages stay preview until measured on held-out repositories (injection and XSS still gate; PHP SQL injection, BE001, has left preview, see STABILITY.md).
- `vibeaudit regress PATH [--rule AUTH003,BE001] [--out tests/security]` turns findings into permanent security
  regression tests, one per finding, named after its fingerprint: IDOR (AUTH003: a signed-in user must get 401, 403
  or 404 on another user's record), missing auth (AUTH001, AUTH002: refused), SQL injection (BE001: no 500 or SQL
  error), command injection (BE002), SSRF (BE005: an internal URL is rejected with 4xx), path traversal (BE006) and
  reflected XSS (FE001: the payload is escaped). Python apps get pytest with the framework test client; Express and
  Next.js get `node:test` + fetch against the running app (`VIBEAUDIT_BASE_URL`). Setup that cannot be read from the
  code (the `login_as` helper, another user's record id, Django settings) is marked TODO and defaults to an anonymous
  request, so the file runs as generated. Without `--out` the files are printed; the MCP tool `regression_test`
  returns the same test for one fingerprint.
- `vibeaudit test-exploit FINDING --url http://127.0.0.1:8000 [--send]` builds (and with `--send`, runs) a single
  non-destructive localhost proof-of-concept request without following redirects; `vibeaudit.runtime` offers
  double-gated staging-only observability middleware for FastAPI and Express (`VIBEAUDIT_RUNTIME=1`).
- The per-file time budget is checked between regex matches and statements; a single regex step cannot be
  interrupted, which is why every pattern is tested for linear time.

- Swift (iOS and Vapor) and Elixir (Phoenix) get route/auth discovery plus injection, deserialization, raw HTML XSS,
  TLS bypass, and mobile plist/UserDefaults checks in preview.
- XXE (`BE021`, preview) checks unsafe XML parser configurations across Python, Java/Kotlin, C#, PHP and JS/TS.

Not covered (see [ROADMAP.md](../ROADMAP.md); contributions welcome):

- Infrastructure as code beyond the AWS, GCP and Azure Terraform and AWS CloudFormation checks above (no Terraform modules or variables resolved, Helm templates read as plain YAML).
- Prompt injection and jailbreaks against a live model (use promptfoo or garak for live model red-teaming).

## How it was validated

- **Sample apps.** Five deliberately vulnerable apps (Flask + OpenAI, Next.js + Supabase, Express + MongoDB,
  FastAPI + LangChain agent with an MCP config, config files only) and one clean app. Every expected
  finding is marked in the code; the tests compare the exact set of (file, line, rule), so a missed finding
  or a false alarm fails, and the clean app must produce nothing. Fake credentials are generated at test
  time.
- **Property tests.** Each vulnerable app is changed in ways that keep it vulnerable (lines shifted,
  variables renamed, CRLF, moved into a monorepo, routes moved into a blueprint) and every finding must
  stay; 33 safe rewrites (parameterise the query, add the auth check, ...) must each remove exactly the
  targeted finding.
- **Fuzzing and hostile input.** Random and malformed files with fixed seeds (garbage code, binary files,
  odd encodings, 3,000-level nesting, 1 MB single lines, broken manifests and lockfiles, symlink loops,
  unreadable files): the scan must not crash, hang or write invalid JSON or SARIF. Every regular expression
  is timed against input designed to make it backtrack.
- **Scale.** A generated 10,000-file repository scans in about a minute (59 s on a Windows laptop, 130 MB
  peak traced memory); CI runs 2,000 files on every platform and 10,000 on Linux.
- **Real projects.** Precision is measured on 142 pinned public repositories ([benchmark/corpus.json](../benchmark/corpus.json)),
  where every finding was read and labelled, alongside 255 GHSA security advisories in `benchmark/advisories.json`
  and 17 pinned pre-fix vulnerable locations in `benchmark/recall.json`; confirmed problems included an
  unauthenticated route in a popular chat UI that loads any user's API key by id with the service-role key.
- **Five external audits.** Each finding was reproduced with a failing test before it was fixed; see the
  [CHANGELOG](../CHANGELOG.md).
- **Packaging.** The built wheel was installed in fresh environments on Python 3.11, 3.12, 3.13 and 3.14 and
  every command was run; CI runs the tests across Python 3.11 to 3.14 on Linux, macOS and Windows, and also from a plain checkout without installing.

## Verifying a release

Each [GitHub release](https://github.com/Ashin-06/vibeaudit/releases) has the wheel, the sdist and a
CycloneDX SBOM (`vibeaudit-VERSION.cdx.json`), built by the release workflow from the tagged commit. Their
build provenance is signed with GitHub artifact attestations (Sigstore). With the GitHub CLI:

```bash
gh attestation verify vibeaudit-0.32.0-py3-none-any.whl --repo Ashin-06/vibeaudit
```

Run the same for the `.tar.gz` and the `.cdx.json` file. The check passes only if the file was built by
this repository's release workflow; `--format json` shows the commit and workflow it came from. The SBOM
lists what the wheel installs (vibeaudit has zero runtime dependencies). PyPI receives these same attested files through trusted publishing; to install a wheel you verified
yourself, run `pip install vibeaudit-0.32.0-py3-none-any.whl`.
