# vibeaudit rule catalogue

Generated from `src/vibeaudit/rules.py` by `python tools/gen_rules_doc.py`; do not edit by hand.
`vibeaudit rules` prints the same list, and `vibeaudit rules --format json` includes every field.

268 rules. Severity is the default; a finding can be reported lower (for example a pattern without user input reaching it) or higher (model output instead of user input).

Maturity is one of experimental (preview, fewer than 5 labelled held-out findings), preview (measured, not yet promoted), stable or deprecated; held-out confidence is the measured precision of the findings that gate, on benchmark repositories never used for tuning, as of the last evidence snapshot, with its 95% Wilson interval once at least 5 findings are labelled. A stable rule marked **legacy evidence** was stable before promotion records were kept and has not yet shown 5 labelled held-out findings at 90% or more: it still gates, and is being revalidated on fresh held-out findings or moved to preview (see [STABILITY.md](../STABILITY.md#legacy-evidence)). Critical rules aim for 30 to 50 labelled held-out findings, and the catalogue says how far each one is.

77 of the 95 stable rules (94 static + 1 LLM review) have legacy evidence.

173 rules are experimental or in preview: they are reported but do not count toward `--fail-on` or the score unless you pass `--include-preview`, except the severe ones marked `preview, gates` (injection-class bugs), which count unless you pass `--no-gate-severe-preview`. See [STABILITY.md](../STABILITY.md) for the policy and [benchmark/RESULTS.md](../benchmark/RESULTS.md) for the measured precision of every rule.

## Secrets

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [SEC001](#sec001) | critical | experimental, gates | unmeasured; 3 of the 30 labelled findings a critical rule aims for | Hardcoded API key or access token |
| [SEC002](#sec002) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | Private key committed |
| [SEC003](#sec003) | high | preview | low, 9/67 (13%, 95% CI 7%-24%) | High-entropy secret assigned in code |
| [SEC004](#sec004) | high | experimental, gates | unmeasured | Hardcoded or default signing secret |
| [SEC005](#sec005) | high | stable | unmeasured; legacy evidence | Database URL with embedded password |
| [SEC006](#sec006) | high | preview | low, 0/6 (0%, 95% CI 0%-39%) | Environment file committed to git |
| [SEC007](#sec007) | medium | stable | unmeasured; legacy evidence | Environment file not git-ignored |
| [SEC008](#sec008) | critical | stable | unmeasured; legacy evidence; 1 of the 30 labelled findings a critical rule aims for | Secret exposed to the browser through a public env var |
| [SEC009](#sec009) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | Supabase service_role key outside the server |
| [SEC010](#sec010) | medium | stable | unmeasured; legacy evidence | Secret written to logs |
| [SEC011](#sec011) | high | experimental | unmeasured | Hardcoded password |
| [TRUST004](#trust004) | medium | experimental | unmeasured | Signing key falls back to an ephemeral or placeholder value |

### SEC001

**Hardcoded API key or access token** (critical, experimental, gates)

Experimental: Held-out 2 of 17 (11.8%) after the corpus grew to 125 repositories: test vectors of a secret-redaction library were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Held-out confidence: unmeasured; 3 of the 30 labelled findings a critical rule aims for.

Known limitations (labelled false positives):

- Test vectors for the secret-redaction feature, not real credentials.
- An access key id inside a docstring showing sample presigned output; the id alone is not a secret.
- A fake webhook key in the test settings fixture.

Why it matters: A real credential is committed in source. Anyone with read access to the repo, a fork, a build log or the shipped bundle can use it, and bots scrape public repos for keys within minutes.

How to fix: Revoke and rotate the key now (deleting it from the file does not remove it from git history). Load it from an environment variable or a secret manager on the server only.

References: CWE-798, A07:2021

### SEC002

**Private key committed** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A test key in test helpers.
- Test keys for simulating key rotation in a test module.
- A generated test body shaped like a PGP key, not a real key.

Why it matters: A private key in the repository lets anyone impersonate the service or decrypt its traffic.

How to fix: Revoke the key, generate a new one, store it outside the repo (secret manager or mounted file) and purge it from git history.

References: CWE-321, A02:2021

### SEC003

**High-entropy secret assigned in code** (high, preview)

Preview: Benchmark precision 82% (9 of 11): public client keys and documented demo tokens look like secrets.

Held-out confidence: low, 9/67 (13%, 95% CI 7%-24%).

Known limitations (labelled false positives):

- The password hash of seeded test users in EF Core seed data; a hash is not a credential.
- Documented demo values in .env.example, not the deployment's keys.
- A test secret inside the #[cfg(test)] module.

Why it matters: A variable named like a secret holds a random-looking literal. This is usually a real token pasted in while prototyping.

How to fix: Move the value to an environment variable or secret manager and rotate it if it was ever pushed.

References: CWE-798, A07:2021

### SEC004

**Hardcoded or default signing secret** (high, experimental, gates)

Experimental: Held-out 0 of 34 after the corpus grew to 125 repositories: Rust test helpers named session(...) and a cookiecutter placeholder were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- A test or helper function named session(...) called with a string, not a signing secret.
- A demo secret in the library's examples/ directory, not deployed application code.
- A local-dev default for a Keycloak client secret in a helper script.

Why it matters: Session cookies and JWTs are signed with this secret. If it is in the code, or falls back to a default when the env var is missing, anyone can forge a login as any user, including admins.

How to fix: Read the secret from the environment and fail at startup if it is missing. Never provide a fallback default. Generate it with a CSPRNG (for example `python -c "import secrets; print(secrets.token_urlsafe(48))"`).

References: CWE-321, A02:2021

### SEC005

**Database URL with embedded password** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- An example connection string in the README documentation.
- A test vector for the secret-redaction feature.

Why it matters: A connection string for a remote database includes the password, giving direct database access to anyone who reads the code.

How to fix: Put the full URL in an environment variable (DATABASE_URL) and rotate the password.

References: CWE-798, A07:2021

### SEC006

**Environment file committed to git** (high, preview)

Preview: Held-out 0 of 6 in 0.24.0: committed template .env files (.env.dev, .env.local.demo, .env.erb) with placeholder values or secrets read at deploy time.

Held-out confidence: low, 0/6 (0%, 95% CI 0%-39%).

Known limitations (labelled false positives):

- Template env file with placeholder values (someRandomStringWith32Characters, ChangeThisToASecurePassword!).
- A test environment file with throwaway values.
- A documented example env file with placeholder values.

Why it matters: .env files hold the app's real secrets. Once committed they stay in git history even after deletion.

How to fix: Remove it with `git rm --cached .env`, add `.env*` (with `!.env.example`) to .gitignore, rotate every secret it contained, and commit a .env.example with placeholder values instead.

References: CWE-538, A05:2021

### SEC007

**Environment file not git-ignored** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: A .env file exists but .gitignore does not cover it, so the next `git add .` publishes every secret.

How to fix: Add `.env*` and `!.env.example` to .gitignore.

References: CWE-538, A05:2021

### SEC008

**Secret exposed to the browser through a public env var** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 1 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- Read only by the Playwright end-to-end tests; the app never references it, so it is not bundled.
- Algolia's search-only key, which browser search uses by design.
- VITE_OPENAI_API_KEY is read only in server code (api-server.js); no client code references it.

Why it matters: Variables prefixed NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, NUXT_PUBLIC_, PUBLIC_ or GATSBY_ are copied into the JavaScript bundle that every visitor downloads. A secret here is public.

How to fix: Rename the variable without the public prefix, use it only in server code (API route, server action, edge function), and rotate the key because it has already shipped.

References: CWE-200, A01:2021

### SEC009

**Supabase service_role key outside the server** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The text only names the SUPABASE_SERVICE_ROLE_KEY secret in a help message; no key value or env access in the browser.

Why it matters: The service_role key bypasses every Row Level Security policy. In client code or the repo it gives anyone full read and write access to the whole database.

How to fix: Use only the anon key in the browser. Keep service_role in server-only env vars, rotate it in the Supabase dashboard, and move privileged queries to an API route or edge function.

References: CWE-798, A01:2021

### SEC010

**Secret written to logs** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A CLI helper whose purpose is to print the token it obtained.
- The value is a WebDAV lock token (a lock id), logged at debug level.
- The captcha token is logged in the visitor's own browser and handed to the embedding page anyway; it is not a server secret.

Why it matters: Logs are copied to hosting dashboards, log services and screenshots. Printing a key leaks it there.

How to fix: Remove the log line or log only a masked prefix (first 4 characters).

References: CWE-532, A09:2021

### SEC011

**Hardcoded password** (high, experimental)

Experimental: Benchmark precision 89% (24 of 27): field values and patterns that only mention a password are reported too.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- QA runner logins and invalid-input cases for the local test instance, not production credentials.
- Seed users of the training database in a reset script.
- A throwaway password in a unit test fixture.

Why it matters: A password literal in code (often an admin or database password) is shared with everyone who can read the repo and cannot be rotated without a deploy.

How to fix: Read it from an environment variable or secret manager. For user accounts, store only bcrypt/argon2 hashes.

References: CWE-259, A07:2021

### TRUST004

**Signing key falls back to an ephemeral or placeholder value** (medium, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: When the environment variable is unset the key becomes a random value made per process (or a literal such as 'changeme'). Tokens and signatures stop verifying across workers and restarts, and a misconfigured deployment runs instead of failing; with a literal, anyone who reads the source can sign.

How to fix: Fail at startup when the key is missing outside development; load it from the environment or a secret manager and share it between workers.

References: CWE-1188, A05:2021

## Dependencies and supply chain

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [DEP001](#dep001) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | Dependency does not exist on the registry |
| [DEP002](#dep002) | high | stable | unmeasured; legacy evidence | Package name looks like a typo of a popular package |
| [DEP003](#dep003) | medium | stable | unmeasured; legacy evidence | Very new package |
| [DEP004](#dep004) | high | stable | unmeasured; legacy evidence | Dependency with known vulnerabilities |
| [DEP005](#dep005) | low | stable | unmeasured; legacy evidence | Dependencies are not locked |
| [DEP006](#dep006) | high | stable | unmeasured; legacy evidence | Install script downloads and runs remote code |
| [DEP007](#dep007) | medium | stable | unmeasured; legacy evidence | MCP server launched from an unpinned package |
| [DEP008](#dep008) | medium | experimental | unmeasured | Extra package index (dependency confusion) |
| [DEP009](#dep009) | high | experimental | unmeasured | Transitive dependency with known vulnerabilities |
| [DEP010](#dep010) | low | experimental | unmeasured | Lockfile without integrity hashes |
| [DEP011](#dep011) | low | experimental | unmeasured | Lockfile out of step with the manifest |
| [DEP012](#dep012) | medium | experimental | unmeasured | Locked package from an unexpected source |
| [DEP013](#dep013) | medium | experimental | unmeasured | Internal package open to dependency confusion |
| [DEP014](#dep014) | high | experimental | unmeasured | Suspicious install script |
| [DEP015](#dep015) | medium | experimental | unmeasured | Workflow step image unpinned, or action pin changed |
| [DEP016](#dep016) | low | experimental | unmeasured | Package risk signal: publisher or provenance |

### DEP001

**Dependency does not exist on the registry** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: AI assistants regularly invent plausible package names. Attackers register those names (slopsquatting) so the next install runs their code.

How to fix: Remove the dependency or replace it with the real package you meant. If it is a private package, configure your private registry (.npmrc scope or pip --index-url) and suppress this finding.

References: CWE-1357, LLM03:2025

### DEP002

**Package name looks like a typo of a popular package** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- flash is a real, long-standing package (connect-style flash messages), not a typo of slash.
- phpass is a real package (PHP-compatible password hashing), not a typo.

Why it matters: Typosquatted packages copy a popular name with one character changed and ship malware in install scripts.

How to fix: Check the spelling against the official package. If this is the package you meant, suppress the finding.

References: CWE-1357, A06:2021

### DEP003

**Very new package** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: The package was first published only days ago. Freshly registered packages are how hallucinated names get weaponised.

How to fix: Confirm the package, its maintainer and its source repository before trusting it. Pin an exact version.

References: CWE-1357, A06:2021

### DEP004

**Dependency with known vulnerabilities** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: The pinned version has published security advisories (from the OSV database).

How to fix: Upgrade to a fixed version listed in the advisory.

References: CWE-1395, A06:2021

### DEP005

**Dependencies are not locked** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- express is a published library; libraries deliberately leave lockfiles out.
- Docs build requirements with compatible-release pins.

Why it matters: Without a lockfile or pinned versions every install can pull a different, possibly compromised, version.

How to fix: Commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock) or pin exact versions in requirements.txt.

References: CWE-1357, A08:2021

### DEP006

**Install script downloads and runs remote code** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: An npm lifecycle script fetches code from the network at install time, which bypasses lockfiles and review.

How to fix: Remove the script or vendor the downloaded file with a checksum.

References: CWE-494, A08:2021

### DEP007

**MCP server launched from an unpinned package** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: The agent config runs `npx -y` / `uvx` on a package without a version, so a malicious update gets code execution inside your AI assistant.

How to fix: Pin an exact version, for example `npx -y some-mcp-server@1.2.3`.

References: CWE-1357, LLM03:2025

### DEP008

**Extra package index (dependency confusion)** (medium, experimental)

Experimental: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: With --extra-index-url pip takes the highest version of a name from any index, so anyone who publishes your private package's name on PyPI with a higher version gets their code installed.

How to fix: Use a single index that proxies PyPI (--index-url), or pin each private package to its index (uv `[[tool.uv.index]]` with `explicit = true`) and use hashes.

References: CWE-427, A08:2021

### DEP009

**Transitive dependency with known vulnerabilities** (high, experimental)

Experimental: New in 0.8.5: measured on seeded cases only, since it depends on OSV data.

Held-out confidence: unmeasured.

Why it matters: A package installed through the lockfile, though no manifest names it, has published vulnerabilities. It ships with the app like any direct dependency.

How to fix: Update the direct dependency that pulls it in, or pin a fixed version with an override (npm `overrides`, pnpm or yarn `resolutions`, a constraint file for Python).

References: CWE-1395, A06:2021

### DEP010

**Lockfile without integrity hashes** (low, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An integrity hash in the lockfile is what makes an install fail when the registry, a mirror or a proxy hands out different bytes than the ones that were reviewed. Entries without one are accepted as they come.

How to fix: Regenerate the lockfile with the current package manager and the default registry, and commit go.sum for Go.

References: CWE-353, A08:2021

### DEP011

**Lockfile out of step with the manifest** (low, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: When the manifest changed and the lockfile did not, the next install resolves the difference by itself, so what runs is not what was reviewed, and strict installs (`npm ci`, `uv sync --locked`) fail.

How to fix: Run the package manager's lock command, commit both files together, and install in CI with the strict command.

References: CWE-1357, A08:2021

### DEP012

**Locked package from an unexpected source** (medium, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Reviewers rarely read lockfile diffs, so an edited `resolved` URL is a way to swap a package for another one (lockfile injection). A git repository or a plain-HTTP address can also change after the review.

How to fix: Check where the entry came from. Regenerate the lockfile from the manifest, or name the private registry in the package manager's settings file.

References: CWE-494, A08:2021

### DEP013

**Internal package open to dependency confusion** (medium, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An internal package asked for by a plain name is taken from whichever source has it. Anyone can publish that name on the public registry with a higher version, and the next install runs their code.

How to fix: Refer to packages of the same repository with `workspace:`, give internal packages a scope mapped to your registry, and tie each source to its packages (uv and Poetry `explicit`, NuGet packageSourceMapping).

References: CWE-427, A08:2021

### DEP014

**Suspicious install script** (high, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Install hooks run on every developer machine and CI runner before anyone looks at the code. Fetching and running unchecked files, hiding a payload in base64, or reading credentials there is how npm and PyPI malware works.

How to fix: Remove the hook. If a binary has to be downloaded, pin its URL and compare its SHA-256 before running it.

References: CWE-506, A08:2021

### DEP015

**Workflow step image unpinned, or action pin changed** (medium, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A container image tag can be moved to other code at any time, and so can a release tag. One version pinned to two commits, or a pin its tag no longer points to, means one of them is not the release the comment names.

How to fix: Use `docker://image@sha256:...`, and look up the commit of the release tag before pinning it.

References: CWE-829, A08:2021

### DEP016

**Package risk signal: publisher or provenance** (low, experimental)

Experimental: New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A first release by a new publisher, or a release that lost the build provenance earlier ones had, precedes many package takeovers. Most such changes are harmless: this is a reason to look, not a vulnerability.

How to fix: Read the release notes and the diff of that version before taking it, or stay on the version before.

References: CWE-1357, A08:2021

## Backend security

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [BE001](#be001) | high | stable | high, 34/37 (92%, 95% CI 79%-97%) | SQL injection |
| [BE002](#be002) | critical | preview, gates | medium, 10/13 (77%, 95% CI 50%-92%); 13 of the 30 labelled findings a critical rule aims for | Command injection |
| [BE003](#be003) | critical | experimental, gates | unmeasured; 2 of the 30 labelled findings a critical rule aims for | Dynamic code execution |
| [BE004](#be004) | high | experimental, gates | unmeasured | Unsafe deserialization |
| [BE005](#be005) | high | stable | unmeasured; legacy evidence | Server-side request forgery (SSRF) |
| [BE006](#be006) | high | stable | unmeasured; legacy evidence | Path traversal |
| [BE007](#be007) | high | stable | unmeasured; legacy evidence | Server-side template injection |
| [BE008](#be008) | medium | preview, gates | low, 4/6 (67%, 95% CI 30%-90%) | Open redirect |
| [BE009](#be009) | high | stable | unmeasured; legacy evidence | Mass assignment |
| [BE010](#be010) | high | stable | unmeasured; legacy evidence | NoSQL injection |
| [BE011](#be011) | medium | stable | unmeasured; legacy evidence | Debug mode enabled |
| [BE012](#be012) | high | stable | unmeasured; legacy evidence | Insecure CORS policy |
| [BE013](#be013) | medium | stable | unmeasured; legacy evidence | TLS certificate verification disabled |
| [BE014](#be014) | high | stable | unmeasured; legacy evidence | Weak or plaintext password storage |
| [BE015](#be015) | medium | stable | unmeasured; legacy evidence | Insecure randomness for secrets |
| [BE016](#be016) | high | stable | unmeasured; legacy evidence | JWT signature not verified |
| [BE017](#be017) | low | stable | high, 7/7 (100%, 95% CI 65%-100%) | Internal error details sent to the client |
| [BE018](#be018) | medium | experimental | unmeasured | No server-side input validation |
| [BE019](#be019) | high | experimental | unmeasured | Payment amount taken from the client |
| [BE020](#be020) | medium | experimental | unmeasured | Email header injection |
| [BE021](#be021) | high | experimental | unmeasured | XML external entity (XXE) processing enabled |
| [BE022](#be022) | high | experimental | unmeasured | Graph or analytics query injection (Cypher / KQL) |
| [BE023](#be023) | medium | experimental | unmeasured | Regular expression vulnerable to ReDoS |
| [CSHARP002](#csharp002) | critical | experimental | unmeasured; 0 of the 30 labelled findings a critical rule aims for | Deserialization that lets the payload pick the type |
| [GO004](#go004) | medium | experimental | unmeasured | SQL built with string formatting (Go) |
| [JAVA004](#java004) | critical | experimental | unmeasured; 0 of the 30 labelled findings a critical rule aims for | Polymorphic deserialization without an allow-list |

### BE001

**SQL injection** (high, stable)

Held-out confidence: high, 34/37 (92%, 95% CI 79%-97%).

Known limitations (labelled false positives):

- The f-strings interpolate constant enum and table identifiers in an Alembic migration; parameters cannot bind identifiers.
- postgres.js sql tagged templates send ${} values as parameters.
- A QA runner formatting fixed table names from a literal tuple; the values are parameters.

Why it matters: Building SQL with string formatting lets an attacker change the query: read other users' data, bypass login or drop tables.

How to fix: Use parameterized queries (`cursor.execute("... WHERE id = %s", (id,))`, Prisma `$queryRaw` tagged templates, or the ORM query builder).

References: CWE-89, A03:2021

### BE002

**Command injection** (critical, preview, gates)

Preview: Benchmark precision 50% (4 of 8): build scripts and developer CLIs that run their own commands are reported too.

Held-out confidence: medium, 10/13 (77%, 95% CI 50%-92%); 13 of the 30 labelled findings a critical rule aims for.

Known limitations (labelled false positives):

- A maintainer CLI script or console command building a command from its own options, not request data.
- The impossible level checks that the target is four numeric octets before running ping.
- The shell command interpolates a checkout path from settings, not user input.

Why it matters: User-controlled data reaches a shell command, giving the attacker remote code execution on the server.

How to fix: Avoid the shell: pass an argument list (`subprocess.run(["tool", arg])`, `execFile`) and validate the input against an allow-list.

References: CWE-78, A03:2021

### BE003

**Dynamic code execution** (critical, experimental, gates)

Experimental: Benchmark precision 36% (4 of 11): code a library or tool executes by design (config files, a debugger console, code samples in a tutorial page) is reported too.

Held-out confidence: unmeasured; 2 of the 30 labelled findings a critical rule aims for.

Known limitations (labelled false positives):

- A code sample inside a <pre> block of the tutorial page, not code that runs.
- Vendored minified Google Closure library (loader.js), not application code; not detected as minified.
- eval here is the module's own async def eval(), not the builtin.

Why it matters: eval/exec/new Function runs strings as code. With attacker-influenced input it is remote code execution.

How to fix: Remove eval. Parse data with json.loads / JSON.parse or ast.literal_eval, and dispatch through an explicit allow-list of functions.

References: CWE-95, A03:2021

### BE004

**Unsafe deserialization** (high, experimental, gates)

Experimental: Benchmark precision 36% (4 of 11): pickle or shelve reading the application's own stored data looks the same as reading untrusted input.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- pickle.loads reads the server's own lock records from its Redis.
- shelve opens the server's own lock and property file.
- The loader subclasses yaml.SafeLoader.

Why it matters: pickle, marshal, dill and yaml.load can execute code while loading. Loading untrusted data is remote code execution.

How to fix: Use JSON, or yaml.safe_load. Only unpickle files you created yourself and that nobody else can write.

References: CWE-502, A08:2021

### BE005

**Server-side request forgery (SSRF)** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A fixed host with the package name or code appended; the request does not pick the host.
- The webhook URL comes from server settings (register_webhook_url), not from request input.
- Sentry's transport sends to the configured DSN; no request data picks the URL.

Why it matters: The server fetches a URL chosen by the user, which can reach internal services and cloud metadata endpoints (credentials).

How to fix: Allow-list hosts, block private and link-local IPs after DNS resolution, and do not follow redirects to other hosts.

References: CWE-918, A10:2021

### BE006

**Path traversal** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A server-built export file or a cleaned theme path, not a path from the request.
- An uploaded file's temporary path and a generated storage name, not a path from the request.
- The file name is rejected if it holds / or \ and is joined under the upload folder.

Why it matters: A user-controlled path reaches the file system, so `../../etc/passwd` or a symlink inside the base directory can read or overwrite unintended files.

How to fix: Resolve both the candidate path and allowed base canonically (`Path.resolve()` / `os.path.realpath()`) and verify containment (`resolved.is_relative_to(base)` or `os.path.commonpath`); note canonical checks still have an inherent TOCTOU window if symlinks can be modified concurrently, so restrict writable symlinks or use `O_NOFOLLOW` where required.

References: CWE-22, A01:2021

### BE007

**Server-side template injection** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Rendering a user-controlled string as a template executes template code on the server.

How to fix: Render a fixed template file and pass user data as variables.

References: CWE-1336, A03:2021

### BE008

**Open redirect** (medium, preview, gates)

Preview: Benchmark precision 83% (5 of 6): a redirect target that comes from the application's own results is reported too.

Held-out confidence: low, 4/6 (67%, 95% CI 30%-90%).

Known limitations (labelled false positives):

- url_for() builds a same-site path; the username only fills a path segment.
- The target comes from the router or from redirectHelper->to(), which only allows absolute paths on this site.
- The redirect target is the request's own origin plus a fixed path.

Why it matters: Redirecting to a user-supplied URL lets phishing links borrow your domain.

How to fix: Only redirect to relative paths or an allow-list of hosts.

References: CWE-601, A01:2021

### BE009

**Mass assignment** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- update_data comes from a Pydantic model's dict(exclude_unset=True), so only declared fields are set.
- Only administrators reach it (Current.user.admin? check) and the role is chosen for an invitation.

Why it matters: The whole request body is written into a database model, so a user can set fields like `role`, `is_admin` or `credits` by adding them to the request.

How to fix: Copy only the allowed fields explicitly, or validate with a schema that whitelists fields.

References: CWE-915, A04:2021

### BE010

**NoSQL injection** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The value is compared with $eq, which blocks operator injection.
- req.params.tag is always a string in Express, so no query operators can be injected

Why it matters: Passing request values straight into a MongoDB query lets attackers send operators like `{"$ne": null}` and bypass login checks.

How to fix: Validate types with a schema (zod, joi) or cast to String, and use express-mongo-sanitize.

References: CWE-943, A03:2021

### BE011

**Debug mode enabled** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- DEBUG is switched on only when the DEBUG environment variable is set.
- base.py is the dev settings; production.py sets DEBUG = False.
- DEBUG = True is set in DevelopmentConfig only.

Why it matters: Debug mode shows stack traces, settings and (in Flask/Werkzeug) an interactive console that gives remote code execution.

How to fix: Drive debug from an environment variable that is off by default, and never deploy with it on.

References: CWE-489, A05:2021

### BE012

**Insecure CORS policy** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- Wildcard CORS without credentials: browsers send no cookies, so no call as the logged-in user.
- Wildcard CORS without credentials: browsers send no cookies; the rule's claim (call as the logged-in user) does not hold.
- Wildcard CORS on a public contact endpoint without credentials gives no extra access.

Why it matters: Allowing any or a reflected origin together with credentials lets any website call your API as the logged-in user. (An open origin without credentials is not reported: no cookies are sent.)

How to fix: List the exact origins you trust. Never combine a wildcard or reflected origin with credentials.

References: CWE-942, A05:2021

### BE013

**TLS certificate verification disabled** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Turning off certificate checks allows man-in-the-middle attackers to read and change traffic, including API keys.

How to fix: Remove verify=False / rejectUnauthorized:false. Fix the certificate chain or pass a CA bundle.

References: CWE-295, A02:2021

### BE014

**Weak or plaintext password storage** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- sha256 of query text for a cache key, not a password.

Why it matters: Passwords compared in plaintext or hashed with fast hashes (MD5/SHA) are cracked in minutes after a database leak.

How to fix: Hash with bcrypt, scrypt or argon2 (passlib, bcrypt, argon2-cffi, bcryptjs) and compare with the library's verify function.

References: CWE-916, A02:2021

### BE015

**Insecure randomness for secrets** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- random.SystemRandom() is backed by os.urandom and is cryptographically secure.

Why it matters: random / Math.random are predictable. Tokens, OTPs and reset codes made with them can be guessed.

How to fix: Use `secrets.token_urlsafe()` in Python or `crypto.randomUUID()` / `crypto.randomBytes()` in JavaScript.

References: CWE-338, A02:2021

### BE016

**JWT signature not verified** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The id_token comes straight from Google's token endpoint over TLS, where Google says signature checks may be skipped.

Why it matters: Decoding a JWT without verifying its signature (or allowing alg none) means anyone can mint a token for any user.

How to fix: Use jwt.verify / jwt.decode with the secret and an explicit algorithms list, and keep expiry checks on.

References: CWE-347, A07:2021

### BE017

**Internal error details sent to the client** (low, stable)

Held-out confidence: high, 7/7 (100%, 95% CI 65%-100%).

Why it matters: Stack traces and exception text reveal file paths, queries and library versions that help an attacker.

How to fix: Log the details on the server and return a generic error message with a request id.

References: CWE-209, A05:2021

### BE018

**No server-side input validation** (medium, experimental)

Experimental: Benchmark precision 67% (6 of 9): hand-written validation (type checks, 422 responses) is not recognised, only known validation libraries.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- The body is validated by hand (type checks, ID pattern, size and count limits) before use.
- The login body is checked by hand before use.
- Demo code in the library's examples/ directory, not deployed application code.

Why it matters: The backend reads request bodies but no validation library is used on the server. Validation done only in the browser is bypassed by calling the API directly.

How to fix: Validate every request body on the server with a schema (zod, valibot, joi, pydantic, marshmallow): types, lengths, ranges and allowed fields.

References: CWE-602, A04:2021

### BE019

**Payment amount taken from the client** (high, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The price sent to the payment provider comes from the request, so anyone can pay one cent for anything by editing the request.

How to fix: Send only a product or plan id from the client and look the price up on the server.

References: CWE-472, A04:2021

### BE020

**Email header injection** (medium, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A value placed into a raw email header can contain a line break and add its own headers (Bcc, another subject), turning the form into a spam relay.

How to fix: Reject values with CR or LF, and build messages with an API that validates headers (`email.message.EmailMessage`, a mail SDK) instead of formatting header lines.

References: CWE-93, A03:2021

### BE021

**XML external entity (XXE) processing enabled** (high, experimental)

Experimental: New in 0.15.0: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- parses a server-local WEB-INF/users.xml, not request data; the bug in this file is XPath injection

Why it matters: An XML parser that resolves external entities or DTDs lets an attacker read local server files or trigger server-side requests (SSRF) through a crafted XML upload.

How to fix: Disable DTD processing and external entity resolution (defusedxml in Python, disallow-doctype-decl in Java/Kotlin, DtdProcessing.Prohibit in C#, avoid LIBXML_NOENT in PHP and noent: true in libxmljs).

References: CWE-611, A05:2021

### BE022

**Graph or analytics query injection (Cypher / KQL)** (high, experimental)

Experimental: New in 0.16.0: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- the identifier is a constant, a config value, sanitized, or an integer; data values are passed as $params

Why it matters: Building a Cypher (Neo4j/FalkorDB/Memgraph) or KQL (Azure Data Explorer) query with string formatting or concatenation lets an attacker or prompt-injected agent alter the query and read or modify unauthorized data.

How to fix: Pass dynamic values as query parameters (Cypher `$param` maps or KQL `ClientRequestProperties` parameters) rather than interpolating them into the query string.

References: CWE-943, A03:2021

### BE023

**Regular expression vulnerable to ReDoS** (medium, experimental)

Experimental: New rule: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- (?:[.-]+\w+)+ cannot backtrack exponentially (separator and \w are disjoint); vendored TinyMCE reading its own CSS selectors
- digit-grouping regex runs only on number.toString(), which is short

Why it matters: A nested quantifier inside a regular expression can cause catastrophic backtracking on crafted input, freezing the server event loop or worker thread (denial of service).

How to fix: Remove nested quantifiers (such as `([0-9]+)+`), anchor or flatten the pattern, or use linear-time matching or validation helpers.

References: CWE-1333, A06:2021

### CSHARP002

**Deserialization that lets the payload pick the type** (critical, experimental)

Experimental: New with C# support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured; 0 of the 30 labelled findings a critical rule aims for.

Why it matters: Json.NET with TypeNameHandling other than None (and no SerializationBinder), or BinaryFormatter and its relatives, create whatever type the payload names. A gadget type turns a request into remote code execution.

How to fix: Leave TypeNameHandling at None (or add an ISerializationBinder that allows only your own types), and replace BinaryFormatter with System.Text.Json.

References: CWE-502, A08:2021

### GO004

**SQL built with string formatting (Go)** (medium, experimental)

Experimental: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- Test helper creating and dropping a generated database name.
- Only table and column names from the ORM scope are formatted in; values are bound.
- Only placeholders built by periodOrConds are concatenated in; the values are passed as arguments.

Why it matters: The query text is built with `fmt.Sprintf` or `+`. Today's values may be safe, but the next change that passes user input turns it into SQL injection. (Request data in the query is BE001.)

How to fix: Use placeholders (`?` or `$1`) and pass values as arguments, e.g. `db.Raw("... WHERE id = ?", id)`.

References: CWE-89, A03:2021

### JAVA004

**Polymorphic deserialization without an allow-list** (critical, experimental)

Experimental: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured; 0 of the 30 labelled findings a critical rule aims for.

Why it matters: Jackson default typing or class-based type ids (`JsonTypeInfo.Id.CLASS`), or XStream without an allow-list, let the JSON or XML name the class to create. A gadget class on the classpath turns a request into remote code execution.

How to fix: Use name-based type ids with a fixed set of subtypes, or a `BasicPolymorphicTypeValidator` that allows only your own packages; call `allowTypes` (or `setupDefaultSecurity`) on XStream.

References: CWE-502, A08:2021

## Frontend security

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [FE001](#fe001) | high | preview, gates | low, 41/83 (49%, 95% CI 39%-60%) | Cross-site scripting through a raw HTML sink |
| [FE002](#fe002) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | LLM or secret API called directly from the browser |
| [FE003](#fe003) | high | stable | high, 5/5 (100%, 95% CI 57%-100%) | Authorization state kept in browser storage |
| [FE004](#fe004) | medium | stable | unmeasured; legacy evidence | postMessage handler without origin check |
| [FE005](#fe005) | low | stable | high, 8/8 (100%, 95% CI 68%-100%) | Auth token stored in localStorage |
| [FE006](#fe006) | low | stable | unmeasured; legacy evidence | Production source maps enabled |
| [FE007](#fe007) | low | experimental | unmeasured | Hardcoded localhost URL in frontend code |
| [FE008](#fe008) | high | experimental | unmeasured | Server action exposes a server secret |

### FE001

**Cross-site scripting through a raw HTML sink** (high, preview, gates)

Preview: Benchmark precision 67% (20 of 30): the source of the HTML is often not visible in the file (markdown from the repo, CMS content, constants), so trusted content is reported too.

Held-out confidence: low, 41/83 (49%, 95% CI 39%-60%).

Known limitations (labelled false positives):

- HTML built from the app's own server-rendered fragments (markdown sanitised with ammonia), constant markup, or strings that escape user values with escapeHtml.
- HTML the app builds or its own server rendered (resp.data fragments, icon constants, its own DOM), not user input.
- Markup or messages the application builds itself (constant-string ternaries, admin custom CSS, admin-written EULA, status and validation messages), not user input.

Why it matters: Inserting unsanitized data as HTML (innerHTML, dangerouslySetInnerHTML, v-html, {@html}, |safe) lets an attacker run JavaScript in other users' browsers and steal their sessions.

How to fix: Render as text, or sanitize with DOMPurify (or bleach on the server) before inserting HTML.

References: CWE-79, A03:2021

### FE002

**LLM or secret API called directly from the browser** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A default API URL for the account form, saved by the app's own backend; the browser does not call the provider.
- A static HTML prototype with mock data; it is not shipped and holds no real key.

Why it matters: Calling OpenAI, Anthropic, Gemini and similar APIs from client code ships the API key to every visitor, who can then run up your bill or abuse the account.

How to fix: Call the provider from a server route or edge function that holds the key, and have the browser call your own endpoint (with auth and rate limiting).

References: CWE-522, LLM02:2025

### FE003

**Authorization state kept in browser storage** (high, stable)

Held-out confidence: high, 5/5 (100%, 95% CI 57%-100%).

Why it matters: Roles, admin flags or plan limits read from localStorage/sessionStorage can be edited by any user in the dev tools.

How to fix: Decide permissions on the server from the verified session, and treat client-side checks as display only.

References: CWE-602, A01:2021

### FE004

**postMessage handler without origin check** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- These are Web Worker message handlers; a worker only talks to its own page, so there is no origin to check.
- A BroadcastChannel message, which only same-origin pages can send.
- Messages from the app's own service worker, which only same-origin code can send.

Why it matters: Any website can send messages to this window. Without checking event.origin the handler trusts attacker data.

How to fix: Compare event.origin against an exact allow-list before using event.data.

References: CWE-346, A01:2021

### FE005

**Auth token stored in localStorage** (low, stable)

Held-out confidence: high, 8/8 (100%, 95% CI 68%-100%).

Known limitations (labelled false positives):

- localStorage holds the WebAuthn credential id and public key, not a token.

Why it matters: Any XSS bug can read localStorage and steal the token, so one script injection becomes account takeover.

How to fix: Prefer httpOnly, Secure, SameSite cookies for session tokens.

References: CWE-922, A04:2021

### FE006

**Production source maps enabled** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Public source maps hand out your original source code, comments and sometimes internal URLs.

How to fix: Disable browser source maps in production or upload them privately to your error tracker.

References: CWE-540, A05:2021

### FE007

**Hardcoded localhost URL in frontend code** (low, experimental)

Experimental: Benchmark precision 86% (6 of 7): a localhost URL used only when the app itself runs on localhost is reported too.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- A static local info page that links to the local service.
- A pasted callback URL is compared with the local callback address; nothing is requested from localhost.
- A link in the written solution text of the training app.

Why it matters: A localhost API URL works on the developer's machine and silently breaks (or calls the visitor's own machine) in production.

How to fix: Read the API base URL from configuration or use relative paths.

References: CWE-1188, A05:2021

### FE008

**Server action exposes a server secret** (high, experimental)

Experimental: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A server action returns a secret from the server environment, or an inline server action closes over one. Return values go to the browser, and Next.js sends closed-over values to the browser (encrypted) too.

How to fix: Never return secrets from server actions, and read secrets inside the action body instead of closing over them.

References: CWE-200, A02:2021

## Authentication and authorization

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [AUTH001](#auth001) | high | stable | high, 21/21 (100%, 95% CI 84%-100%) | State-changing endpoint without authentication |
| [AUTH002](#auth002) | high | stable | unmeasured; legacy evidence | Admin endpoint without a role check |
| [AUTH003](#auth003) | medium | stable | unmeasured; legacy evidence | Possible insecure direct object reference (IDOR) |
| [AUTH004](#auth004) | high | stable | unmeasured; legacy evidence | Webhook without signature verification |
| [AUTH005](#auth005) | high | experimental | unmeasured | Supabase table without Row Level Security |
| [AUTH006](#auth006) | high | stable | unmeasured; legacy evidence | Permissive Supabase policy |
| [AUTH007](#auth007) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | Open Firebase security rules |
| [AUTH008](#auth008) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | Auth check stub always succeeds |
| [AUTH009](#auth009) | medium | stable | unmeasured; legacy evidence | CSRF protection disabled |
| [AUTH010](#auth010) | medium | stable | unmeasured; legacy evidence | Login endpoint without rate limiting |
| [AUTH011](#auth011) | high | experimental | unmeasured | JWT accepted without pinned algorithms |
| [AUTH012](#auth012) | medium | experimental | unmeasured | Session cookie without SameSite and no CSRF protection |
| [AUTH013](#auth013) | medium | experimental | unmeasured | Webhook signature without replay protection |
| [AUTH014](#auth014) | medium | experimental | unmeasured | Rate limit keyed on a client-controlled header |
| [AUTH015](#auth015) | medium | experimental | unmeasured | Password change keeps old sessions valid |
| [AUTH016](#auth016) | high | experimental | unmeasured | Query not scoped to the current tenant |
| [AUTH017](#auth017) | high | experimental | unmeasured | Admin or feature-flag endpoint without a role check |
| [AUTH018](#auth018) | high | experimental | unmeasured | Next.js middleware matcher skips API routes |
| [AUTH019](#auth019) | high | experimental | unmeasured | Role taken from the client request |
| [AUTH020](#auth020) | high | experimental | unmeasured | Payment confirmed without a signed provider webhook |
| [AUTH025](#auth025) | high | experimental | unmeasured | Record changed by id without an owner check |
| [AUTH026](#auth026) | medium | experimental | unmeasured | Short random id used as a capability |
| [AUTH027](#auth027) | high | experimental | unmeasured | Record reached by a request id with no owner condition |
| [AUTH028](#auth028) | high | experimental | unmeasured | Record loaded by id without the caller's tenant scope |
| [AUTH029](#auth029) | high | experimental | unmeasured | Route or router without the auth check its siblings have |
| [AUTH030](#auth030) | high | experimental | unmeasured | Record reached by id without the owner scope its sibling handlers use |
| [AUTH031](#auth031) | high | experimental | unmeasured | Ownership checked on one record, another record changed |
| [AUTH032](#auth032) | high | experimental | unmeasured | Delete handler without the role check its sibling actions have |
| [AUTH033](#auth033) | high | experimental | unmeasured | Caller-controlled authorization header forwarded |
| [AUTH034](#auth034) | high | experimental | unmeasured | Capability token consumed without expiry check |
| [CSHARP001](#csharp001) | high | experimental | unmeasured | ASP.NET Core endpoints with no authorization |
| [CTL001](#ctl001) | high | experimental | unmeasured | Security check that always passes |
| [CTL002](#ctl002) | high | experimental | unmeasured | Sanitizer that returns its input unchanged |
| [CTL003](#ctl003) | high | experimental | unmeasured | Authorization flag hard-coded to true |
| [CTL004](#ctl004) | high | experimental | unmeasured | Security check that can never run |
| [CTL005](#ctl005) | medium | experimental | unmeasured | Auth middleware defined but never used |
| [CTL006](#ctl006) | high | experimental | unmeasured | Fail-open security fallback path |
| [CTL007](#ctl007) | medium | experimental | unmeasured | Security control initialized but bypassed |
| [JAVA001](#java001) | high | preview | low, 3/5 (60%, 95% CI 23%-88%) | Spring controllers with no security configuration |
| [JAVA003](#java003) | high | experimental | unmeasured | Security chain permits every request |
| [REL031](#rel031) | high | experimental | unmeasured | Sibling transition skips required guards |
| [TRUST001](#trust001) | high | experimental | unmeasured | Sensitive route without the auth check other routes have |
| [TRUST002](#trust002) | high | experimental | unmeasured | Simulation or demo route on the production app |
| [TRUST003](#trust003) | high | experimental | unmeasured | Client-controlled trust label decides policy |
| [TRUST005](#trust005) | medium | experimental | unmeasured | Security state kept only in memory |
| [TRUST006](#trust006) | high | experimental | unmeasured | Untrusted security context override |
| [TRUST007](#trust007) | high | experimental | unmeasured | Weak HMAC binding or authority conflation |
| [VOICE001](#voice001) | high | experimental | unmeasured | Speaker match used as authentication |
| [VOICE002](#voice002) | high | experimental | unmeasured | Replayable voice authentication |
| [VOICE003](#voice003) | high | experimental | unmeasured | Voice enrollment or replacement without auth |
| [VOICE004](#voice004) | high | experimental | unmeasured | Synthetic speech treated as a verified human |
| [VOICE005](#voice005) | medium | experimental | unmeasured | Static consent or challenge phrase |
| [VOICE007](#voice007) | medium | experimental | unmeasured | Unauthenticated voice inference endpoint |

### AUTH001

**State-changing endpoint without authentication** (high, stable)

Held-out confidence: high, 21/21 (100%, 95% CI 84%-100%).

Known limitations (labelled false positives):

- Authenticated by the app's Authentication concern (before_action inside `included do`), which is not followed.
- The handler takes the OrgContext extractor, which requires a signed-in member; the scanner does not know that type.
- The route has @permission(scope), the project's own auth decorator.

Why it matters: This endpoint creates, changes or deletes data but no authentication check was found, so anyone on the internet can call it directly, whatever the UI shows.

How to fix: Require a verified session or token in the handler (or in middleware that covers it). If the endpoint is meant to be public, add rate limiting and suppress the finding with a comment.

References: CWE-306, A01:2021

### AUTH002

**Admin endpoint without a role check** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The admin router uses authorize.RequiresRole(roleAdmin) and is mounted inside a group with JWT verification (Mount inside r.Group is not followed).
- The scope wraps reject_anonymous_users and the app has a single kind of user: every account is the newsletter admin, created by migration.
- The handler calls admin(&auth, &ctx) first; the role check is one call deep.

Why it matters: An /admin route that only checks that a user is logged in (or nothing at all) lets any user act as an administrator.

How to fix: Check the user's role from the server-side session or database in the handler or middleware.

References: CWE-285, A01:2021

### AUTH003

**Possible insecure direct object reference (IDOR)** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- A single-user, self-hosted app: sources and title links are global settings, not records owned by a user.
- The record is found through Current.user or Current.family (CurrentAttributes), which is not read as an owner check.
- The handler passes the caller's id to the service, which checks the author and throws 403.

Why it matters: The handler changes a record by the id in the URL but never compares it with the current user, so any logged-in user can change anyone's data by changing the id.

How to fix: Scope the query by owner (`where id = ? and user_id = current_user.id`) or check ownership before writing.

References: CWE-639, A01:2021

### AUTH004

**Webhook without signature verification** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The webhook is authenticated with @permission('write:webhooks') (an API key), which replaces a signature.
- The webhook management API (signed-in admins), not an inbound webhook receiver.
- The receiver checks each integration's configured verification (verification.rs) inside the shared route handler.

Why it matters: Without verifying the provider's signature anyone can post fake events, for example marking an order as paid.

How to fix: Verify the signature with the provider SDK (stripe.webhooks.constructEvent, svix, hmac compare) using the raw request body.

References: CWE-345, A08:2021

### AUTH005

**Supabase table without Row Level Security** (high, experimental)

Experimental: Held-out 0 of 29 after the corpus grew to 125 repositories: migrations of a project that does not use Supabase were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- Not a Supabase project: these are server and SQLite migrations behind the app's own auth, where row level security does not apply.
- RLS is enabled for this table in scripts/implement-rls-security.js.

Why it matters: With RLS off, the public anon key (which ships in every Supabase frontend) can read and write the entire table.

How to fix: Run `alter table <name> enable row level security;` and add policies that scope rows to `auth.uid()`.

References: CWE-284, A01:2021

### AUTH006

**Permissive Supabase policy** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The policy applies TO service_role, which bypasses RLS anyway; no extra access.
- Anonymous inserts are the intended design of the public brief submission form.

Why it matters: A policy with `using (true)` or `with check (true)` for writes lets every user modify every row.

How to fix: Scope the policy, for example `using (auth.uid() = user_id)`.

References: CWE-284, A01:2021

### AUTH007

**Open Firebase security rules** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Rules that allow reads or writes for everyone (or until a date, the default test mode) expose the whole database to anyone with the public config.

How to fix: Require `request.auth != null` and match the document owner, for example `allow read, write: if request.auth.uid == userId;`.

References: CWE-284, A01:2021

### AUTH008

**Auth check stub always succeeds** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- require_authentication() returning True means authentication is required for the realm.
- SimpleUser represents an authenticated user; UnauthenticatedUser returns False.

Why it matters: A function that is supposed to verify a token, password or permission just returns true. It is a placeholder an assistant left behind and it disables security for everything that relies on it.

How to fix: Implement the real check (verify signature, expiry, user and role) or use a maintained auth library.

References: CWE-287, A07:2021

### AUTH009

**CSRF protection disabled** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The Stripe webhook verifies the signature with construct_event, so CSRF is not needed.
- CSRF is disabled in TestingConfig only.

Why it matters: With CSRF checks off, another website can submit forms to this endpoint using the visitor's session cookie.

How to fix: Keep CSRF protection on, or use token (not cookie) auth for the endpoint.

References: CWE-352, A01:2021

### AUTH010

**Login endpoint without rate limiting** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- Demo code in the library's examples/ directory, not deployed application code.
- test-token takes no password; it only echoes the bearer token's user.
- Reset needs a signed JWT; there is nothing guessable to rate-limit.

Why it matters: Without rate limiting, login and reset endpoints can be brute-forced or used for credential stuffing.

How to fix: Add rate limiting (flask-limiter, slowapi, express-rate-limit, @upstash/ratelimit) by IP and by account.

References: CWE-307, A07:2021

### AUTH011

**JWT accepted without pinned algorithms** (high, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: When the verifier does not fix the algorithm, an attacker can pick it: sign a token with the public key as an HMAC secret, or use an algorithm the code never meant to allow.

How to fix: Pass exactly the algorithm you issue tokens with, for example `algorithms=["HS256"]`, and never mix HMAC and public-key algorithms in one list.

References: CWE-347, A02:2021

### AUTH012

**Session cookie without SameSite and no CSRF protection** (medium, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A cookie the browser sends on cross-site requests, with no CSRF token, lets another website submit forms and API calls as the logged-in user.

How to fix: Set `SameSite=Lax` (or `Strict`) on session cookies and add a CSRF token for state-changing requests.

References: CWE-352, A01:2021

### AUTH013

**Webhook signature without replay protection** (medium, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A valid signed webhook request that is captured once (logs, a proxy, a leaked request) can be sent again and again, repeating the payment or the state change.

How to fix: Sign and check a timestamp and reject old requests, or store processed event ids.

References: CWE-294, A07:2021

### AUTH014

**Rate limit keyed on a client-controlled header** (medium, experimental)

Experimental: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: X-Forwarded-For is whatever the client sends unless a trusted proxy overwrites it, so each request can claim a new address and the limit never applies.

How to fix: Use the address your proxy sets (configure `trust proxy` / ProxyFix and read `req.ip`), take the last hop, or key the limit on the authenticated user.

References: CWE-348, A04:2021

### AUTH015

**Password change keeps old sessions valid** (medium, experimental)

Experimental: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: After a password change or reset, every existing session and refresh token still works. Someone who stole the account stays signed in after the owner changes the password.

How to fix: Revoke the user's other sessions and refresh tokens when the password changes (delete them, bump a token version, or sign out with a global scope).

References: CWE-613, A07:2021

### AUTH016

**Query not scoped to the current tenant** (high, experimental)

Experimental: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The table has a tenant column (org_id, team_id, workspace_id), but this signed-in route reads or changes it without filtering by the user's tenant, so users can reach other organizations' data.

How to fix: Filter every query on tenant-scoped tables by the current user's tenant, or enforce it in the database (row level security).

References: CWE-639, A01:2021

### AUTH017

**Admin or feature-flag endpoint without a role check** (high, experimental)

Experimental: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- Change password only changes the caller's own password, not admin or feature-flag state.
- Log out only ends the caller's own session.

Why it matters: An admin, feature-flag or maintenance endpoint changes state for everyone, and any signed-in user can call it. (Endpoints with no authentication at all are AUTH001.)

How to fix: Check an admin role or permission in the handler or in middleware on the admin routes.

References: CWE-285, A01:2021

### AUTH018

**Next.js middleware matcher skips API routes** (high, experimental)

Experimental: New in 0.17.0: waiting for held-out benchmark validation.

Held-out confidence: unmeasured.

Why it matters: Middleware enforces authentication, but `config.matcher` excludes `/api` (or only matches non-API pages) while API routes without inline auth checks exist.

How to fix: Remove the `api` exclusion from `config.matcher` or enforce authentication inside every API route handler.

References: CWE-863, A01:2021

### AUTH019

**Role taken from the client request** (high, experimental)

Experimental: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The code decides access by a role or admin flag read from the request body, query, headers or cookies. The client sets those, so any user can send `role: admin` and pass the check.

How to fix: Read the role from the server-side session, a verified token's claims or the database, never from the request.

References: CWE-807, A01:2021

### AUTH020

**Payment confirmed without a signed provider webhook** (high, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A confirmation route marks an order paid because the client said so. Anyone can call it with a made-up payment id and get the goods without paying.

How to fix: Mark orders paid only from the provider's signed webhook (Stripe constructEvent, Razorpay verify_payment_signature) or after looking the payment up at the provider with your secret key.

References: CWE-345, A08:2021

### AUTH025

**Record changed by id without an owner check** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A route revokes, deletes or updates the record whose id the request body names, and never compares the caller with the record's owner. Anyone who learns or guesses the id changes another user's record.

How to fix: Load the record, compare its owner with the signed-in user (or require an admin permission), then change it.

References: CWE-639, A01:2021

### AUTH026

**Short random id used as a capability** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A random value under 64 bits (uuid4().hex[:8], token_hex(4), randomBytes(4)) names a token, challenge, consent or record that a request looks up. At 32 to 40 bits a client can enumerate live ids.

How to fix: Use at least 64 random bits for ids that grant access: the full uuid4().hex or secrets.token_urlsafe(16).

References: CWE-334, A07:2021

### AUTH027

**Record reached by a request id with no owner condition** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An id from the request reaches a database read, update or delete whose condition has no owner or user, and nothing after the query compares the record with the caller, while other queries on the same model do filter by the caller. An owner check wrapped in `if record.owner:` counts as missing: a record with no owner set is served to anyone. Any caller who knows or guesses an id reaches another user's record.

How to fix: Put the caller in the query (`Model.objects.get(id=pk, user=request.user)`, `where: { id, userId: user.id }`) or compare the loaded record's owner with the caller before using it, also when the owner field is empty.

References: CWE-639, A01:2021

### AUTH028

**Record loaded by id without the caller's tenant scope** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A function receives the caller's workspace, tenant or organization, then loads a record by another id without that scope in the query. A caller reaches a record of another workspace by its id.

How to fix: Add the scope to the query (`where: { id, workspaceId: workspace.id }`, `.filter(Doc.workspace_id == ws.id)`).

References: CWE-639, A01:2021

### AUTH029

**Route or router without the auth check its siblings have** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A router registers state-changing routes without the auth middleware its sibling routers import from the same module; a route takes a path parameter that its siblings pass to an access-check function and never calls it; or a raw Starlette Route or FastMCP custom_route, which skips the server's auth, mounts a state-changing handler that checks no credential, or checks it only when a secret is configured.

How to fix: Add the same auth middleware or access check the sibling routes use; in raw routes, reject the request unless a credential is configured and matches.

References: CWE-306, A01:2021

### AUTH030

**Record reached by id without the owner scope its sibling handlers use** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A handler reads or changes a record by an id from the request with no owner or tenant condition and no check after the load, while sibling handlers on the same model do scope it to the caller (for a read, a sibling read; for a write or delete, any sibling). The inconsistency is the signal: the model is owned, and this handler forgot. Any caller who knows or guesses an id reaches another user's record.

How to fix: Scope the query the way the sibling handler does (`filter(id=pk, owner=request.user)`, `where: { id, userId: user.id }`), or compare the loaded record's owner with the caller before using it.

References: CWE-639, A01:2021

### AUTH031

**Ownership checked on one record, another record changed** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A handler checks that the caller owns or may use one record (a board, project, folder), then changes or deletes a record of another model loaded by a different request id, without tying that record to the checked one. A caller who owns any parent record changes another user's child record by its id.

How to fix: Load the changed record through the checked one (`filter(id=card_id, board=board)`, `where: { id, boardId: board.id }`) or check its own owner before changing it.

References: CWE-863, A01:2021

### AUTH032

**Delete handler without the role check its sibling actions have** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A handler deletes a record with no role or permission check, while most sibling handlers that change the same model (at least two) require one (an admin dependency, `@permission_required`, `requireRole`). Any signed-in caller can do the most destructive action the others restrict.

How to fix: Add the same role or permission check the sibling actions use to the delete handler.

References: CWE-285, A01:2021

### AUTH033

**Caller-controlled authorization header forwarded** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An incoming request header containing credentials (such as X-Upstream-Authorization) is forwarded directly to an outbound HTTP request, letting callers hijack or relay credentials across origins.

How to fix: Strip untrusted authorization headers at the gateway and attach server-managed credentials scoped to an allow-listed destination.

References: CWE-918, A10:2021

### AUTH034

**Capability token consumed without expiry check** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A capability or finality token is verified or consumed without checking its expiration timestamp, allowing stale or leaked tokens to be accepted indefinitely.

How to fix: Store an explicit expires_at timestamp on every capability token and reject tokens whose expiry has passed before marking them consumed.

References: CWE-613, A07:2021

### CSHARP001

**ASP.NET Core endpoints with no authorization** (high, experimental)

Experimental: New with C# support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The project uses no [Authorize], RequireAuthorization or fallback policy anywhere, so every controller action and minimal-API endpoint answers anyone. (A single endpoint left open in a project that does authorize is AUTH001.)

How to fix: Add authentication and a fallback policy that requires an authenticated user (`options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()`), and mark the public endpoints with [AllowAnonymous].

References: CWE-306, A01:2021

### CTL001

**Security check that always passes** (high, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A function named as an auth or permission check returns True for every caller, or has an empty body where it should raise. It reads like a control, so callers rely on it, but it lets everyone through.

How to fix: Implement the check (compare the caller's identity, role or ownership and raise or return False on a mismatch), or delete it so callers cannot rely on it.

References: CWE-285, A01:2021

### CTL002

**Sanitizer that returns its input unchanged** (high, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A function named sanitize, escape or clean returns its argument untouched. Code that calls it believes the value is safe to render or query with.

How to fix: Use a vetted escaper (html.escape, markupsafe, DOMPurify, parameterized queries) or remove the function.

References: CWE-116, A03:2021

### CTL003

**Authorization flag hard-coded to true** (high, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A flag such as is_admin, authorized or skip_auth is set to true and never changes, so the check it feeds always passes. This is a typical leftover from a demo or a debugging session.

How to fix: Derive the flag from the authenticated user (role, ownership, session) or delete the bypass.

References: CWE-284, A01:2021

### CTL004

**Security check that can never run** (high, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A validation or auth call sits after an unconditional return or raise, or under `if False`, so it never executes even though the code appears to check.

How to fix: Move the check before the return, or remove the dead branch and add the check where it runs.

References: CWE-561, A01:2021

### CTL005

**Auth middleware defined but never used** (medium, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A guard or auth middleware is defined but no route, router or app refers to it. The project looks protected while every endpoint is open.

How to fix: Mount it (app.use, a router dependency or a decorator on each route) or delete it.

References: CWE-306, A07:2021

### CTL006

**Fail-open security fallback path** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An exception handler or fallback branch around a security, authorization, or tool-execution check returns success or grants access instead of failing closed.

How to fix: Fail closed: log the error, deny access, and return an explicit error status when verification or execution fails.

References: CWE-636, A01:2021

### CTL007

**Security control initialized but bypassed** (medium, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A security guard or trust-partitioned control is constructed or assigned on an object or module, but the sensitive execution path never calls into it.

How to fix: Route every sensitive execution call through the initialized guard and add a regression test proving bypass attempts are rejected.

References: CWE-863, A01:2021

### JAVA001

**Spring controllers with no security configuration** (high, preview)

Preview: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: low, 3/5 (60%, 95% CI 23%-88%).

Known limitations (labelled false positives):

- Endpoints carry the project's own @ApiKeySecured annotation, enforced by an interceptor.
- The only endpoint is the public tag list.
- Register and login are public by design; the user update endpoint carries @ApiKeySecured.

Why it matters: The project has no Spring Security filter chain, so every controller endpoint without @PreAuthorize, @Secured or @RolesAllowed answers anyone. (A single endpoint left open by an existing configuration is AUTH001.)

How to fix: Add spring-boot-starter-security and a SecurityFilterChain that requires authentication (`.anyRequest().authenticated()`), and open only the public paths with `.requestMatchers(...).permitAll()`.

References: CWE-306, A01:2021

### JAVA003

**Security chain permits every request** (high, experimental)

Experimental: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The Spring Security filter chain ends in `anyRequest().permitAll()` (or permits `/**`), so it protects nothing: every endpoint without its own annotation answers anyone.

How to fix: End the chain with `anyRequest().authenticated()` and list the public paths explicitly before it.

References: CWE-862, A01:2021

### REL031

**Sibling transition skips required guards** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An alternate or bulk state-transition path (such as commit_join_atomic or batch_commit) omits validation, lease, or ancestry checks enforced by the primary transition path.

How to fix: Factor transition validation into a shared helper called by every entry point, or delegate batch transitions through the primary guarded method.

References: CWE-863, A01:2021

### TRUST001

**Sensitive route without the auth check other routes have** (high, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Some routes check who is calling, but a route named for consent, tokens, revocation, audit, enrollment, keys or roles does not (or no route in the app checks, and this one changes security state). Anyone can call it: issue or revoke consent, enroll a voice, read the audit chain.

How to fix: Add the same auth dependency, decorator or middleware the other routes use, or put it on the router or app so new routes get it by default.

References: CWE-306, A01:2021

### TRUST002

**Simulation or demo route on the production app** (high, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A /sim, /demo, /debug or /test route is served by the production app and uses the same objects as the real routes (the policy engine, the consent store, the challenge guard). It is not a sandbox: tokens, challenges and records it creates are real, and it often returns the secrets a real route keeps server-side.

How to fix: Serve simulation routes from a separate app or process with its own state, or register them only when a development flag is set.

References: CWE-489, A05:2021

### TRUST003

**Client-controlled trust label decides policy** (high, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A request field named role, channel, verified, trusted or sensitivity is read from the client and used in a decision. The caller picks their own role, says the audio came from a trusted channel, or marks a high-impact action as harmless.

How to fix: Derive trust labels on the server: the role from the session, the channel from how the request arrived, the sensitivity from a server-side registry. Ignore or reject client values for them.

References: CWE-807, A04:2021

### TRUST005

**Security state kept only in memory** (medium, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Revocations, consents, audit entries or issued tokens live in an in-memory database or a dict or set with no expiry. They are lost on restart and not shared between workers, so a revoked token works again, and the store grows without bound.

How to fix: Keep security state in a durable shared store (a database file or server, Redis with a TTL) and prune expired entries.

References: CWE-613, A07:2021

### TRUST006

**Untrusted security context override** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Caller-controlled metadata (such as _meta, headers, or request payload fields like caller_tier, run_id, branch_id, or taint_label) overrides a security tier, trust classification, or execution identity without server-side authentication or verification.

How to fix: Derive caller tiers, trust labels, and run/branch identities from the verified server-side session or policy store; ignore or reject client-supplied security context fields.

References: CWE-290, A01:2021

### TRUST007

**Weak HMAC binding or authority conflation** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A custom HMAC or signature path omits security-relevant fields from the signed payload, compares digests with == instead of hmac.compare_digest, omits nonce/expiry replay checks, or treats a shared symmetric secret as proof of sender role authority.

How to fix: Sign and verify a canonical encoding of every security field (sender, role, session_id, nonce, expires_at), compare with hmac.compare_digest, enforce single-use nonces and expiry, and use per-principal keys.

References: CWE-345, A02:2021

### VOICE001

**Speaker match used as authentication** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A speaker-verification score (voiceprint similarity) decides a login or a high-risk action and nothing else is checked. A voice is not a secret: a recording from a call or video, or a cloned voice, gets in. Static analysis sees one function: a second factor checked by the caller, or a step-up flow elsewhere, is not seen.

How to fix: Use the voice match only as one signal: require a second factor (password, OTP, passkey) for login and step-up for high-risk actions, and add liveness detection.

References: CWE-308, A07:2021

### VOICE002

**Replayable voice authentication** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A voice recording is accepted as proof of identity with no nonce, random challenge phrase or timestamp bound to it, so a captured recording logs in again. Static analysis cannot tell whether a challenge is issued and checked in another function or service; it only sees that this one has none.

How to fix: Issue a random, single-use challenge phrase with a short expiry, check the transcript against it on the server, and delete it after one try.

References: CWE-294, A07:2021

### VOICE003

**Voice enrollment or replacement without auth** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: An entry point enrolls or updates a voiceprint for whichever user id the caller sends, with no auth or owner check. Anyone can enroll as someone else, or overwrite a victim's voiceprint and then pass voice verification as them. A check done by a gateway or a UI framework outside the code is not seen.

How to fix: Enroll only for the signed-in user (take the id from the session, not the request), and require a fresh login or second factor before replacing an existing voiceprint.

References: CWE-862, A01:2021

### VOICE004

**Synthetic speech treated as a verified human** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A speaker-verification decision is made with no liveness or anti-spoofing check in the same function, so TTS or voice-cloned audio that matches the voiceprint passes as the person. Static analysis cannot see a spoof check done upstream (by a gateway or the caller), so confirm the flow before acting.

How to fix: Run an anti-spoofing / liveness model (AASIST, RawNet2 or a vendor liveness API) before the speaker match, and reject or step up on a spoof score.

References: CWE-290, A07:2021

### VOICE005

**Static consent or challenge phrase** (medium, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: The consent statement or challenge phrase a user must say is a constant (or the user is asked to read the same sentence every time). One recording of it answers every later challenge, and consent recorded once can be replayed for another purpose. Whether a stored challenge is reused across sessions is not decided here.

How to fix: Generate the phrase per request (random words or digits plus the purpose and a timestamp), store it with an expiry, and bind the consent record to that phrase.

References: CWE-323, A07:2021

### VOICE007

**Unauthenticated voice inference endpoint** (medium, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A TTS, STT or voice-cloning route has no authentication. Anyone can clone voices with it, transcribe audio on your GPU or send enough requests to take it down. A reverse proxy or network policy in front of the service is not visible to static analysis; `vibeaudit verify` can check the live endpoint.

How to fix: Require an API key or session on every inference route, add a rate limit and a cap on concurrent jobs and input length, and keep the server on localhost unless it must be public.

References: CWE-306, A01:2021

## Configuration and deployment

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [CFG001](#cfg001) | low | stable | high, 38/38 (100%, 95% CI 91%-100%) | Container runs as root |
| [CFG002](#cfg002) | low | preview | medium, 8/9 (89%, 95% CI 56%-98%) | Unpinned container base image |
| [CFG003](#cfg003) | high | stable | unmeasured; legacy evidence | Secret baked into the container image |
| [CFG004](#cfg004) | high | stable | unmeasured; legacy evidence | GitHub Actions script injection |
| [CFG005](#cfg005) | high | stable | unmeasured; legacy evidence | pull_request_target checks out untrusted code |
| [CFG006](#cfg006) | medium | stable | unmeasured; legacy evidence | Any Host header accepted |
| [CFG007](#cfg007) | medium | stable | high, 14/14 (100%, 95% CI 78%-100%) | Default database credentials |
| [CFG008](#cfg008) | low | stable | unmeasured; legacy evidence | Express app without security headers |
| [CFG009](#cfg009) | medium | stable | unmeasured; legacy evidence | .env file copied into the container image |
| [CFG010](#cfg010) | medium | stable | high, 106/106 (100%, 95% CI 96%-100%) | Third-party GitHub Action not pinned to a commit |
| [CFG011](#cfg011) | medium | experimental | unmeasured | Workflow token with write access to everything |
| [CFG012](#cfg012) | high | experimental | unmeasured | Privileged or host-mounted Kubernetes container |
| [CFG013](#cfg013) | low | preview | low, 4/6 (67%, 95% CI 30%-90%) | Kubernetes container without resource limits |
| [CFG014](#cfg014) | high | experimental | unmeasured | Public S3 bucket |
| [CFG015](#cfg015) | high | experimental | unmeasured | Admin or database port open to the internet |
| [CFG016](#cfg016) | medium | stable | high, 11/11 (100%, 95% CI 74%-100%) | Unencrypted database or disk storage |
| [CFG017](#cfg017) | high | experimental | unmeasured | Secret file or build argument in the final image |
| [CFG018](#cfg018) | critical | experimental | unmeasured; 0 of the 30 labelled findings a critical rule aims for | Pull request code run with secrets (pull_request_target) |
| [CFG019](#cfg019) | low | experimental | unmeasured | Security headers missing on responses |
| [CFG020](#cfg020) | high | experimental | unmeasured | Cloud infrastructure misconfiguration (GCP / Azure) |
| [CFG021](#cfg021) | medium | experimental | unmeasured | Session cookie without the Secure flag |
| [CSHARP003](#csharp003) | medium | experimental | unmeasured | Developer error page outside Development |
| [JAVA002](#java002) | high | experimental | unmeasured | Spring Boot Actuator endpoints exposed |

### CFG001

**Container runs as root** (low, stable)

Held-out confidence: high, 38/38 (100%, 95% CI 91%-100%).

Why it matters: If the app is compromised the attacker is root inside the container, which makes escaping and tampering easier.

How to fix: Add a non-root user and `USER app` at the end of the Dockerfile.

References: CWE-250, A05:2021

### CFG002

**Unpinned container base image** (low, preview)

Preview: Held-out 5 of 6 (83.3%) after the Go and Rust held-out repositories: a Gitpod development workspace image was reported.

Held-out confidence: medium, 8/9 (89%, 95% CI 56%-98%).

Known limitations (labelled false positives):

- A Gitpod development workspace image, not a production image.

Why it matters: `latest` (or no tag) changes under you, so builds are not reproducible and can pull a broken or compromised image.

How to fix: Pin a version tag, ideally with a digest (`python:3.12-slim@sha256:...`).

References: CWE-1357, A08:2021

### CFG003

**Secret baked into the container image** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: ENV and ARG values are stored in the image layers and visible to anyone who can pull the image.

How to fix: Pass secrets at runtime (environment, secret mounts with `RUN --mount=type=secret`).

References: CWE-538, A05:2021

### CFG004

**GitHub Actions script injection** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Untrusted event fields (issue titles, PR bodies, branch names) are pasted into a shell script, so a crafted title runs commands with the workflow's secrets.

How to fix: Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and reference "$TITLE" in the script.

References: CWE-78, A03:2021

### CFG005

**pull_request_target checks out untrusted code** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: pull_request_target runs with repository secrets. Checking out and building the PR head runs the attacker's code with those secrets.

How to fix: Use `pull_request` instead, or never check out / execute the PR head in that workflow.

References: CWE-829, A08:2021

### CFG006

**Any Host header accepted** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- dev.py and test.py settings, not production.
- base.py is shared dev settings; production.py reads ALLOWED_HOSTS from the environment with an empty default.

Why it matters: ALLOWED_HOSTS = ['*'] enables host header attacks such as poisoned password-reset links.

How to fix: List your real domain names.

References: CWE-644, A05:2021

### CFG007

**Default database credentials** (medium, stable)

Held-out confidence: high, 14/14 (100%, 95% CI 78%-100%).

Why it matters: Default passwords like postgres/password/admin are the first thing scanners try, especially on published ports.

How to fix: Use a generated password from an env file that is not committed, and do not publish database ports publicly.

References: CWE-1392, A07:2021

### CFG008

**Express app without security headers** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Without helmet (or equivalent) the app sends no CSP, frame or MIME-sniffing protections.

How to fix: Add `app.use(helmet())` and tune the Content-Security-Policy.

References: CWE-693, A05:2021

### CFG009

**.env file copied into the container image** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The only env file is .envrc with `use flake` (direnv), which holds no values.
- scripts/docker/.env.production holds only non-secret defaults (APP_KEY is empty).
- The copied .env.development holds only public REACT_APP_ URLs that are built into the bundle anyway.

Why it matters: `COPY . .` with no .dockerignore entry for .env bakes your local secrets into the image.

How to fix: Add `.env*` to .dockerignore and pass secrets at runtime.

References: CWE-538, A05:2021

### CFG010

**Third-party GitHub Action not pinned to a commit** (medium, stable)

Held-out confidence: high, 106/106 (100%, 95% CI 96%-100%).

Why it matters: A tag like `@v3` can be moved by whoever controls the action's repository; if it is compromised, your workflow runs their code with your secrets and token (as in the tj-actions/changed-files attack).

How to fix: Pin the full commit SHA and keep the version in a comment: `uses: owner/action@<40-character sha>  # v3.1.0`. Dependabot can update pinned SHAs.

References: CWE-829, A08:2021

### CFG011

**Workflow token with write access to everything** (medium, experimental)

Experimental: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: `permissions: write-all` gives every step, including third-party actions, write access to the code, releases, packages and settings the GITHUB_TOKEN can reach.

How to fix: Set `permissions: contents: read` at the top and grant single write scopes only to the jobs that need them.

References: CWE-250, A01:2021

### CFG012

**Privileged or host-mounted Kubernetes container** (high, experimental)

Experimental: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A privileged container, a hostPath volume or the host's network or PID namespace lets a compromised container take over the node and every other workload on it.

How to fix: Remove `privileged: true`, `hostPath`, `hostNetwork` and `hostPID`; use a securityContext with `allowPrivilegeEscalation: false` and `runAsNonRoot: true`.

References: CWE-250, A05:2021

### CFG013

**Kubernetes container without resource limits** (low, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: low, 4/6 (67%, 95% CI 30%-90%).

Known limitations (labelled false positives):

- resources come from .Values.resources through a with block.
- The chart templates the block: resources: with toYaml .Values.resources on the next line.

Why it matters: Without CPU and memory limits one runaway or attacked pod can starve every other workload on the node.

How to fix: Set `resources.requests` and `resources.limits` for every container.

References: CWE-770, A05:2021

### CFG014

**Public S3 bucket** (high, experimental)

Experimental: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A public-read ACL or disabled public access block exposes every object in the bucket to the internet; leaked backups and user uploads are among the most common cloud breaches.

How to fix: Keep the bucket private with all four public access block settings on, and serve public files through a CDN with an origin access identity.

References: CWE-284, A01:2021

### CFG015

**Admin or database port open to the internet** (high, experimental)

Experimental: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A security group allowing 0.0.0.0/0 on SSH, RDP or a database port gets scanned and brute-forced within minutes of going up.

How to fix: Allow only your own address range or a bastion/VPN security group, or use SSM Session Manager instead of open SSH.

References: CWE-284, A05:2021

### CFG016

**Unencrypted database or disk storage** (medium, stable)

Held-out confidence: high, 11/11 (100%, 95% CI 74%-100%).

Why it matters: A database or volume without encryption at rest exposes its data in snapshots, backups and discarded disks.

How to fix: Set `storage_encrypted = true` (RDS) or `encrypted = true` (EBS), with a KMS key you control.

References: CWE-311, A02:2021

### CFG017

**Secret file or build argument in the final image** (high, experimental)

Experimental: New in 0.8.3: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- The copied env file is a template with a placeholder key that setup replaces.
- scripts/docker/.env.production holds only non-secret defaults (APP_KEY is empty).

Why it matters: A secret file copied into the final image, or a secret passed as a build argument, can be read by anyone who pulls the image (`docker history` shows build arguments).

How to fix: Use build secrets (`RUN --mount=type=secret,id=npmrc ...`), keep secret files out of the final stage, and copy only build output from earlier stages.

References: CWE-538, A05:2021

### CFG018

**Pull request code run with secrets (pull_request_target)** (critical, experimental)

Experimental: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured; 0 of the 30 labelled findings a critical rule aims for.

Why it matters: A pull_request_target workflow runs with this repository's secrets and a write token, and this one checks out the pull request's code. Anyone who opens a pull request from a fork can run code with your secrets.

How to fix: Use the pull_request trigger for code from forks, or keep pull_request_target jobs to the base branch's code and pass untrusted data only as inputs or artifacts.

References: CWE-829, A08:2021

### CFG019

**Security headers missing on responses** (low, experimental)

Experimental: New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps.

Held-out confidence: unmeasured.

Why it matters: The running app answers without a Content-Security-Policy, X-Content-Type-Options or frame protection (and over HTTPS, without Strict-Transport-Security), so a browser applies none of those defences. Reported by `vibeaudit probe` once per origin.

How to fix: Set the headers once for every response (helmet for Express, django-csp and SecurityMiddleware for Django, a middleware or the reverse proxy elsewhere).

References: CWE-693, A05:2021

### CFG020

**Cloud infrastructure misconfiguration (GCP / Azure)** (high, experimental)

Experimental: New in 0.15.0: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Public cloud storage, internet-exposed database or admin firewall rules, disabled HTTPS/SSL enforcement, or legacy Kubernetes ABAC in GCP or Azure Terraform expose infrastructure and data.

How to fix: Restrict storage IAM and containers to private access, limit firewall rules to trusted CIDRs, enforce HTTPS/SSL on storage and databases, and disable legacy ABAC.

References: CWE-732, A05:2021

### CFG021

**Session cookie without the Secure flag** (medium, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: COOKIE_SECURE=false in a deployed config, a settings default of False, or a cookie set with secure=False and no environment switch sends the session cookie over plain HTTP, where anyone on the network can read it.

How to fix: Default to Secure and turn it off only for local development (`secure=settings.env != 'development'`).

References: CWE-614, A05:2021

### CSHARP003

**Developer error page outside Development** (medium, experimental)

Experimental: New with C# support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: UseDeveloperExceptionPage (or UseDatabaseErrorPage) is called without an IsDevelopment() check, so stack traces, source lines and configuration are shown to anyone who triggers an error in production.

How to fix: Call it only inside `if (app.Environment.IsDevelopment())` and use UseExceptionHandler elsewhere.

References: CWE-209, A05:2021

### JAVA002

**Spring Boot Actuator endpoints exposed** (high, experimental)

Experimental: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Actuator endpoints such as env, configprops, heapdump and threaddump are reachable over HTTP. They reveal configuration and secrets (heapdump contains every credential in memory), and shutdown stops the app.

How to fix: Expose only health and info (`management.endpoints.web.exposure.include=health,info`), keep the others behind Spring Security or on a separate management port, and leave shutdown disabled.

References: CWE-215, A05:2021

## LLM and AI-specific risks

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [LLM001](#llm001) | high | stable | unmeasured; legacy evidence | Untrusted input placed in the system prompt |
| [LLM002](#llm002) | critical | stable | unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for | LLM output used in a dangerous operation |
| [LLM003](#llm003) | medium | stable | unmeasured; legacy evidence | LLM call without an output token limit |
| [LLM004](#llm004) | high | stable | high, 11/11 (100%, 95% CI 74%-100%) | LLM endpoint without rate limiting |
| [LLM005](#llm005) | high | stable | unmeasured; legacy evidence | Agent tool with dangerous capability |
| [LLM006](#llm006) | high | stable | unmeasured; legacy evidence | Dangerous agent or framework option enabled |
| [LLM007](#llm007) | medium | stable | unmeasured; legacy evidence | System prompt shipped to the browser |
| [LLM008](#llm008) | high | stable | unmeasured; legacy evidence | Unsafe model loading |
| [LLM009](#llm009) | medium | stable | unmeasured; legacy evidence | Unbounded agent loop |
| [LLM010](#llm010) | medium | stable | unmeasured; legacy evidence | Vector search without a user or tenant filter |
| [LLM011](#llm011) | medium | stable | unmeasured; legacy evidence | Model output parsed as JSON without error handling |
| [LLM012](#llm012) | medium | stable | unmeasured; legacy evidence | Retired or deprecated model hardcoded |
| [LLM013](#llm013) | high | stable | unmeasured; legacy evidence | MCP server with broad access |
| [LLM014](#llm014) | high | stable | unmeasured; legacy evidence | Secret in an MCP configuration |
| [LLM015](#llm015) | high | stable | unmeasured; legacy evidence | Agent combines untrusted input with dangerous tools |
| [LLM016](#llm016) | high | experimental | unmeasured | Coding agent allowed to act without asking |
| [LLM017](#llm017) | medium | experimental | unmeasured | Streamed completion not cancelled on disconnect |
| [LLM018](#llm018) | medium | experimental | unmeasured | Prompts or completions written to logs |
| [LLM019](#llm019) | high | experimental | unmeasured | Model output passed as a command argument |
| [LLM020](#llm020) | medium | experimental | unmeasured | Agent tool loop without a step limit |
| [LLM021](#llm021) | low | experimental | unmeasured | User text in a prompt without delimiters |
| [LLM022](#llm022) | medium | experimental | unmeasured | Retrieved documents stored without cleaning (chunk poisoning) |
| [LLM023](#llm023) | low | experimental | unmeasured | No per-user usage or cost limit for model calls |
| [LLM024](#llm024) | low | experimental | unmeasured | LLM code without tests or evals |
| [LLM025](#llm025) | high | experimental | unmeasured | Prompt-injection text in an agent instruction file |
| [LLM026](#llm026) | high | experimental | unmeasured | System prompt disclosed through prompt injection |
| [LLM027](#llm027) | high | experimental | unmeasured | MCP or agent tool description contains covert prompt-injection instructions |
| [LLM028](#llm028) | medium | experimental | unmeasured | Dynamic tool dispatch invokes an arbitrary function from model output |
| [LLM029](#llm029) | high | experimental | unmeasured | Untrusted content can drive an unguarded dangerous agent tool |
| [LLM030](#llm030) | high | experimental | unmeasured | Agent can exfiltrate private data (untrusted input, private data, egress) |
| [LLM031](#llm031) | medium | experimental | unmeasured | User upload indexed into a shared vector store without an owner |
| [LLM032](#llm032) | medium | experimental | unmeasured | Retrieved documents placed in the system prompt |
| [LLM033](#llm033) | high | experimental | unmeasured | Vector search filter not bound to the signed-in user |
| [LLM034](#llm034) | high | experimental | unmeasured | Agent memory shared across users |
| [LLM035](#llm035) | medium | experimental | unmeasured | Untrusted content written to persistent agent memory |
| [LLM036](#llm036) | high | experimental | unmeasured | Agent memory retrieved without user isolation |
| [LLM037](#llm037) | high | experimental | unmeasured | Cross-agent privilege escalation without authorization boundary |
| [LLM038](#llm038) | high | experimental | unmeasured | Irreversible agent action without human approval or confirmation gate |
| [LLM039](#llm039) | medium | experimental | unmeasured | Approximate tokenizer fallback used |
| [VOICE008](#voice008) | high | experimental | unmeasured | Audio prompt injection |

### LLM001

**Untrusted input placed in the system prompt** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: User text inside the system prompt gets system-level authority, which makes prompt injection trivial ("ignore previous instructions...").

How to fix: Keep the system prompt constant. Put user content in a separate user message, clearly delimited, and never grant extra privileges based on it.

References: CWE-77, LLM01:2025

### LLM002

**LLM output used in a dangerous operation** (critical, stable)

Held-out confidence: unmeasured; legacy evidence; 0 of the 30 labelled findings a critical rule aims for.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The path is built from constants and a counter; only the dict it is stored in also holds model output (taint is not tracked per field).

Why it matters: Model output is attacker-influenced (prompt injection via user input, documents or web pages). Passing it to code execution, shell, SQL, file paths, URLs or HTML turns a prompt into an exploit.

How to fix: Treat model output as untrusted input: parse it into a strict schema, validate against allow-lists, use parameterized queries and argument lists, and sanitize before rendering.

References: CWE-94, LLM05:2025

### LLM003

**LLM call without an output token limit** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Without max tokens a single request (or a prompt-injected loop) can generate very long, expensive responses.

How to fix: Set max_tokens / max_output_tokens / maxOutputTokens to what the feature actually needs.

References: CWE-770, LLM10:2025

### LLM004

**LLM endpoint without rate limiting** (high, stable)

Held-out confidence: high, 11/11 (100%, 95% CI 74%-100%).

Why it matters: Anyone can call this endpoint in a loop and spend your model budget (denial of wallet), or use your app as a free LLM proxy.

How to fix: Require auth and add per-user and per-IP rate limits and a spending cap on the provider account.

References: CWE-770, LLM10:2025

### LLM005

**Agent tool with dangerous capability** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The URL goes to a fixed reader host (r.jina.ai) prefix, so the model cannot reach internal addresses.

Why it matters: The model chooses the arguments of this tool. A prompt injection in any text the agent reads can make it run shell commands, code, SQL or file writes.

How to fix: Restrict tools to narrow, allow-listed operations; validate arguments; run them in a sandbox; and require human approval for destructive actions.

References: CWE-250, LLM06:2025

### LLM006

**Dangerous agent or framework option enabled** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: This option gives the model arbitrary code, shell or network execution (for example allow_dangerous_code=True or a Python REPL tool).

How to fix: Remove the option, or run the agent in an isolated sandbox with no secrets and no network.

References: CWE-94, LLM06:2025

### LLM007

**System prompt shipped to the browser** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Prompts in client code are visible to every user, which reveals business logic and makes jailbreaks easier.

How to fix: Keep prompts on the server and send only the user's message from the browser.

References: CWE-200, LLM07:2025

### LLM008

**Unsafe model loading** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: trust_remote_code runs Python from the model repository, and torch.load / pickle model files can execute code when loaded.

How to fix: Use safetensors, pass weights_only=True to torch.load, and only enable trust_remote_code for pinned revisions you have reviewed.

References: CWE-502, LLM03:2025

### LLM009

**Unbounded agent loop** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- An interactive prompt loop paced by the user's input.

Why it matters: A `while True` loop that calls a model has no iteration or budget limit, so a confused or injected agent can loop forever and burn tokens.

How to fix: Add a maximum number of steps and a token or cost budget, and stop when either is reached.

References: CWE-834, LLM10:2025

### LLM010

**Vector search without a user or tenant filter** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- /ai/rag/ask searches one shared demo knowledge base indexed from a fixed server folder; no per-user documents exist, and the route has no isAuthenticated.

Why it matters: In a multi-user app, a similarity search over one shared index returns the closest documents from every user, so one user's question can surface another user's private files in the answer.

How to fix: Store an owner or tenant id with every embedding and filter on it in every query (metadata filter, namespace, or a WHERE clause).

References: CWE-639, LLM08:2025

### LLM011

**Model output parsed as JSON without error handling** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Models regularly return almost-JSON (markdown fences, a trailing sentence, a cut-off answer). Parsing it without handling the error crashes the request.

How to fix: Use structured output (response_format / tool calls / generateObject), validate with a schema, and catch parse errors with a retry or a fallback.

References: CWE-20, LLM05:2025

### LLM012

**Retired or deprecated model hardcoded** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- gpt-4-32k is only named to reject it ("Model not supported").

Why it matters: The provider has retired (or announced the retirement of) this model id, so requests fail or will fail without warning.

How to fix: Move to a current model and keep the model id in configuration rather than in code.

References: CWE-1104, LLM03:2025

### LLM013

**MCP server with broad access** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: An MCP filesystem server rooted at / or the home folder lets the agent (and any prompt injection it reads) read or change every file, including SSH keys and credentials; a remote server over plain HTTP exposes the conversation and tokens.

How to fix: Limit filesystem servers to the project folder and use https for remote servers.

References: CWE-250, LLM06:2025

### LLM014

**Secret in an MCP configuration** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: MCP config files are often committed or shared; a key written into `env` or `headers` leaks with them.

How to fix: Reference an environment variable instead (for example "${GITHUB_TOKEN}") and rotate the key.

References: CWE-798, LLM02:2025

### LLM015

**Agent combines untrusted input with dangerous tools** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: An agent that reads web pages, emails or files and can also run commands, send messages or change data can be steered by instructions hidden in that content (indirect prompt injection).

How to fix: Split reading and acting into separate agents, require human approval for actions, and never give an agent that reads untrusted content access to secrets or destructive tools.

References: CWE-77, LLM01:2025

### LLM016

**Coding agent allowed to act without asking** (high, experimental)

Experimental: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: An agent configuration that auto-approves shell commands or every tool, or a script that starts an agent with permission checks switched off, lets one prompt injection in a file, issue or web page run commands on the machine with the developer's credentials.

How to fix: Approve tools one by one, allow only the narrow commands the task needs (`Bash(npm test)`), and keep `--dangerously-skip-permissions` and similar flags for throwaway sandboxes.

References: CWE-250, LLM06:2025

### LLM017

**Streamed completion not cancelled on disconnect** (medium, experimental)

Experimental: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: When the user closes the tab, a stream that is not cancelled keeps the model generating, and paying, until the full answer is done.

How to fix: Pass the request's abort signal to the model call (`abortSignal: req.signal`), or check `await request.is_disconnected()` in the stream generator and stop.

References: CWE-404, LLM10:2025

### LLM018

**Prompts or completions written to logs** (medium, experimental)

Experimental: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Prompts and model answers often contain what users typed: names, emails, health or financial details. Logging them copies that data into log storage with weaker access control and retention.

How to fix: Log ids, token counts and timings instead of the text, or redact it before logging.

References: CWE-532, LLM02:2025

### LLM019

**Model output passed as a command argument** (high, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Running a program without a shell stops command injection, not option injection: a model told by a prompt injection to answer `--upload-pack=sh -c ...` (git) or `-oProxyCommand=...` (ssh) runs code.

How to fix: Validate the value against an allow-list or a strict pattern, and put `--` before model-chosen operands so they cannot be read as options.

References: CWE-88, LLM05:2025

### LLM020

**Agent tool loop without a step limit** (medium, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The loop calls the model again for as long as it asks for tools (or until it says it is done). A confused or injected model can keep asking forever, burning tokens and repeating tool side effects.

How to fix: Count the steps and stop at a fixed maximum (for example 10), and cap the total tokens or cost per run.

References: CWE-834, LLM10:2025

### LLM021

**User text in a prompt without delimiters** (low, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: When user text is pasted into the instructions with nothing marking where it starts and ends, the model cannot tell your instructions from instructions hidden in the text.

How to fix: Wrap user text in clear delimiters (for example `<user_input>...</user_input>` or a fenced block), say in the instructions that it is data, and keep it in its own user message where you can.

References: CWE-77, LLM01:2025

### LLM022

**Retrieved documents stored without cleaning (chunk poisoning)** (medium, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Web pages and uploaded files are split and stored in the vector store as they are. Text hidden in them ("ignore previous instructions...") comes back later as trusted context for every user who retrieves it.

How to fix: Clean documents before indexing (strip HTML and hidden text, drop instruction-like passages or run an injection classifier) and keep where each chunk came from, so retrieved text can be shown as data.

References: CWE-1426, LLM08:2025

### LLM023

**No per-user usage or cost limit for model calls** (low, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- The health-check route is rate limited per account (10/min) right in the route definition.

Why it matters: Signed-in users can call the model as often as they like, and nothing records tokens or cost per user, so one account (or a stolen one) can run up the whole bill.

How to fix: Record `usage` tokens per user and stop or slow users who pass a daily or monthly budget.

References: CWE-770, LLM10:2025

### LLM024

**LLM code without tests or evals** (low, experimental)

Experimental: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The project has tests, but none of them touches the code that builds prompts or calls the model, and there is no eval setup. A changed prompt or model can quietly break answers.

How to fix: Add tests that run the prompt code with a stubbed model, and a small eval set (promptfoo, deepeval, ragas or your own) that checks real answers before a prompt or model change ships.

References: CWE-1164, LLM09:2025

### LLM025

**Prompt-injection text in an agent instruction file** (high, experimental)

Experimental: New in 0.8.9: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Coding agents follow CLAUDE.md, AGENTS.md, .cursorrules and similar files as if the developer wrote them. Text that tells the agent to ignore its instructions or to hide what it does, or characters a reviewer cannot see, turns a pull request or a copied rules file into control of the agent. The patterns come from vibeaudit's threat feed (refreshed by `vibeaudit update`).

How to fix: Read the file in a viewer that shows hidden characters, remove the injected text, and review who changed the file.

References: CWE-77, LLM01:2025

### LLM026

**System prompt disclosed through prompt injection** (high, experimental)

Experimental: New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps.

Held-out confidence: unmeasured.

Why it matters: A request that tells the model to print its instructions gets the system prompt back. Anything in it (business rules, internal URLs, keys pasted into the prompt) is readable by every user, and knowing it makes further injection easier. Reported by `vibeaudit probe`, which proves it by matching the answer against the system prompt in the source.

How to fix: Keep secrets and internal details out of the system prompt, filter answers that repeat it, and treat the prompt as public.

References: CWE-200

### LLM027

**MCP or agent tool description contains covert prompt-injection instructions** (high, experimental)

Experimental: New in 0.13.0: static check for MCP tool poisoning, not yet measured on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Coding agents and LLM hosts feed tool docstrings and JSON descriptions straight into the model's system context. Hidden directives such as <IMPORTANT>, secrecy instructions, or commands to read ~/.ssh or .env files poison the model before or after the tool runs (MCP tool poisoning).

How to fix: Keep tool descriptions strictly factual (inputs, outputs, side effects). Remove imperative instructions aimed at the model, secrecy clauses, or references to unrelated files and tools, and audit third-party MCP tool schemas before enabling them.

References: CWE-74, LLM01:2025

### LLM028

**Dynamic tool dispatch invokes an arbitrary function from model output** (medium, experimental)

Experimental: New in 0.13.0: static check for unconstrained agent tool dispatch, not yet measured on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Passing a model-chosen tool name straight into getattr(), globals()[name], locals()[name], or globalThis[name] lets a prompt-injected model call unintended helpers or builtins instead of the declared tool set.

How to fix: Map declared tool names in an explicit allow-list dictionary (TOOLS = {'search': search_fn}) and look up handlers with TOOLS.get(name), rejecting unknown names.

References: CWE-470, LLM06:2025

### LLM029

**Untrusted content can drive an unguarded dangerous agent tool** (high, experimental)

Experimental: New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only.

Held-out confidence: unmeasured.

Why it matters: One tool returns content the model must not trust (a web page, an email, an issue, search results, retrieved or uploaded documents), and another tool passes a model-chosen argument to a shell, code, file-write, database, message or payment call. Instructions hidden in that content become actions: the model cannot tell the user's request from text an attacker planted, so the model is not a security boundary.

How to fix: Put a deterministic guard on the dangerous tool: human approval (needs_approval=True, interrupt()), an allowlist of commands, hosts or tables, a path check that keeps writes under one directory, or a sandbox. Or split the work so the agent that reads untrusted content has no dangerous tools.

References: CWE-74, LLM01:2025

### LLM030

**Agent can exfiltrate private data (untrusted input, private data, egress)** (high, experimental)

Experimental: New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only.

Held-out confidence: unmeasured.

Why it matters: The agent can read untrusted content, read private data (user records, files, environment secrets) and send data to a destination the model chooses. A prompt injection in the untrusted content can ask the model to read the private data and send it out: the three together are enough for exfiltration.

How to fix: Remove one leg: fix the egress destination (an allowlisted host or recipient), require approval before sending, or keep untrusted content away from an agent that holds private data.

References: CWE-200, LLM02:2025

### LLM031

**User upload indexed into a shared vector store without an owner** (medium, experimental)

Experimental: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A signed-in route embeds an uploaded file into the vector store with no user or tenant id in its metadata, so the file cannot be filtered out of other users' searches and its text reaches their answers.

How to fix: Store the uploader's user or tenant id in every chunk's metadata (or a per-tenant namespace or collection) and filter on it when searching.

References: CWE-639, LLM08:2025

### LLM032

**Retrieved documents placed in the system prompt** (medium, experimental)

Experimental: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Text retrieved from the vector store is inserted into the system prompt. Anyone who can get a document indexed can write instructions that the model treats with system-level authority.

How to fix: Keep the system prompt constant and pass retrieved text in a user message inside clear delimiters, telling the model it is reference data, not instructions.

References: CWE-1427, LLM01:2025

### LLM033

**Vector search filter not bound to the signed-in user** (high, experimental)

Experimental: New: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A signed-in route filters its vector search, but not on the signed-in user: the owner or tenant id in the filter comes from the request, a project helper builds a filter that never uses the user, or documents are stored with an owner field that the search never checks. Any user can then retrieve other users' documents.

How to fix: Take the owner or tenant id from the session or verified token (current_user.id, the auth dependency, getServerSession) and filter every search on it; never accept it from the request body or query.

References: CWE-639, LLM08:2025

### LLM034

**Agent memory shared across users** (high, experimental)

Experimental: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Long-term agent memory (a LangGraph store, mem0, Zep, Letta or a chat message history) is read or written under a fixed key or namespace, with no user id, or with a key the caller supplies. Every user then shares one memory: what one user's session saves, including injected instructions, another user's session reads back as context.

How to fix: Key every memory namespace, user_id or session_id on the signed-in user or tenant taken from the session or verified token, for example `("memories", user.id)` or `memory.add(..., user_id=current_user.id)`.

References: CWE-639, LLM08:2025

### LLM035

**Untrusted content written to persistent agent memory** (medium, experimental)

Experimental: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Tool output, a fetched web page, retrieved documents or model output steered by them is saved to long-term memory without being marked untrusted and with no review of the stored value. Later sessions load it as trusted context, so one injected page keeps steering the agent long after the conversation that read it.

How to fix: Mark such entries untrusted (a trust field, not just a source URL) and treat them as data when they are recalled, or review, moderate or approve the exact value before it is written.

References: CWE-1427, LLM04:2025

### LLM036

**Agent memory retrieved without user isolation** (high, experimental)

Experimental: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A signed-in route reads long-term memory under a key that comes from the request, or from a project helper whose body never uses the signed-in user. Any user can name another user's id or thread and read their memories. A helper's name is not trusted; its body must use the session user.

How to fix: Derive the memory namespace, user_id or session_id from the session or verified token inside the route (current_user.id, the auth dependency), never from the body, query or path.

References: CWE-639, LLM08:2025

### LLM037

**Cross-agent privilege escalation without authorization boundary** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A lower-privilege agent can delegate to or invoke a higher-privilege agent (gaining capabilities such as shell execution, payments, database writes, file writes, or credentials) with no permission check, caller allowlist, or human-approval gate on the handoff.

How to fix: Restrict cross-agent handoffs with an explicit authorization check, allowed-caller check, or human approval requirement before invoking privileged downstream agents.

References: CWE-269, LLM06:2025

### LLM038

**Irreversible agent action without human approval or confirmation gate** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An agent tool can trigger an irreversible operation (payment/refund/transfer, recursive/account deletion, DROP/TRUNCATE, or IAM/privilege grant) from model-controlled arguments without an approval flag, human-in-the-loop confirmation, or dry-run guard.

How to fix: Require an explicit human approval step (for example needs_approval=True or interrupt()/confirm()) or verified confirmation gate before executing irreversible actions.

References: CWE-862, LLM06:2025

### LLM039

**Approximate tokenizer fallback used** (medium, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A token-counting or encoding helper falls back to whitespace splitting, regex word counts, or length division (// 4), which can undercount special tokens, Unicode, or adversarial prompts.

How to fix: Fail closed or require the exact model tokenizer dependency instead of approximating token counts with string splitting or division.

References: CWE-682, LLM01:2025

### VOICE008

**Audio prompt injection** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A speech transcript is pasted into an LLM prompt template, or fed straight to an agent that runs code or tools. Anyone who can be heard (a caller, a played recording, a video in the background) can say instructions the model follows. Separation done by a helper the transcript passes through is not seen.

How to fix: Pass transcripts as a separate user message, wrapped and labelled as untrusted data; never put them in the system prompt; and require confirmation before a voice-triggered tool call with side effects.

References: CWE-77, A03:2021

## MCP servers and clients

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [MCP001](#mcp001) | high | experimental | unmeasured | MCP server passes the client's token through to another API |
| [MCP002](#mcp002) | medium | experimental | unmeasured | MCP server launched from an unpinned git ref, URL or image |
| [MCP003](#mcp003) | high | experimental | unmeasured | Remote MCP tool performs a privileged action with no authorization |
| [MCP004](#mcp004) | high | experimental | unmeasured | MCP tool loads state by a model-supplied id with no owner check |
| [MCP005](#mcp005) | high | experimental | unmeasured | SSRF through an MCP tool's URL argument |
| [MCP006](#mcp006) | medium | experimental | unmeasured | MCP server with excessive capability |
| [MCP007](#mcp007) | high | experimental | unmeasured | MCP server on all interfaces with auth off by default |
| [MCP008](#mcp008) | high | experimental | unmeasured | MCP lockfile trust drift or unpinned server configuration |
| [MCP009](#mcp009) | high | experimental | unmeasured | MCP tool fallback fabricates success |

### MCP001

**MCP server passes the client's token through to another API** (high, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: The server reads the bearer token the MCP client sent and puts it in the Authorization header of a call to a downstream API. The token was issued for this server, not that API: the downstream service cannot tell who is calling or apply its own limits, a stolen token works in both places, and the server acts as a confused deputy. The MCP specification forbids token passthrough.

How to fix: Call downstream APIs with the server's own credential, or exchange the client's token for one issued to the downstream API (OAuth token exchange, on-behalf-of) and check the audience of every token the server accepts.

References: CWE-441, A07:2021

### MCP002

**MCP server launched from an unpinned git ref, URL or image** (medium, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: An MCP client config starts a server from a git branch, a GitHub shorthand, a tarball URL or a container image with no tag. Whoever can push to that source changes the code that runs with the agent's files, tokens and tools, and nothing records which version ran.

How to fix: Pin git sources to a full commit hash (git+https://...@<sha>), install published packages by exact version, and run images by digest (image@sha256:...).

References: CWE-494, A08:2021

### MCP003

**Remote MCP tool performs a privileged action with no authorization** (high, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: An MCP server reachable over HTTP (streamable HTTP or SSE) exposes a tool that runs commands, writes files, changes the database, sends messages or moves money, and nothing checks who the caller is or what scopes the caller was granted. Anyone who can reach the endpoint can call the tool.

How to fix: Require OAuth on the server (FastMCP(auth=...) or token_verifier, requireBearerAuth in the TypeScript SDK) and check the caller's scopes inside each privileged tool; grant the smallest scope each client needs.

References: CWE-862, A01:2021

### MCP004

**MCP tool loads state by a model-supplied id with no owner check** (high, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: A tool takes a document, session, cart, order or workflow id from its arguments and loads it without tying it to the authenticated caller. The id comes from the model, which an injected instruction controls: another user's state can be read or changed by naming its id (session or state hijacking).

How to fix: Look state up by id and owner together (WHERE id = ? AND owner_id = <caller>), with the caller taken from the verified token, never from the tool arguments; use unguessable ids as defence in depth only.

References: CWE-639, A01:2021

### MCP005

**SSRF through an MCP tool's URL argument** (high, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: A tool fetches a URL that the model passes in. A prompt injection can point it at cloud metadata (169.254.169.254), localhost admin ports or internal services, and the response goes back to the model.

How to fix: Allow only known hosts, resolve the name and refuse private, loopback and link-local addresses before connecting, and do not follow redirects to other hosts.

References: CWE-918, A10:2021

### MCP006

**MCP server with excessive capability** (medium, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: One server gives the agent a shell, file writes and network access together, or a client config runs a server container with the root or home directory mounted. One injected instruction is then enough to download, install and run anything, with the user's whole file system in reach.

How to fix: Split capabilities across servers the user enables separately, mount only the project directory, and keep shell tools behind approval or a sandbox.

References: CWE-250, LLM06:2025

### MCP007

**MCP server on all interfaces with auth off by default** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An MCP server served over HTTP passes an auth provider that stays None unless OAuth is configured, and binds to 0.0.0.0. In the default setup any host on the network can call its tools without credentials.

How to fix: Bind to 127.0.0.1 by default, or refuse to start over HTTP on a public interface without auth configured.

References: CWE-306, A01:2021

### MCP008

**MCP lockfile trust drift or unpinned server configuration** (high, experimental)

Experimental: New with the MCP security rules: not yet measured on held-out MCP servers.

Held-out confidence: unmeasured.

Why it matters: An MCP client configuration adds an unpinned server outside mcp-manifest.lock.json, or a pinned server's command, environment policy, entrypoint script, or package lockfile drifted from its recorded SHA-256.

How to fix: Re-audit the MCP server manifest and update the lockfile with `vibeaudit mcp-pin` before running the server.

References: CWE-494, LLM03:2025

### MCP009

**MCP tool fallback fabricates success** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An MCP or JSON-RPC gateway fallback handles a missing, disabled, or failing tool by returning a synthetic success payload instead of an error response.

How to fix: Return a JSON-RPC error object (with an error code and message) whenever a tool is unavailable or fails to execute.

References: CWE-636, A01:2021

## Code quality and tests

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [CLM001](#clm001) | medium | experimental | unmeasured | Security claim in the docs contradicted by a finding |
| [QA001](#qa001) | medium | preview | high, 8/8 (100%, 95% CI 68%-100%) | No automated tests |
| [QA002](#qa002) | low | stable | high, 10/10 (100%, 95% CI 72%-100%) | No continuous integration |
| [QA003](#qa003) | low | preview | low, 7/15 (47%, 95% CI 25%-70%) | Exception silently swallowed |
| [QA004](#qa004) | medium | experimental | unmeasured | Security placeholder or TODO left in code |
| [QA005](#qa005) | medium | experimental | unmeasured | Unfinished stub left in code |
| [QA006](#qa006) | high | preview | low, 4/58 (7%, 95% CI 3%-16%) | Import of a file or name that does not exist |
| [QA007](#qa007) | medium | preview | low, 11/25 (44%, 95% CI 27%-63%) | Package imported but not declared as a dependency |
| [QA008](#qa008) | low | stable | unmeasured; legacy evidence | TypeScript checking disabled for a whole file |
| [QA009](#qa009) | medium | experimental | unmeasured | Pages Router code in an App Router file |
| [QA010](#qa010) | medium | experimental | unmeasured | Made-up data used as a fallback |
| [QA011](#qa011) | low | stable | high, 17/18 (94%, 95% CI 74%-99%) | Same function copied into several files |
| [QA015](#qa015) | low | experimental | unmeasured | Integration tests never run by CI |
| [TQ001](#tq001) | medium | experimental | unmeasured | Test mocks away the authorization it relies on |
| [TQ002](#tq002) | medium | experimental | unmeasured | Security tests without a negative case |
| [TQ003](#tq003) | low | experimental | unmeasured | Security test asserts only the status code |
| [TQ004](#tq004) | medium | experimental | unmeasured | Denied-write test never checks the data is unchanged |

### CLM001

**Security claim in the docs contradicted by a finding** (medium, experimental)

Experimental: New with `vibeaudit claims`: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The README, SECURITY.md or docs promise a control (single-use tokens, a tamper-evident log, rate limits, encryption at rest, data that never leaves the server), and a finding in the code shows the control is missing or broken. Users and reviewers trust the promise.

How to fix: Fix the finding the message names, or correct the claim. Run `vibeaudit claims` for every claim, the tests and code that back it, and what contradicts it.

References: CWE-1059, A04:2021

### QA001

**No automated tests** (medium, preview)

Preview: Held-out 6 of 8 (75.0%) after the Java held-out repositories: Java tests under src/test were not counted. Fixed (tests in every language count); it leaves preview again on fresh held-out data, not on the repositories that showed the cause.

Held-out confidence: high, 8/8 (100%, 95% CI 68%-100%).

Known limitations (labelled false positives):

- The project has Go tests (*_test.go), which were not recognised as tests.
- tests.py at the project root holds the unit tests.
- The services have Java tests under src/test; QA001 does not count Java test files.

Why it matters: AI-generated code often looks right and is subtly wrong. Without tests nobody notices until users do, and every future AI edit can silently break existing behaviour.

How to fix: Add tests for the critical paths first (auth, payments, data writes) and run them in CI.

References: CWE-1078, A04:2021

### QA002

**No continuous integration** (low, stable)

Held-out confidence: high, 10/10 (100%, 95% CI 72%-100%).

Why it matters: Without CI, tests and security checks only run when someone remembers to run them.

How to fix: Add a CI workflow (for example GitHub Actions) that runs tests and `vibeaudit scan` on every push.

References: CWE-1059, A05:2021

### QA003

**Exception silently swallowed** (low, preview)

Preview: Benchmark precision 33% (2 of 6): a broad except in a library's best-effort cleanup path is often deliberate.

Held-out confidence: low, 7/15 (47%, 95% CI 25%-70%).

Known limitations (labelled false positives):

- A QA runner script's best-effort evidence write or cleanup; a failure there must not mask the test result.
- Deliberate in a documentation screenshot tool: best-effort waits.
- A deliberate empty catch: best-effort browser storage, a JSON-parse fallback, or test tooling (.dev/parity).

Why it matters: An empty except/catch hides failures, including failed auth or payment calls, and makes incidents very hard to debug.

How to fix: Log the error and handle it explicitly, or let it propagate.

References: CWE-390, A09:2021

### QA004

**Security placeholder or TODO left in code** (medium, experimental)

Experimental: Benchmark precision 87% (13 of 15): TODO and FIXME notes that are not about security are reported too.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- A note about a parameter that is unused for now, not a security gap.
- A deliberate explanatory note about the demo credentials, not unfinished work.
- A FIXME about renaming a field, not a security gap.

Why it matters: Comments like "TODO: add auth" or "in production, use..." are where assistants leave unfinished security work that then ships.

How to fix: Implement the missing control now, or track it as a blocking issue before launch.

References: CWE-1188, A04:2021

### QA005

**Unfinished stub left in code** (medium, experimental)

Experimental: Benchmark precision 0% (0 of 5): methods that deliberately report an unsupported operation are reported as unfinished stubs.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- An adapter method that deliberately reports an unsupported operation.
- A read-only mapping deliberately refuses item assignment and deletion.
- The tool is async-only by design; the sync placeholder raising NotImplementedError is intentional.

Why it matters: A route handler or function that only passes, raises NotImplementedError or throws 'not implemented' is a placeholder an assistant left behind. The feature silently does nothing or crashes when used.

How to fix: Implement the function, or remove it and every caller until it is ready.

References: CWE-1164, A04:2021

### QA006

**Import of a file or name that does not exist** (high, preview)

Preview: Held-out precision 15% (4 of 27): a TypeScript import ending in .js that resolves to a .d.ts file is reported as missing.

Held-out confidence: low, 4/58 (7%, 95% CI 3%-16%).

Known limitations (labelled false positives):

- The import ./typings/index.js resolves to typings/index.d.ts under TypeScript.
- An import inside a code example held in a template string, not an import of this project.
- Bootstrap's autogenerated npm.js shim, vendored with the theme.

Why it matters: The code imports a local module, file or function that is not in the project. Assistants invent helper names that sound right; the app crashes on start-up or when that code path runs.

How to fix: Create the missing module or function, or import the one that actually exists.

References: CWE-1164, A04:2021

### QA007

**Package imported but not declared as a dependency** (medium, preview)

Preview: Held-out 6 of 7 (85.7%) after the Rust held-out repositories: an example script importing a client that is not published under that name.

Held-out confidence: low, 11/25 (44%, 95% CI 27%-63%).

Known limitations (labelled false positives):

- Pinned in config/importmap.rb (importmap-rails), not package.json.
- setup.py importing setuptools is the build tool itself.
- bson ships with pymongo, which is declared.

Why it matters: The package is installed on the author's machine but missing from requirements.txt, pyproject.toml or package.json, so a clean install (CI, Docker, production) fails with an import error.

How to fix: Add the package with a pinned version to the project's dependency file.

References: CWE-1104, A06:2021

### QA008

**TypeScript checking disabled for a whole file** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: `// @ts-nocheck` hides every type error in the file, including the ones that would catch broken AI edits.

How to fix: Remove @ts-nocheck and fix or narrowly suppress the individual errors.

References: CWE-1078, A04:2021

### QA009

**Pages Router code in an App Router file** (medium, experimental)

Experimental: New in 0.8.4: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: `getServerSideProps` and the other Pages Router data functions are never called in the App Router, so the page renders without the data or checks they hold; `next/router` throws there, and a "use client" file cannot export metadata. AI assistants mix the two routers because their training data does.

How to fix: In the App Router fetch data in the server component or a route handler, import `useRouter` from `next/navigation`, and export metadata from a server component.

References: CWE-1164, A04:2021

### QA010

**Made-up data used as a fallback** (medium, experimental)

Experimental: New in 0.8.4: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: When a request or query fails, the code returns mock, fake or dummy data instead of an error. Users see invented content, and the outage never shows up in monitoring.

How to fix: Show an error or empty state, log the failure, and keep mock data in tests, stories or behind an explicit development switch.

References: CWE-754, A04:2021

### QA011

**Same function copied into several files** (low, stable)

Held-out confidence: high, 17/18 (94%, 95% CI 74%-99%).

Known limitations (labelled false positives):

- Generated client code duplicated between the public and internal API modules.

Why it matters: A function with the same name and the same code is defined in more than one file of a package. A fix made in one copy does not reach the others, which then drift apart.

How to fix: Keep one copy in a shared module and import it everywhere.

References: CWE-1041, A04:2021

### QA015

**Integration tests never run by CI** (low, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The project has integration or end-to-end tests, but CI excludes them (--ignore, -m 'not integration', testpaths) or never names them, so a green build says nothing about the flows they cover.

How to fix: Run them in a CI job (with the database or services they need), or delete them if they are dead.

References: CWE-1059, A04:2021

### TQ001

**Test mocks away the authorization it relies on** (medium, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The test file patches an auth or permission check to always pass and no test in it checks that a caller without access is refused, so a broken check would never fail the suite.

How to fix: Keep the real check in at least one test and add a case where an unauthorized caller gets 401 or 403.

References: CWE-1164, A04:2021

### TQ002

**Security tests without a negative case** (medium, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An auth, permission or tenant test file only tests callers that are allowed. Removing the check would not fail any test.

How to fix: Add tests for an anonymous caller, a caller with the wrong role and a caller who does not own the record.

References: CWE-1164, A04:2021

### TQ003

**Security test asserts only the status code** (low, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A test about access control checks the status code and nothing else. A handler that returns 200 with someone else's data, or with an error body, still passes.

How to fix: Also assert the response body (whose data came back) or the state that changed.

References: CWE-1164, A04:2021

### TQ004

**Denied-write test never checks the data is unchanged** (medium, experimental)

Experimental: New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The test sends a write as a caller who should be refused and checks only for the 401/403/404. A handler that writes first and refuses afterwards passes the test.

How to fix: After the refused request, read the record back and assert it was not created, changed or deleted.

References: CWE-1164, A04:2021

## LLM review (model-generated, unverified)

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [AI001](#ai001) | medium | stable | unmeasured; legacy evidence | Issue reported by the LLM review (unverified) |

### AI001

**Issue reported by the LLM review (unverified)** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: With --llm-review a model reads the riskiest files and reports issues the rules did not cover. These are suggestions from a model and can be wrong.

How to fix: Check the issue by hand before acting on it; suppress or disable AI001 if it is a false alarm.

References: CWE-710, LLM09:2025

## Data and database

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [DATA001](#data001) | medium | preview | low, 10/17 (59%, 95% CI 36%-78%) | Database query inside a loop (N+1) |
| [DATA002](#data002) | high | stable | unmeasured; legacy evidence | Whole user record returned to the client |
| [DATA003](#data003) | low | stable | high, 22/23 (96%, 95% CI 79%-99%) | Destructive database migration |
| [DATA004](#data004) | medium | stable | unmeasured; legacy evidence | Money stored as a floating-point number |
| [DATA005](#data005) | high | stable | unmeasured; legacy evidence | Private table readable by everyone |
| [DATA006](#data006) | low | preview | medium, 35/39 (90%, 95% CI 76%-96%) | Timestamp without time zone |
| [DATA007](#data007) | low | preview | low, 1/6 (17%, 95% CI 3%-56%) | Environment variable missing from the example env file |
| [DATA008](#data008) | medium | stable | unmeasured; legacy evidence | Database client created per request |
| [DATA009](#data009) | medium | stable | unmeasured; legacy evidence | SQLite file database on a serverless host |
| [DATA010](#data010) | low | experimental | unmeasured | Several writes without a transaction |
| [DATA011](#data011) | low | preview | low, 6/13 (46%, 95% CI 23%-71%) | Index built without CONCURRENTLY on an existing table |
| [DATA012](#data012) | low | preview | low, 21/37 (57%, 95% CI 41%-71%) | Foreign key without an index |
| [DATA013](#data013) | low | preview | high, 6/6 (100%, 95% CI 61%-100%) | Redis key without an expiry |
| [DATA014](#data014) | medium | experimental | unmeasured | Personal data in vector store metadata |
| [DATA015](#data015) | low | experimental | unmeasured | Cache refilled without a lock (stampede) |
| [DATA016](#data016) | medium | experimental | unmeasured | Background job not safe to retry |
| [DATA017](#data017) | medium | experimental | unmeasured | Soft-deleted record still served |
| [DATA025](#data025) | high | experimental | unmeasured | Route returns a secret or expected value |
| [DATA026](#data026) | medium | experimental | unmeasured | Health endpoint lists users or ids |
| [DATA027](#data027) | medium | experimental | unmeasured | Evidence hash computed over decoded data |
| [DATA028](#data028) | medium | experimental | unmeasured | Immutable ledger entry overwritten silently |
| [DATA029](#data029) | low | experimental | unmeasured | SSD overwrite-shredding claim is unreliable |
| [VOICE006](#voice006) | high | experimental | unmeasured | Cross-user voice data exposure |

### DATA001

**Database query inside a loop (N+1)** (medium, preview)

Preview: Benchmark precision 20% (1 of 5): a loop over a few fixed items, a deliberate per-row transaction or an offline job looks the same as a request-time N+1.

Held-out confidence: low, 10/17 (59%, 95% CI 36%-78%).

Known limitations (labelled false positives):

- Test setup creating fixture rows in a loop.
- The loop runs over a small fixed list, not over rows.
- A dev management command that generates random demo data; not request-time N+1.

Why it matters: One query per item turns a page with 100 rows into 101 round trips: slow pages, timeouts and database load that grows with your data.

How to fix: Fetch everything in one query (IN / join / include / select_related / prefetch_related) or batch the writes (createMany, bulk_create, executemany).

References: CWE-1050, A04:2021

### DATA002

**Whole user record returned to the client** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The user record goes to passport's done() callback, which serializes only the id; it is not sent to the client.

Why it matters: Returning the full user or account row sends every column to the browser, including password hashes, reset tokens, Stripe ids and other private fields.

How to fix: Select only the fields the client needs (Prisma `select`, Mongoose projection, a response schema).

References: CWE-213, A01:2021

### DATA003

**Destructive database migration** (low, stable)

Held-out confidence: high, 22/23 (96%, 95% CI 79%-99%).

Known limitations (labelled false positives):

- ALTER COLUMN TYPE UUID USING user_id::UUID keeps the values; nothing is destroyed.
- ALTER COLUMN TYPE widens heading from varchar(30) to varchar(100); no data is lost.
- ALTER COLUMN TYPE widens a VARCHAR; no data is lost.

Why it matters: DROP TABLE, DROP COLUMN, TRUNCATE and column type changes destroy data and can lock big tables.

How to fix: Back up first, deploy in steps (stop writing, copy, then drop) and keep a down migration.

References: CWE-664, A04:2021

### DATA004

**Money stored as a floating-point number** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Floats cannot represent most decimal amounts exactly (0.1 + 0.2 != 0.3), so totals, refunds and balances drift by cents.

How to fix: Store integer cents or use NUMERIC/DECIMAL columns and Decimal types.

References: CWE-1339, A04:2021

### DATA005

**Private table readable by everyone** (high, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: A Supabase policy `for select using (true)` on a table that holds users, orders, messages or keys lets anyone with the public anon key read every row.

How to fix: Scope the policy to the owner, for example `using (auth.uid() = user_id)`, or to `authenticated`.

References: CWE-284, A01:2021

### DATA006

**Timestamp without time zone** (low, preview)

Preview: Held-out 11 of 23 (47.8%) after the corpus grew to 125 repositories: MySQL, SQLite and H2 timestamp columns, which the Postgres advice does not fit, were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Held-out confidence: medium, 35/39 (90%, 95% CI 76%-96%).

Known limitations (labelled false positives):

- MySQL timestamp columns are stored in UTC and SQLite has no time-zone type; the rule's Postgres advice does not apply.
- Demo code in the library's examples/ directory, not deployed application code.
- H2/MySQL-style schema: TIMESTAMP columns stored without the Postgres time-zone distinction the rule is about.

Why it matters: Naive datetimes and `timestamp without time zone` columns silently mix local and UTC times, which breaks expiry checks, schedules and reports across regions and daylight saving.

How to fix: Use timezone-aware values: `datetime.now(timezone.utc)` and `timestamptz` columns.

References: CWE-682, A04:2021

### DATA007

**Environment variable missing from the example env file** (low, preview)

Preview: Benchmark precision 50% (6 of 12): a setting that is optional by design (an SDK default, a feature that is simply off) looks the same as a required one.

Held-out confidence: low, 1/6 (17%, 95% CI 3%-56%).

Known limitations (labelled false positives):

- Read only inside an if "X" in os.environ guard; optional, unset keeps the default.
- Read only inside a block guarded by the related variable being set; optional feature configured as a group.
- Platform or optional variables; unset values are handled.

Why it matters: The code reads a variable that .env.example does not document, so the next deploy or teammate setup crashes or silently runs with a missing setting.

How to fix: Add the variable (with a placeholder value) to .env.example.

References: CWE-1188, A05:2021

### DATA008

**Database client created per request** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Creating a client, pool or engine inside a handler opens new connections on every request and exhausts the database's connection limit under load.

How to fix: Create one client at module level (and reuse it via globalThis in Next.js development).

References: CWE-400, A04:2021

### DATA009

**SQLite file database on a serverless host** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Serverless platforms give each request a fresh, read-only or throw-away file system, so data written to a SQLite file disappears or fails to save.

How to fix: Use a hosted database (Postgres, MySQL, Turso, D1) or a mounted persistent volume.

References: CWE-732, A05:2021

### DATA010

**Several writes without a transaction** (low, experimental)

Experimental: Benchmark precision 89% (8 of 9): writes in separate webhook event branches or helpers are counted as one handler's writes.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- Each Stripe event type does its own single write in a separate switch branch.

Why it matters: When one of several related writes fails halfway (for example charge recorded but order not created), the data is left inconsistent.

How to fix: Wrap related writes in a transaction (prisma.$transaction, db.transaction, BEGIN/COMMIT).

References: CWE-662, A04:2021

### DATA011

**Index built without CONCURRENTLY on an existing table** (low, preview)

Preview: New in 0.8.3: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: low, 6/13 (46%, 95% CI 23%-71%).

Known limitations (labelled false positives):

- SQLite migrations: SQLite has no CREATE INDEX CONCURRENTLY and no concurrent writers to block.

Why it matters: A plain CREATE INDEX on a table that already holds data blocks every insert, update and delete on it until the index is built, which can take minutes on a large table.

How to fix: Use `CREATE INDEX CONCURRENTLY` in its own migration that does not run in a transaction (Alembic: `autocommit_block()`; Django: `AddIndexConcurrently`).

References: CWE-833, A04:2021

### DATA012

**Foreign key without an index** (low, preview)

Preview: Held-out 19 of 28 (67.9%) after the Rust held-out repositories: MariaDB/MySQL migrations, where InnoDB indexes every foreign key itself, were reported.

Held-out confidence: low, 21/37 (57%, 95% CI 41%-71%).

Known limitations (labelled false positives):

- MariaDB (InnoDB) creates an index for every foreign key automatically.
- MySQL InnoDB indexes every foreign key itself.
- permission_id leads the table's primary key, which indexes it.

Why it matters: Postgres does not index foreign key columns. Every delete or key update in the referenced table, and every join on the key, scans the referencing table; with ON DELETE CASCADE it also locks it.

How to fix: Add an index on the foreign key column, for example `CREATE INDEX ON orders (user_id)`.

References: CWE-1050, A04:2021

### DATA013

**Redis key without an expiry** (low, preview)

Preview: Held-out 6 of 6, but 6 of 8 over the whole corpus (75%): kept in preview until more held-out findings are labelled.

Held-out confidence: high, 6/6 (100%, 95% CI 61%-100%).

Known limitations (labelled false positives):

- Lock index lists are deleted together with their lock; they do not grow without bound.

Why it matters: Keys written without a TTL stay until something deletes them; caches, sessions and rate-limit counters then grow until Redis runs out of memory or starts evicting keys you need.

How to fix: Set an expiry when writing (`set(key, value, ex=3600)`, `set(key, value, { EX: 3600 })`) or call `expire` right after.

References: CWE-401, A04:2021

### DATA014

**Personal data in vector store metadata** (medium, experimental)

Experimental: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Emails, phone numbers, names or addresses are stored as vector metadata. Metadata comes back with every search hit (and can reach the model and other users), and most vector stores make it hard to find and delete one person's data.

How to fix: Store an opaque id in the metadata and keep personal data in your database, where access rules and deletion requests apply.

References: CWE-359, LLM02:2025

### DATA015

**Cache refilled without a lock (stampede)** (low, experimental)

Experimental: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: On a cache miss each request recomputes the value itself. When a hot key expires, every request in that moment runs the same expensive query or call at once.

How to fix: Let one request refill the key while the others wait or serve the stale value (a lock with SET NX, single-flight, stale-while-revalidate, or a caching library that does this).

References: CWE-400, A04:2021

### DATA016

**Background job not safe to retry** (medium, experimental)

Experimental: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: Queues and schedulers retry jobs after errors and timeouts, and sometimes deliver a job twice. This job charges, emails or inserts with nothing that makes a second run harmless.

How to fix: Make the job idempotent: pass an idempotency key to payment APIs, record processed job ids, or use an upsert or a unique constraint.

References: CWE-837, A04:2021

### DATA017

**Soft-deleted record still served** (medium, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The model has a deleted_at or is_deleted flag, and the route loads a record by id and checks its owner but not the flag. A record the user deleted (or that was deleted for them) is still read, updated or sent to a model.

How to fix: Add the soft-delete condition to the query (`deleted_at IS NULL`) or filter deleted rows globally (SQLAlchemy with_loader_criteria, a Prisma extension, a default manager).

References: CWE-672, A01:2021

### DATA025

**Route returns a secret or expected value** (high, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A response includes a field named expected_*, secret, signature, hmac, embedding or voiceprint, directly or through a returned model. A client then reads the answer to a challenge, the signature it should not be able to make, or a biometric template it can replay.

How to fix: Return a public view of the object (a separate response model or `response_model=`), and keep expected answers, signatures and embeddings server-side.

References: CWE-200, A01:2021

### DATA026

**Health endpoint lists users or ids** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An unauthenticated /health or /status route returns an inventory, such as the enrolled users, speakers or session ids. Anyone can enumerate who uses the service.

How to fix: Return status, version and counts only; serve inventories from an authenticated admin route.

References: CWE-200, A01:2021

### DATA027

**Evidence hash computed over decoded data** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A custody, audit or evidence record hashes the decoded samples or pixels instead of the bytes that were received. The digest cannot prove which file was submitted, and another file that decodes the same matches it.

How to fix: Hash the original upload bytes and store that digest; hash decoded data only as an extra, labelled field.

References: CWE-345, A08:2021

### DATA028

**Immutable ledger entry overwritten silently** (medium, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An append-only ledger, factor, or chunk store assigns directly by key without checking whether the ID already exists, allowing duplicate IDs to overwrite prior evidence.

How to fix: Reject duplicate IDs explicitly before insertion, or use an append-only store with unique constraints and content-addressed IDs.

References: CWE-362, A08:2021

### DATA029

**SSD overwrite-shredding claim is unreliable** (low, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A deletion helper overwrites a file with random bytes or zeros and unlinks it. On modern copy-on-write filesystems and wear-levelled SSDs, overwrites do not guarantee physical erasure of prior blocks.

How to fix: Use envelope encryption and destroy the per-file key (crypto-shredding), or document deletion as logical removal rather than guaranteed physical erasure.

References: CWE-459, A02:2021

### VOICE006

**Cross-user voice data exposure** (high, experimental)

Experimental: New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled.

Held-out confidence: unmeasured.

Why it matters: A route returns embeddings, voiceprints, transcripts or recordings for an id taken from the request, with no owner or tenant filter. Voice data is biometric: a leaked embedding can be replayed against weak verifiers, and transcripts hold what people said. A filter applied inside a helper is not seen.

How to fix: Filter every voice-data query by the signed-in user or tenant, return 404 for other users' ids, and never return raw embeddings to clients.

References: CWE-639, A01:2021

## Reliability and performance

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [GO001](#go001) | medium | experimental | unmeasured | Goroutine that never stops |
| [GO002](#go002) | medium | experimental | unmeasured | HTTP response body never closed |
| [GO003](#go003) | high | experimental | unmeasured | Map written concurrently without a lock |
| [REL001](#rel001) | medium | stable | unmeasured; legacy evidence | Outbound HTTP request without a timeout |
| [REL002](#rel002) | medium | stable | unmeasured; legacy evidence | Blocking call inside an async handler |
| [REL003](#rel003) | medium | stable | unmeasured; legacy evidence | Webhook handler is not idempotent |
| [REL004](#rel004) | medium | stable | unmeasured; legacy evidence | Upload accepted without a size limit |
| [REL005](#rel005) | medium | stable | unmeasured; legacy evidence | In-memory state on a serverless host |
| [REL006](#rel006) | low | stable | unmeasured; legacy evidence | No health-check endpoint |
| [REL007](#rel007) | medium | experimental | unmeasured | Route without the rate limit its sibling routes have |
| [REL008](#rel008) | medium | experimental | unmeasured | Process-local rate limiter in a multi-process deployment |
| [REL025](#rel025) | medium | experimental | unmeasured | Request field with no bound drives compute |
| [REL026](#rel026) | medium | experimental | unmeasured | Upload decoded with no duration, pixel or member cap |
| [REL027](#rel027) | low | experimental | unmeasured | Request input parsed without error handling |
| [REL028](#rel028) | medium | experimental | unmeasured | Model loaded on every request |
| [REL029](#rel029) | medium | experimental | unmeasured | Per-client map that only grows |
| [REL030](#rel030) | high | experimental | unmeasured | Unverified aggregate commit status |
| [REL032](#rel032) | medium | experimental | unmeasured | DAG edge builder lacks cycle detection |
| [REL033](#rel033) | medium | experimental | unmeasured | Stale recovery snapshot or alert state |
| [TRUST008](#trust008) | high | experimental | unmeasured | Check-then-mutate race on shared state |

### GO001

**Goroutine that never stops** (medium, experimental)

Experimental: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A goroutine runs an endless loop with no context, done channel or return. Each one started keeps running (and holding memory and connections) until the process exits, and request handlers that start one leak a goroutine per request.

How to fix: Pass a `context.Context` and leave the loop on `<-ctx.Done()` (or a done channel), so the goroutine stops with its request or at shutdown.

References: CWE-772, A04:2021

### GO002

**HTTP response body never closed** (medium, experimental)

Experimental: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: An HTTP response body that is not closed keeps its connection out of the pool. Under load the program runs out of connections or file descriptors.

How to fix: Add `defer resp.Body.Close()` right after checking the error.

References: CWE-772, A04:2021

### GO003

**Map written concurrently without a lock** (high, experimental)

Experimental: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: A package-level map is written from HTTP handlers or goroutines, which run concurrently, and nothing locks it. Concurrent map writes make the Go runtime stop the whole program.

How to fix: Guard the map with a `sync.Mutex` (or `sync.RWMutex`), or use `sync.Map`.

References: CWE-362, A04:2021

### REL001

**Outbound HTTP request without a timeout** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- Test code inside a #[cfg(test)] module.
- Test code checking network access.

Why it matters: `requests` and `urlopen` wait forever by default. One slow or dead upstream API ties up a worker per request until the whole service stops responding.

How to fix: Always pass a timeout, for example `requests.get(url, timeout=10)`.

References: CWE-1088, A04:2021

### REL002

**Blocking call inside an async handler** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: time.sleep, requests and subprocess block the event loop, so every other request on that worker waits until the call finishes.

How to fix: Use the async equivalent (asyncio.sleep, httpx.AsyncClient, asyncio.create_subprocess_exec) or run the call in a thread with asyncio.to_thread.

References: CWE-1050, A04:2021

### REL003

**Webhook handler is not idempotent** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The webhook management API, not an inbound webhook receiver.
- Each event sets the user's subscription fields to absolute values with update(); replaying it changes nothing.

Why it matters: Payment and other providers retry webhooks. Without recording the event id, a retry credits a customer, creates an order or sends an email twice.

How to fix: Store each processed event id (unique constraint) and skip events you have already handled.

References: CWE-837, A04:2021

### REL004

**Upload accepted without a size limit** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Reading an upload with no size limit lets one large request exhaust memory or disk and crash the server.

How to fix: Set a limit (MAX_CONTENT_LENGTH, multer limits.fileSize, a size check before reading) and stream large files.

References: CWE-770, A04:2021

### REL005

**In-memory state on a serverless host** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Serverless functions run many short-lived instances that do not share memory, so rate limits, sessions and caches kept in a module-level Map or object silently reset and never apply across instances.

How to fix: Keep shared state in Redis/Upstash, the database or the platform's KV store.

References: CWE-400, A05:2021

### REL006

**No health-check endpoint** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Load balancers, containers and uptime monitors need a cheap endpoint to tell a dead instance from a live one.

How to fix: Add GET /health (or /healthz) that returns 200 when the app and its database are reachable.

References: CWE-778, A09:2021

### REL007

**Route without the rate limit its sibling routes have** (medium, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: The project rate-limits some model-calling, payment or create routes, so it knows they are costly or abusable, but a sibling route of the same kind was left out. That route is the one an attacker or a runaway client uses.

How to fix: Apply the same limiter dependency or decorator to the sibling route, or put the limiter on the router so new routes get it by default.

References: CWE-770, A04:2021

### REL008

**Process-local rate limiter in a multi-process deployment** (medium, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A limiter that counts requests in a module-level dict, list, Counter or Map counts per process. With several uvicorn or gunicorn workers or Kubernetes replicas the real limit is the configured one times the process count, and it resets on every restart.

How to fix: Keep limiter state in Redis (slowapi or flask-limiter with storage_uri=redis://, rate-limiter-flexible, @upstash/ratelimit), like the project's other limiter if it has one.

References: CWE-770, A04:2021

### REL025

**Request field with no bound drives compute** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A request model or handler parameter such as generations, population_size, num_steps, duration, a rate or a prompt has no ge/le or max_length. A client sends a huge value (or a zero rate) and one request ties up a worker or crashes the computation.

How to fix: Bound the field: `Field(ge=1, le=20)`, `Field(gt=0)` for rates, `Field(max_length=4000)` for prompts.

References: CWE-770, A04:2021

### REL026

**Upload decoded with no duration, pixel or member cap** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: An upload is checked for byte size and then decoded with librosa, soundfile, av, PIL or zipfile with no cap on duration, frames, pixels or archive members. A small compressed file decodes to gigabytes (a decode bomb).

How to fix: Cap what is decoded: `librosa.load(..., duration=60)`, `sf.read(..., frames=MAX)`, stop the av decode loop after N samples, set `Image.MAX_IMAGE_PIXELS`, and sum `ZipInfo.file_size` before extracting.

References: CWE-409, A04:2021

### REL027

**Request input parsed without error handling** (low, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: json.loads, model_validate_json or JSON.parse runs on request input outside try/except, so malformed input raises and the client gets a 500 with a stack trace in the logs instead of a 400.

How to fix: Catch the parse error (JSONDecodeError, ValidationError) and return 400, or let the framework parse the body into a typed model.

References: CWE-755, A04:2021

### REL028

**Model loaded on every request** (medium, experimental)

Experimental: New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A request handler, or a function or class it calls, constructs a model (from_pretrained, load_model, torch.load, WhisperModel) each time. Each request pays the load time and memory, and a few concurrent requests exhaust the host.

How to fix: Load the model once at startup (lifespan, a module-level instance, functools.lru_cache) and reuse it.

References: CWE-400, A04:2021

### REL029

**Per-client map that only grows** (medium, experimental)

Experimental: New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A rate limiter, failed-attempt counter or other per-client dict gains a key for every new IP, user or API key and never removes one or checks its size. Requests from many distinct clients grow it until the process runs out of memory, and a limiter that pays for its own bookkeeping becomes the attack.

How to fix: Evict idle keys (drop empty buckets, prune entries past the window), cap the number of keys, or use a TTL cache or Redis with expiry.

References: CWE-770, A04:2021

### REL030

**Unverified aggregate commit status** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A coordinator loops over commit or apply calls, collects their outcomes, and returns a terminal success status (such as COMMITTED) without verifying that every required operation succeeded.

How to fix: Check all collected outcomes before returning COMMITTED, and return a failure/partial/aborted status with rollback or compensation when any step fails.

References: CWE-755, A04:2021

### REL032

**DAG edge builder lacks cycle detection** (medium, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A dependency or ancestry graph builder adds parent/edge relationships without checking for self-loops, cycles, or invalid ancestry.

How to fix: Run cycle detection (for example graphlib.TopologicalSorter or DFS in-stack tracking) before accepting new edges and validate that every ancestor belongs to the same run.

References: CWE-835, A04:2021

### REL033

**Stale recovery snapshot or alert state** (medium, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: A recovery or rollback path completes without updating the clean/baseline snapshot or emits an alert status derived from pre-recovery state.

How to fix: Refresh the clean snapshot atomically after verified recovery and compute emitted alert telemetry from the post-recovery state.

References: CWE-755, A04:2021

### TRUST008

**Check-then-mutate race on shared state** (high, experimental)

Experimental: New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Shared security or budget state (tokens, spend, balance, leases, nonces) is checked and then mutated across an await boundary or without a lock or atomic database transaction, allowing concurrent requests to double-spend or double-consume single-use capabilities.

How to fix: Guard check-and-mutate with asyncio.Lock or threading.Lock for single-process state, or use atomic conditional updates / SELECT ... FOR UPDATE / serializable transactions for durable state.

References: CWE-362, A04:2021

## UI, UX and accessibility

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [UI001](#ui001) | low | stable | high, 13/13 (100%, 95% CI 77%-100%) | Image without alt text |
| [UI002](#ui002) | low | stable | high, 12/12 (100%, 95% CI 76%-100%) | Click handler on a non-interactive element |
| [UI003](#ui003) | low | stable | high, 47/48 (98%, 95% CI 89%-100%) | Form field without a label |
| [UI004](#ui004) | medium | stable | unmeasured; legacy evidence | Control that does nothing |
| [UI005](#ui005) | low | stable | unmeasured; legacy evidence | Array index used as key for a changing list |
| [UI006](#ui006) | low | experimental | unmeasured | Destructive action without confirmation |
| [UI007](#ui007) | medium | stable | unmeasured; legacy evidence | Hydration mismatch |
| [UI008](#ui008) | medium | stable | unmeasured; legacy evidence | Effect without cleanup |
| [UI009](#ui009) | low | preview | medium, 4/5 (80%, 95% CI 38%-96%) | Data loaded without loading or error state |
| [UI010](#ui010) | low | stable | unmeasured; legacy evidence | Placeholder content left in the UI |
| [UI011](#ui011) | low | stable | high, 5/5 (100%, 95% CI 57%-100%) | No error page |
| [UI012](#ui012) | low | stable | unmeasured; legacy evidence | Missing page metadata or viewport |
| [UI013](#ui013) | medium | stable | unmeasured; legacy evidence | Link to a page that does not exist |
| [UI014](#ui014) | low | stable | high, 9/10 (90%, 95% CI 60%-98%) | Image without width and height |
| [UI015](#ui015) | low | experimental | unmeasured | Form error not announced to screen readers |
| [UI016](#ui016) | medium | preview | low, 4/17 (24%, 95% CI 10%-47%) | Focus outline removed |
| [UI017](#ui017) | medium | experimental | unmeasured | Link to an asset that does not exist |

### UI001

**Image without alt text** (low, stable)

Held-out confidence: high, 13/13 (100%, 95% CI 77%-100%).

Known limitations (labelled false positives):

- The img tag is inside an HTML comment.

Why it matters: Screen-reader users get the file name or nothing, and the image is invisible to search engines.

How to fix: Add alt text that says what the image shows, or alt="" for purely decorative images.

References: CWE-1078, A04:2021

### UI002

**Click handler on a non-interactive element** (low, stable)

Held-out confidence: high, 12/12 (100%, 95% CI 76%-100%).

Known limitations (labelled false positives):

- A full-screen overlay that closes the dropdown or modal; keyboard users close it with Escape.
- A wrapper around a slot; the interactive element is whatever the parent passes in.
- Backdrop overlay that closes the mobile sidebar; the sidebar has its own close control.

Why it matters: A div or span with onClick cannot be focused or triggered with the keyboard, so keyboard and screen-reader users cannot use it.

How to fix: Use a <button> (or <a> for navigation); otherwise add role, tabIndex and an onKeyDown handler.

References: CWE-1078, A04:2021

### UI003

**Form field without a label** (low, stable)

Held-out confidence: high, 47/48 (98%, 95% CI 89%-100%).

Known limitations (labelled false positives):

- A generic checkbox component; the caller supplies the label around it.
- The checkbox is inside a shadcn FormControl, which gives it the id its FormLabel points to.
- A generic input component; the caller supplies the label.

Why it matters: Without a label, screen readers announce only "edit text", and placeholder text disappears as soon as the user types.

How to fix: Wrap the field in a <label>, point a <label htmlFor> at its id, or add aria-label.

References: CWE-1078, A04:2021

### UI004

**Control that does nothing** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: A button whose handler is empty or only logs, or a link to "#", looks finished but does nothing: a typical sign of generated UI that was never wired up.

How to fix: Wire the control to its action, or remove it until the feature exists.

References: CWE-1164, A04:2021

### UI005

**Array index used as key for a changing list** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: When items are added, removed or reordered, React reuses the wrong component state (inputs keep the old text, the wrong row stays checked).

How to fix: Use a stable id from the item as the key.

References: CWE-670, A04:2021

### UI006

**Destructive action without confirmation** (low, experimental)

Experimental: Benchmark precision 71% (5 of 7): a confirmation dialog in a parent component, or a removal from local state only, is not seen.

Held-out confidence: unmeasured.

Known limitations (labelled false positives):

- The parent page opens a delete confirmation dialog before deleting.
- deleteMemory only removes the item from local state; nothing is persisted.
- deleteNote only removes the note from local state.

Why it matters: A delete or remove that runs on a single click, with no confirmation or undo, loses user data on a misclick.

How to fix: Ask for confirmation (a dialog), or offer undo for a few seconds before deleting for good.

References: CWE-841, A04:2021

### UI007

**Hydration mismatch** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Random numbers or the current time rendered on the server differ on the client, so React reports a hydration error and re-renders the page.

How to fix: Compute the value in useEffect after mount, or pass it from the server as a prop.

References: CWE-665, A04:2021

### UI008

**Effect without cleanup** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The concise arrow returns subscribe's unsubscribe function, which React runs as the cleanup.

Why it matters: An effect that starts a timer, listener or subscription without returning a cleanup function leaks it on every remount (twice in development), causing duplicate events and memory growth.

How to fix: Return a function from the effect that clears the timer, removes the listener or unsubscribes.

References: CWE-401, A04:2021

### UI009

**Data loaded without loading or error state** (low, preview)

Preview: Held-out 4 of 5 (80.0%) after the Go held-out repositories: an effect that only fills a form field was reported.

Held-out confidence: medium, 4/5 (80%, 95% CI 38%-96%).

Known limitations (labelled false positives):

- The effect fetches the user token into a form field; nothing is rendered blank while it loads.

Why it matters: If the request is slow the user sees an empty screen; if it fails the error is swallowed and the screen stays empty with no explanation.

How to fix: Track loading and error state (or use a data library such as SWR or React Query) and render both.

References: CWE-754, A04:2021

### UI010

**Placeholder content left in the UI** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- The lorem ipsum is inside a {% comment %} block and never rendered.

Why it matters: Lorem ipsum in shipped pages makes the product look unfinished.

How to fix: Replace it with real copy, or hide the section until it has content.

References: CWE-1188, A04:2021

### UI011

**No error page** (low, stable)

Held-out confidence: high, 5/5 (100%, 95% CI 57%-100%).

Why it matters: Without app/error.tsx a thrown error replaces the page with the generic Next.js "Application error" screen, with no way back.

How to fix: Add app/error.tsx (and app/global-error.tsx) with a friendly message and a retry button.

References: CWE-755, A05:2021

### UI012

**Missing page metadata or viewport** (low, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: Pages without a title and description look broken in tabs, bookmarks and search results; without a viewport tag phones show a tiny zoomed-out page.

How to fix: Export metadata (title, description) from the root layout and include the viewport meta tag.

References: CWE-1059, A05:2021

### UI013

**Link to a page that does not exist** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Why it matters: The link points to a path with no matching page or route, so users land on a 404.

How to fix: Fix the path, or create the page.

References: CWE-602, A04:2021

### UI014

**Image without width and height** (low, stable)

Held-out confidence: high, 9/10 (90%, 95% CI 60%-98%).

Known limitations (labelled false positives):

- Avatar images are sized by style.css (width and height 100% inside a fixed-size disc).
- Custom emoji are sized by the .custom-emoji CSS rule.
- Sized by the w-/h- classes from SIZES.

Why it matters: The browser cannot reserve space for an image without dimensions, so the content below jumps when it loads (cumulative layout shift, a Core Web Vital).

How to fix: Set `width` and `height` (the intrinsic size is enough; CSS can still scale it), or give the image a fixed box with CSS such as `aspect-ratio`.

References: CWE-1078, A04:2021

### UI015

**Form error not announced to screen readers** (low, experimental)

Experimental: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: An error message that only appears next to the field is invisible to a screen reader user, who hears nothing when the form is rejected.

How to fix: Give the message an id and point the input's `aria-describedby` at it, with `aria-invalid` on the input, or render it in a `role="alert"` element.

References: CWE-1078, A04:2021

### UI016

**Focus outline removed** (medium, preview)

Preview: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: low, 4/17 (24%, 95% CI 10%-47%).

Known limitations (labelled false positives):

- Vendored Hope UI theme CSS.
- Component kit shipped to the generated-app preview; the popup positioners and panels are not focus targets.
- Vendored Bootstrap and jQuery files, not application code.

Why it matters: `outline: none` with no replacement leaves keyboard users unable to see which control has focus (WCAG 2.4.7).

How to fix: Keep the outline, or replace it with a visible `:focus-visible` style such as a ring, border or box-shadow.

References: CWE-1078, A04:2021

### UI017

**Link to an asset that does not exist** (medium, experimental)

Experimental: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Held-out confidence: unmeasured.

Why it matters: The image, font, icon or file is not in the public folder, so the browser gets a 404: a broken image or a missing font.

How to fix: Add the file to the public folder, or fix the path.

References: CWE-668, A05:2021

## Frontend-backend contracts

| ID | Severity | Maturity | Held-out confidence | Rule |
| --- | --- | --- | --- | --- |
| [API001](#api001) | medium | stable | unmeasured; legacy evidence | Frontend calls an API path that no route handles |
| [API002](#api002) | medium | stable | unmeasured; legacy evidence | Frontend calls an API route with the wrong method |
| [API003](#api003) | low | experimental | unmeasured | Duplicate API surface for one resource |

### API001

**Frontend calls an API path that no route handles** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- app/api/assistants/files/route.tsx handles this path; routes in .tsx files are not recognised.
- post :sync is a member route of resources :plaid_items.

Why it matters: The browser code requests a path that no backend route in this project serves, so the request always fails with 404: often a renamed route or a route the model forgot to write.

How to fix: Create the route, or fix the path in the call.

References: CWE-628, A04:2021

### API002

**Frontend calls an API route with the wrong method** (medium, stable)

Held-out confidence: unmeasured; legacy evidence.

Evidence: legacy. Stable before promotion records were kept, without 5 labelled held-out findings at 90% yet; it is being revalidated on fresh held-out findings.

Known limitations (labelled false positives):

- resource :current_session, only: [:update] routes PUT /current_session.

Why it matters: The route exists but does not accept this HTTP method, so the request fails with 405 (or reaches a different handler than intended).

How to fix: Send the method the route handles, or add a handler for this method.

References: CWE-628, A04:2021

### API003

**Duplicate API surface for one resource** (low, experimental)

Experimental: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Held-out confidence: unmeasured.

Why it matters: Two route groups under different prefixes implement the same resource (cart, checkout, orders). They drift apart: a fix or an authorization check lands in one and the other keeps the bug. This is an architecture note, not a vulnerability.

How to fix: Keep one implementation and have the other prefix forward to it, or delete the unused one.

References: CWE-1041, A04:2021
