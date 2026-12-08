# vibeaudit rule catalogue

Generated from `src/vibeaudit/rules.py` by `python tools/gen_rules_doc.py`; do not edit by hand.
`vibeaudit rules` prints the same list, and `vibeaudit rules --format json` includes every field.

203 rules. Severity is the default; a finding can be reported lower (for example a pattern without user input reaching it) or higher (model output instead of user input).

108 rules are in preview: they are reported but do not count toward `--fail-on` or the score unless you pass `--include-preview`, except the severe ones marked `preview, gates` (injection-class bugs), which count unless you pass `--no-gate-severe-preview`. See [STABILITY.md](../STABILITY.md) for the policy and [benchmark/RESULTS.md](../benchmark/RESULTS.md) for the measured precision of every rule.

## Secrets

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [SEC001](#sec001) | critical | preview, gates | Hardcoded API key or access token |
| [SEC002](#sec002) | critical | stable | Private key committed |
| [SEC003](#sec003) | high | preview | High-entropy secret assigned in code |
| [SEC004](#sec004) | high | preview, gates | Hardcoded or default signing secret |
| [SEC005](#sec005) | high | stable | Database URL with embedded password |
| [SEC006](#sec006) | high | preview | Environment file committed to git |
| [SEC007](#sec007) | medium | stable | Environment file not git-ignored |
| [SEC008](#sec008) | critical | stable | Secret exposed to the browser through a public env var |
| [SEC009](#sec009) | critical | stable | Supabase service_role key outside the server |
| [SEC010](#sec010) | medium | stable | Secret written to logs |
| [SEC011](#sec011) | high | preview | Hardcoded password |

### SEC001

**Hardcoded API key or access token** (critical, preview, gates)

Preview: Held-out 2 of 17 (11.8%) after the corpus grew to 125 repositories: test vectors of a secret-redaction library were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Why it matters: A real credential is committed in source. Anyone with read access to the repo, a fork, a build log or the shipped bundle can use it, and bots scrape public repos for keys within minutes.

How to fix: Revoke and rotate the key now (deleting it from the file does not remove it from git history). Load it from an environment variable or a secret manager on the server only.

References: CWE-798, A07:2021

### SEC002

**Private key committed** (critical)

Why it matters: A private key in the repository lets anyone impersonate the service or decrypt its traffic.

How to fix: Revoke the key, generate a new one, store it outside the repo (secret manager or mounted file) and purge it from git history.

References: CWE-321, A02:2021

### SEC003

**High-entropy secret assigned in code** (high, preview)

Preview: Benchmark precision 82% (9 of 11): public client keys and documented demo tokens look like secrets.

Why it matters: A variable named like a secret holds a random-looking literal. This is usually a real token pasted in while prototyping.

How to fix: Move the value to an environment variable or secret manager and rotate it if it was ever pushed.

References: CWE-798, A07:2021

### SEC004

**Hardcoded or default signing secret** (high, preview, gates)

Preview: Held-out 0 of 34 after the corpus grew to 125 repositories: Rust test helpers named session(...) and a cookiecutter placeholder were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Why it matters: Session cookies and JWTs are signed with this secret. If it is in the code, or falls back to a default when the env var is missing, anyone can forge a login as any user, including admins.

How to fix: Read the secret from the environment and fail at startup if it is missing. Never provide a fallback default. Generate it with a CSPRNG (for example `python -c "import secrets; print(secrets.token_urlsafe(48))"`).

References: CWE-321, A02:2021

### SEC005

**Database URL with embedded password** (high)

Why it matters: A connection string for a remote database includes the password, giving direct database access to anyone who reads the code.

How to fix: Put the full URL in an environment variable (DATABASE_URL) and rotate the password.

References: CWE-798, A07:2021

### SEC006

**Environment file committed to git** (high, preview)

Preview: Held-out 0 of 6 in 0.24.0: committed template .env files (.env.dev, .env.local.demo, .env.erb) with placeholder values or secrets read at deploy time.

Why it matters: .env files hold the app's real secrets. Once committed they stay in git history even after deletion.

How to fix: Remove it with `git rm --cached .env`, add `.env*` (with `!.env.example`) to .gitignore, rotate every secret it contained, and commit a .env.example with placeholder values instead.

References: CWE-538, A05:2021

### SEC007

**Environment file not git-ignored** (medium)

Why it matters: A .env file exists but .gitignore does not cover it, so the next `git add .` publishes every secret.

How to fix: Add `.env*` and `!.env.example` to .gitignore.

References: CWE-538, A05:2021

### SEC008

**Secret exposed to the browser through a public env var** (critical)

Why it matters: Variables prefixed NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, NUXT_PUBLIC_, PUBLIC_ or GATSBY_ are copied into the JavaScript bundle that every visitor downloads. A secret here is public.

How to fix: Rename the variable without the public prefix, use it only in server code (API route, server action, edge function), and rotate the key because it has already shipped.

References: CWE-200, A01:2021

### SEC009

**Supabase service_role key outside the server** (critical)

Why it matters: The service_role key bypasses every Row Level Security policy. In client code or the repo it gives anyone full read and write access to the whole database.

How to fix: Use only the anon key in the browser. Keep service_role in server-only env vars, rotate it in the Supabase dashboard, and move privileged queries to an API route or edge function.

References: CWE-798, A01:2021

### SEC010

**Secret written to logs** (medium)

Why it matters: Logs are copied to hosting dashboards, log services and screenshots. Printing a key leaks it there.

How to fix: Remove the log line or log only a masked prefix (first 4 characters).

References: CWE-532, A09:2021

### SEC011

**Hardcoded password** (high, preview)

Preview: Benchmark precision 89% (24 of 27): field values and patterns that only mention a password are reported too.

Why it matters: A password literal in code (often an admin or database password) is shared with everyone who can read the repo and cannot be rotated without a deploy.

How to fix: Read it from an environment variable or secret manager. For user accounts, store only bcrypt/argon2 hashes.

References: CWE-259, A07:2021

## Dependencies and supply chain

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [DEP001](#dep001) | critical | stable | Dependency does not exist on the registry |
| [DEP002](#dep002) | high | stable | Package name looks like a typo of a popular package |
| [DEP003](#dep003) | medium | stable | Very new package |
| [DEP004](#dep004) | high | stable | Dependency with known vulnerabilities |
| [DEP005](#dep005) | low | stable | Dependencies are not locked |
| [DEP006](#dep006) | high | stable | Install script downloads and runs remote code |
| [DEP007](#dep007) | medium | stable | MCP server launched from an unpinned package |
| [DEP008](#dep008) | medium | preview | Extra package index (dependency confusion) |
| [DEP009](#dep009) | high | preview | Transitive dependency with known vulnerabilities |

### DEP001

**Dependency does not exist on the registry** (critical)

Why it matters: AI assistants regularly invent plausible package names. Attackers register those names (slopsquatting) so the next install runs their code.

How to fix: Remove the dependency or replace it with the real package you meant. If it is a private package, configure your private registry (.npmrc scope or pip --index-url) and suppress this finding.

References: CWE-1357, LLM03:2025

### DEP002

**Package name looks like a typo of a popular package** (high)

Why it matters: Typosquatted packages copy a popular name with one character changed and ship malware in install scripts.

How to fix: Check the spelling against the official package. If this is the package you meant, suppress the finding.

References: CWE-1357, A06:2021

### DEP003

**Very new package** (medium)

Why it matters: The package was first published only days ago. Freshly registered packages are how hallucinated names get weaponised.

How to fix: Confirm the package, its maintainer and its source repository before trusting it. Pin an exact version.

References: CWE-1357, A06:2021

### DEP004

**Dependency with known vulnerabilities** (high)

Why it matters: The pinned version has published security advisories (from the OSV database).

How to fix: Upgrade to a fixed version listed in the advisory.

References: CWE-1395, A06:2021

### DEP005

**Dependencies are not locked** (low)

Why it matters: Without a lockfile or pinned versions every install can pull a different, possibly compromised, version.

How to fix: Commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock) or pin exact versions in requirements.txt.

References: CWE-1357, A08:2021

### DEP006

**Install script downloads and runs remote code** (high)

Why it matters: An npm lifecycle script fetches code from the network at install time, which bypasses lockfiles and review.

How to fix: Remove the script or vendor the downloaded file with a checksum.

References: CWE-494, A08:2021

### DEP007

**MCP server launched from an unpinned package** (medium)

Why it matters: The agent config runs `npx -y` / `uvx` on a package without a version, so a malicious update gets code execution inside your AI assistant.

How to fix: Pin an exact version, for example `npx -y some-mcp-server@1.2.3`.

References: CWE-1357, LLM03:2025

### DEP008

**Extra package index (dependency confusion)** (medium, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: With --extra-index-url pip takes the highest version of a name from any index, so anyone who publishes your private package's name on PyPI with a higher version gets their code installed.

How to fix: Use a single index that proxies PyPI (--index-url), or pin each private package to its index (uv `[[tool.uv.index]]` with `explicit = true`) and use hashes.

References: CWE-427, A08:2021

### DEP009

**Transitive dependency with known vulnerabilities** (high, preview)

Preview: New in 0.8.5: measured on seeded cases only, since it depends on OSV data.

Why it matters: A package installed through the lockfile, though no manifest names it, has published vulnerabilities. It ships with the app like any direct dependency.

How to fix: Update the direct dependency that pulls it in, or pin a fixed version with an override (npm `overrides`, pnpm or yarn `resolutions`, a constraint file for Python).

References: CWE-1395, A06:2021

## Backend security

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [BE001](#be001) | high | stable | SQL injection |
| [BE002](#be002) | critical | preview, gates | Command injection |
| [BE003](#be003) | critical | preview, gates | Dynamic code execution |
| [BE004](#be004) | high | preview, gates | Unsafe deserialization |
| [BE005](#be005) | high | stable | Server-side request forgery (SSRF) |
| [BE006](#be006) | high | stable | Path traversal |
| [BE007](#be007) | high | stable | Server-side template injection |
| [BE008](#be008) | medium | preview, gates | Open redirect |
| [BE009](#be009) | high | stable | Mass assignment |
| [BE010](#be010) | high | stable | NoSQL injection |
| [BE011](#be011) | medium | stable | Debug mode enabled |
| [BE012](#be012) | high | stable | Insecure CORS policy |
| [BE013](#be013) | medium | stable | TLS certificate verification disabled |
| [BE014](#be014) | high | stable | Weak or plaintext password storage |
| [BE015](#be015) | medium | stable | Insecure randomness for secrets |
| [BE016](#be016) | high | stable | JWT signature not verified |
| [BE017](#be017) | low | stable | Internal error details sent to the client |
| [BE018](#be018) | medium | preview | No server-side input validation |
| [BE019](#be019) | high | preview | Payment amount taken from the client |
| [BE020](#be020) | medium | preview | Email header injection |
| [BE021](#be021) | high | preview | XML external entity (XXE) processing enabled |
| [BE022](#be022) | high | preview | Graph or analytics query injection (Cypher / KQL) |
| [BE023](#be023) | medium | preview | Regular expression vulnerable to ReDoS |
| [CSHARP002](#csharp002) | critical | preview | Deserialization that lets the payload pick the type |
| [GO004](#go004) | medium | preview | SQL built with string formatting (Go) |
| [JAVA004](#java004) | critical | preview | Polymorphic deserialization without an allow-list |

### BE001

**SQL injection** (high)

Why it matters: Building SQL with string formatting lets an attacker change the query: read other users' data, bypass login or drop tables.

How to fix: Use parameterized queries (`cursor.execute("... WHERE id = %s", (id,))`, Prisma `$queryRaw` tagged templates, or the ORM query builder).

References: CWE-89, A03:2021

### BE002

**Command injection** (critical, preview, gates)

Preview: Benchmark precision 50% (4 of 8): build scripts and developer CLIs that run their own commands are reported too.

Why it matters: User-controlled data reaches a shell command, giving the attacker remote code execution on the server.

How to fix: Avoid the shell: pass an argument list (`subprocess.run(["tool", arg])`, `execFile`) and validate the input against an allow-list.

References: CWE-78, A03:2021

### BE003

**Dynamic code execution** (critical, preview, gates)

Preview: Benchmark precision 36% (4 of 11): code a library or tool executes by design (config files, a debugger console, code samples in a tutorial page) is reported too.

Why it matters: eval/exec/new Function runs strings as code. With attacker-influenced input it is remote code execution.

How to fix: Remove eval. Parse data with json.loads / JSON.parse or ast.literal_eval, and dispatch through an explicit allow-list of functions.

References: CWE-95, A03:2021

### BE004

**Unsafe deserialization** (high, preview, gates)

Preview: Benchmark precision 36% (4 of 11): pickle or shelve reading the application's own stored data looks the same as reading untrusted input.

Why it matters: pickle, marshal, dill and yaml.load can execute code while loading. Loading untrusted data is remote code execution.

How to fix: Use JSON, or yaml.safe_load. Only unpickle files you created yourself and that nobody else can write.

References: CWE-502, A08:2021

### BE005

**Server-side request forgery (SSRF)** (high)

Why it matters: The server fetches a URL chosen by the user, which can reach internal services and cloud metadata endpoints (credentials).

How to fix: Allow-list hosts, block private and link-local IPs after DNS resolution, and do not follow redirects to other hosts.

References: CWE-918, A10:2021

### BE006

**Path traversal** (high)

Why it matters: A user-controlled path reaches the file system, so `../../etc/passwd` or a symlink inside the base directory can read or overwrite unintended files.

How to fix: Resolve both the candidate path and allowed base canonically (`Path.resolve()` / `os.path.realpath()`) and verify containment (`resolved.is_relative_to(base)` or `os.path.commonpath`); note canonical checks still have an inherent TOCTOU window if symlinks can be modified concurrently, so restrict writable symlinks or use `O_NOFOLLOW` where required.

References: CWE-22, A01:2021

### BE007

**Server-side template injection** (high)

Why it matters: Rendering a user-controlled string as a template executes template code on the server.

How to fix: Render a fixed template file and pass user data as variables.

References: CWE-1336, A03:2021

### BE008

**Open redirect** (medium, preview, gates)

Preview: Benchmark precision 83% (5 of 6): a redirect target that comes from the application's own results is reported too.

Why it matters: Redirecting to a user-supplied URL lets phishing links borrow your domain.

How to fix: Only redirect to relative paths or an allow-list of hosts.

References: CWE-601, A01:2021

### BE009

**Mass assignment** (high)

Why it matters: The whole request body is written into a database model, so a user can set fields like `role`, `is_admin` or `credits` by adding them to the request.

How to fix: Copy only the allowed fields explicitly, or validate with a schema that whitelists fields.

References: CWE-915, A04:2021

### BE010

**NoSQL injection** (high)

Why it matters: Passing request values straight into a MongoDB query lets attackers send operators like `{"$ne": null}` and bypass login checks.

How to fix: Validate types with a schema (zod, joi) or cast to String, and use express-mongo-sanitize.

References: CWE-943, A03:2021

### BE011

**Debug mode enabled** (medium)

Why it matters: Debug mode shows stack traces, settings and (in Flask/Werkzeug) an interactive console that gives remote code execution.

How to fix: Drive debug from an environment variable that is off by default, and never deploy with it on.

References: CWE-489, A05:2021

### BE012

**Insecure CORS policy** (high)

Why it matters: Allowing any or a reflected origin together with credentials lets any website call your API as the logged-in user. (An open origin without credentials is not reported: no cookies are sent.)

How to fix: List the exact origins you trust. Never combine a wildcard or reflected origin with credentials.

References: CWE-942, A05:2021

### BE013

**TLS certificate verification disabled** (medium)

Why it matters: Turning off certificate checks allows man-in-the-middle attackers to read and change traffic, including API keys.

How to fix: Remove verify=False / rejectUnauthorized:false. Fix the certificate chain or pass a CA bundle.

References: CWE-295, A02:2021

### BE014

**Weak or plaintext password storage** (high)

Why it matters: Passwords compared in plaintext or hashed with fast hashes (MD5/SHA) are cracked in minutes after a database leak.

How to fix: Hash with bcrypt, scrypt or argon2 (passlib, bcrypt, argon2-cffi, bcryptjs) and compare with the library's verify function.

References: CWE-916, A02:2021

### BE015

**Insecure randomness for secrets** (medium)

Why it matters: random / Math.random are predictable. Tokens, OTPs and reset codes made with them can be guessed.

How to fix: Use `secrets.token_urlsafe()` in Python or `crypto.randomUUID()` / `crypto.randomBytes()` in JavaScript.

References: CWE-338, A02:2021

### BE016

**JWT signature not verified** (high)

Why it matters: Decoding a JWT without verifying its signature (or allowing alg none) means anyone can mint a token for any user.

How to fix: Use jwt.verify / jwt.decode with the secret and an explicit algorithms list, and keep expiry checks on.

References: CWE-347, A07:2021

### BE017

**Internal error details sent to the client** (low)

Why it matters: Stack traces and exception text reveal file paths, queries and library versions that help an attacker.

How to fix: Log the details on the server and return a generic error message with a request id.

References: CWE-209, A05:2021

### BE018

**No server-side input validation** (medium, preview)

Preview: Benchmark precision 67% (6 of 9): hand-written validation (type checks, 422 responses) is not recognised, only known validation libraries.

Why it matters: The backend reads request bodies but no validation library is used on the server. Validation done only in the browser is bypassed by calling the API directly.

How to fix: Validate every request body on the server with a schema (zod, valibot, joi, pydantic, marshmallow): types, lengths, ranges and allowed fields.

References: CWE-602, A04:2021

### BE019

**Payment amount taken from the client** (high, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: The price sent to the payment provider comes from the request, so anyone can pay one cent for anything by editing the request.

How to fix: Send only a product or plan id from the client and look the price up on the server.

References: CWE-472, A04:2021

### BE020

**Email header injection** (medium, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: A value placed into a raw email header can contain a line break and add its own headers (Bcc, another subject), turning the form into a spam relay.

How to fix: Reject values with CR or LF, and build messages with an API that validates headers (`email.message.EmailMessage`, a mail SDK) instead of formatting header lines.

References: CWE-93, A03:2021

### BE021

**XML external entity (XXE) processing enabled** (high, preview)

Preview: New in 0.15.0: not yet measured on enough held-out findings in the benchmark.

Why it matters: An XML parser that resolves external entities or DTDs lets an attacker read local server files or trigger server-side requests (SSRF) through a crafted XML upload.

How to fix: Disable DTD processing and external entity resolution (defusedxml in Python, disallow-doctype-decl in Java/Kotlin, DtdProcessing.Prohibit in C#, avoid LIBXML_NOENT in PHP and noent: true in libxmljs).

References: CWE-611, A05:2021

### BE022

**Graph or analytics query injection (Cypher / KQL)** (high, preview)

Preview: New in 0.16.0: not yet measured on enough held-out findings in the benchmark.

Why it matters: Building a Cypher (Neo4j/FalkorDB/Memgraph) or KQL (Azure Data Explorer) query with string formatting or concatenation lets an attacker or prompt-injected agent alter the query and read or modify unauthorized data.

How to fix: Pass dynamic values as query parameters (Cypher `$param` maps or KQL `ClientRequestProperties` parameters) rather than interpolating them into the query string.

References: CWE-943, A03:2021

### BE023

**Regular expression vulnerable to ReDoS** (medium, preview)

Preview: New rule: not yet measured on enough held-out findings in the benchmark.

Why it matters: A nested quantifier inside a regular expression can cause catastrophic backtracking on crafted input, freezing the server event loop or worker thread (denial of service).

How to fix: Remove nested quantifiers (such as `([0-9]+)+`), anchor or flatten the pattern, or use linear-time matching or validation helpers.

References: CWE-1333, A06:2021

### CSHARP002

**Deserialization that lets the payload pick the type** (critical, preview)

Preview: New with C# support: not yet measured on enough held-out findings in the benchmark.

Why it matters: Json.NET with TypeNameHandling other than None (and no SerializationBinder), or BinaryFormatter and its relatives, create whatever type the payload names. A gadget type turns a request into remote code execution.

How to fix: Leave TypeNameHandling at None (or add an ISerializationBinder that allows only your own types), and replace BinaryFormatter with System.Text.Json.

References: CWE-502, A08:2021

### GO004

**SQL built with string formatting (Go)** (medium, preview)

Preview: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Why it matters: The query text is built with `fmt.Sprintf` or `+`. Today's values may be safe, but the next change that passes user input turns it into SQL injection. (Request data in the query is BE001.)

How to fix: Use placeholders (`?` or `$1`) and pass values as arguments, e.g. `db.Raw("... WHERE id = ?", id)`.

References: CWE-89, A03:2021

### JAVA004

**Polymorphic deserialization without an allow-list** (critical, preview)

Preview: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Why it matters: Jackson default typing or class-based type ids (`JsonTypeInfo.Id.CLASS`), or XStream without an allow-list, let the JSON or XML name the class to create. A gadget class on the classpath turns a request into remote code execution.

How to fix: Use name-based type ids with a fixed set of subtypes, or a `BasicPolymorphicTypeValidator` that allows only your own packages; call `allowTypes` (or `setupDefaultSecurity`) on XStream.

References: CWE-502, A08:2021

## Frontend security

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [FE001](#fe001) | high | preview, gates | Cross-site scripting through a raw HTML sink |
| [FE002](#fe002) | critical | stable | LLM or secret API called directly from the browser |
| [FE003](#fe003) | high | stable | Authorization state kept in browser storage |
| [FE004](#fe004) | medium | stable | postMessage handler without origin check |
| [FE005](#fe005) | low | stable | Auth token stored in localStorage |
| [FE006](#fe006) | low | stable | Production source maps enabled |
| [FE007](#fe007) | low | preview | Hardcoded localhost URL in frontend code |
| [FE008](#fe008) | high | preview | Server action exposes a server secret |

### FE001

**Cross-site scripting through a raw HTML sink** (high, preview, gates)

Preview: Benchmark precision 67% (20 of 30): the source of the HTML is often not visible in the file (markdown from the repo, CMS content, constants), so trusted content is reported too.

Why it matters: Inserting unsanitized data as HTML (innerHTML, dangerouslySetInnerHTML, v-html, {@html}, |safe) lets an attacker run JavaScript in other users' browsers and steal their sessions.

How to fix: Render as text, or sanitize with DOMPurify (or bleach on the server) before inserting HTML.

References: CWE-79, A03:2021

### FE002

**LLM or secret API called directly from the browser** (critical)

Why it matters: Calling OpenAI, Anthropic, Gemini and similar APIs from client code ships the API key to every visitor, who can then run up your bill or abuse the account.

How to fix: Call the provider from a server route or edge function that holds the key, and have the browser call your own endpoint (with auth and rate limiting).

References: CWE-522, LLM02:2025

### FE003

**Authorization state kept in browser storage** (high)

Why it matters: Roles, admin flags or plan limits read from localStorage/sessionStorage can be edited by any user in the dev tools.

How to fix: Decide permissions on the server from the verified session, and treat client-side checks as display only.

References: CWE-602, A01:2021

### FE004

**postMessage handler without origin check** (medium)

Why it matters: Any website can send messages to this window. Without checking event.origin the handler trusts attacker data.

How to fix: Compare event.origin against an exact allow-list before using event.data.

References: CWE-346, A01:2021

### FE005

**Auth token stored in localStorage** (low)

Why it matters: Any XSS bug can read localStorage and steal the token, so one script injection becomes account takeover.

How to fix: Prefer httpOnly, Secure, SameSite cookies for session tokens.

References: CWE-922, A04:2021

### FE006

**Production source maps enabled** (low)

Why it matters: Public source maps hand out your original source code, comments and sometimes internal URLs.

How to fix: Disable browser source maps in production or upload them privately to your error tracker.

References: CWE-540, A05:2021

### FE007

**Hardcoded localhost URL in frontend code** (low, preview)

Preview: Benchmark precision 86% (6 of 7): a localhost URL used only when the app itself runs on localhost is reported too.

Why it matters: A localhost API URL works on the developer's machine and silently breaks (or calls the visitor's own machine) in production.

How to fix: Read the API base URL from configuration or use relative paths.

References: CWE-1188

### FE008

**Server action exposes a server secret** (high, preview)

Preview: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Why it matters: A server action returns a secret from the server environment, or an inline server action closes over one. Return values go to the browser, and Next.js sends closed-over values to the browser (encrypted) too.

How to fix: Never return secrets from server actions, and read secrets inside the action body instead of closing over them.

References: CWE-200, A02:2021

## Authentication and authorization

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [AUTH001](#auth001) | high | stable | State-changing endpoint without authentication |
| [AUTH002](#auth002) | high | stable | Admin endpoint without a role check |
| [AUTH003](#auth003) | medium | stable | Possible insecure direct object reference (IDOR) |
| [AUTH004](#auth004) | high | stable | Webhook without signature verification |
| [AUTH005](#auth005) | high | preview | Supabase table without Row Level Security |
| [AUTH006](#auth006) | high | stable | Permissive Supabase policy |
| [AUTH007](#auth007) | critical | stable | Open Firebase security rules |
| [AUTH008](#auth008) | critical | stable | Auth check stub always succeeds |
| [AUTH009](#auth009) | medium | stable | CSRF protection disabled |
| [AUTH010](#auth010) | medium | stable | Login endpoint without rate limiting |
| [AUTH011](#auth011) | high | preview | JWT accepted without pinned algorithms |
| [AUTH012](#auth012) | medium | preview | Session cookie without SameSite and no CSRF protection |
| [AUTH013](#auth013) | medium | preview | Webhook signature without replay protection |
| [AUTH014](#auth014) | medium | preview | Rate limit keyed on a client-controlled header |
| [AUTH015](#auth015) | medium | preview | Password change keeps old sessions valid |
| [AUTH016](#auth016) | high | preview | Query not scoped to the current tenant |
| [AUTH017](#auth017) | high | preview | Admin or feature-flag endpoint without a role check |
| [AUTH018](#auth018) | high | preview | Next.js middleware matcher skips API routes |
| [AUTH019](#auth019) | high | preview | Role taken from the client request |
| [AUTH020](#auth020) | high | preview | Payment confirmed without a signed provider webhook |
| [CSHARP001](#csharp001) | high | preview | ASP.NET Core endpoints with no authorization |
| [JAVA001](#java001) | high | preview | Spring controllers with no security configuration |
| [JAVA003](#java003) | high | preview | Security chain permits every request |

### AUTH001

**State-changing endpoint without authentication** (high)

Why it matters: This endpoint creates, changes or deletes data but no authentication check was found, so anyone on the internet can call it directly, whatever the UI shows.

How to fix: Require a verified session or token in the handler (or in middleware that covers it). If the endpoint is meant to be public, add rate limiting and suppress the finding with a comment.

References: CWE-306, A01:2021

### AUTH002

**Admin endpoint without a role check** (high)

Why it matters: An /admin route that only checks that a user is logged in (or nothing at all) lets any user act as an administrator.

How to fix: Check the user's role from the server-side session or database in the handler or middleware.

References: CWE-285, A01:2021

### AUTH003

**Possible insecure direct object reference (IDOR)** (medium)

Why it matters: The handler changes a record by the id in the URL but never compares it with the current user, so any logged-in user can change anyone's data by changing the id.

How to fix: Scope the query by owner (`where id = ? and user_id = current_user.id`) or check ownership before writing.

References: CWE-639, A01:2021

### AUTH004

**Webhook without signature verification** (high)

Why it matters: Without verifying the provider's signature anyone can post fake events, for example marking an order as paid.

How to fix: Verify the signature with the provider SDK (stripe.webhooks.constructEvent, svix, hmac compare) using the raw request body.

References: CWE-345, A08:2021

### AUTH005

**Supabase table without Row Level Security** (high, preview)

Preview: Held-out 0 of 29 after the corpus grew to 125 repositories: migrations of a project that does not use Supabase were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Why it matters: With RLS off, the public anon key (which ships in every Supabase frontend) can read and write the entire table.

How to fix: Run `alter table <name> enable row level security;` and add policies that scope rows to `auth.uid()`.

References: CWE-284, A01:2021

### AUTH006

**Permissive Supabase policy** (high)

Why it matters: A policy with `using (true)` or `with check (true)` for writes lets every user modify every row.

How to fix: Scope the policy, for example `using (auth.uid() = user_id)`.

References: CWE-284, A01:2021

### AUTH007

**Open Firebase security rules** (critical)

Why it matters: Rules that allow reads or writes for everyone (or until a date, the default test mode) expose the whole database to anyone with the public config.

How to fix: Require `request.auth != null` and match the document owner, for example `allow read, write: if request.auth.uid == userId;`.

References: CWE-284, A01:2021

### AUTH008

**Auth check stub always succeeds** (critical)

Why it matters: A function that is supposed to verify a token, password or permission just returns true. It is a placeholder an assistant left behind and it disables security for everything that relies on it.

How to fix: Implement the real check (verify signature, expiry, user and role) or use a maintained auth library.

References: CWE-287, A07:2021

### AUTH009

**CSRF protection disabled** (medium)

Why it matters: With CSRF checks off, another website can submit forms to this endpoint using the visitor's session cookie.

How to fix: Keep CSRF protection on, or use token (not cookie) auth for the endpoint.

References: CWE-352, A01:2021

### AUTH010

**Login endpoint without rate limiting** (medium)

Why it matters: Without rate limiting, login and reset endpoints can be brute-forced or used for credential stuffing.

How to fix: Add rate limiting (flask-limiter, slowapi, express-rate-limit, @upstash/ratelimit) by IP and by account.

References: CWE-307, A07:2021

### AUTH011

**JWT accepted without pinned algorithms** (high, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: When the verifier does not fix the algorithm, an attacker can pick it: sign a token with the public key as an HMAC secret, or use an algorithm the code never meant to allow.

How to fix: Pass exactly the algorithm you issue tokens with, for example `algorithms=["HS256"]`, and never mix HMAC and public-key algorithms in one list.

References: CWE-347, A02:2021

### AUTH012

**Session cookie without SameSite and no CSRF protection** (medium, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: A cookie the browser sends on cross-site requests, with no CSRF token, lets another website submit forms and API calls as the logged-in user.

How to fix: Set `SameSite=Lax` (or `Strict`) on session cookies and add a CSRF token for state-changing requests.

References: CWE-352, A01:2021

### AUTH013

**Webhook signature without replay protection** (medium, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: A valid signed webhook request that is captured once (logs, a proxy, a leaked request) can be sent again and again, repeating the payment or the state change.

How to fix: Sign and check a timestamp and reject old requests, or store processed event ids.

References: CWE-294, A07:2021

### AUTH014

**Rate limit keyed on a client-controlled header** (medium, preview)

Preview: New in 0.7.2: not yet measured on enough held-out findings in the benchmark.

Why it matters: X-Forwarded-For is whatever the client sends unless a trusted proxy overwrites it, so each request can claim a new address and the limit never applies.

How to fix: Use the address your proxy sets (configure `trust proxy` / ProxyFix and read `req.ip`), take the last hop, or key the limit on the authenticated user.

References: CWE-348, A04:2021

### AUTH015

**Password change keeps old sessions valid** (medium, preview)

Preview: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Why it matters: After a password change or reset, every existing session and refresh token still works. Someone who stole the account stays signed in after the owner changes the password.

How to fix: Revoke the user's other sessions and refresh tokens when the password changes (delete them, bump a token version, or sign out with a global scope).

References: CWE-613, A07:2021

### AUTH016

**Query not scoped to the current tenant** (high, preview)

Preview: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Why it matters: The table has a tenant column (org_id, team_id, workspace_id), but this signed-in route reads or changes it without filtering by the user's tenant, so users can reach other organizations' data.

How to fix: Filter every query on tenant-scoped tables by the current user's tenant, or enforce it in the database (row level security).

References: CWE-639, A01:2021

### AUTH017

**Admin or feature-flag endpoint without a role check** (high, preview)

Preview: New in 0.8.7: not yet measured on enough held-out findings in the benchmark.

Why it matters: An admin, feature-flag or maintenance endpoint changes state for everyone, and any signed-in user can call it. (Endpoints with no authentication at all are AUTH001.)

How to fix: Check an admin role or permission in the handler or in middleware on the admin routes.

References: CWE-285, A01:2021

### AUTH018

**Next.js middleware matcher skips API routes** (high, preview)

Preview: New in 0.17.0: waiting for held-out benchmark validation.

Why it matters: Middleware enforces authentication, but `config.matcher` excludes `/api` (or only matches non-API pages) while API routes without inline auth checks exist.

How to fix: Remove the `api` exclusion from `config.matcher` or enforce authentication inside every API route handler.

References: CWE-863, A01:2021

### AUTH019

**Role taken from the client request** (high, preview)

Preview: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Why it matters: The code decides access by a role or admin flag read from the request body, query, headers or cookies. The client sets those, so any user can send `role: admin` and pass the check.

How to fix: Read the role from the server-side session, a verified token's claims or the database, never from the request.

References: CWE-807, A01:2021

### AUTH020

**Payment confirmed without a signed provider webhook** (high, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: A confirmation route marks an order paid because the client said so. Anyone can call it with a made-up payment id and get the goods without paying.

How to fix: Mark orders paid only from the provider's signed webhook (Stripe constructEvent, Razorpay verify_payment_signature) or after looking the payment up at the provider with your secret key.

References: CWE-345, A08:2021

### CSHARP001

**ASP.NET Core endpoints with no authorization** (high, preview)

Preview: New with C# support: not yet measured on enough held-out findings in the benchmark.

Why it matters: The project uses no [Authorize], RequireAuthorization or fallback policy anywhere, so every controller action and minimal-API endpoint answers anyone. (A single endpoint left open in a project that does authorize is AUTH001.)

How to fix: Add authentication and a fallback policy that requires an authenticated user (`options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()`), and mark the public endpoints with [AllowAnonymous].

References: CWE-306, A01:2021

### JAVA001

**Spring controllers with no security configuration** (high, preview)

Preview: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Why it matters: The project has no Spring Security filter chain, so every controller endpoint without @PreAuthorize, @Secured or @RolesAllowed answers anyone. (A single endpoint left open by an existing configuration is AUTH001.)

How to fix: Add spring-boot-starter-security and a SecurityFilterChain that requires authentication (`.anyRequest().authenticated()`), and open only the public paths with `.requestMatchers(...).permitAll()`.

References: CWE-306, A01:2021

### JAVA003

**Security chain permits every request** (high, preview)

Preview: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Why it matters: The Spring Security filter chain ends in `anyRequest().permitAll()` (or permits `/**`), so it protects nothing: every endpoint without its own annotation answers anyone.

How to fix: End the chain with `anyRequest().authenticated()` and list the public paths explicitly before it.

References: CWE-862, A01:2021

## Configuration and deployment

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [CFG001](#cfg001) | low | stable | Container runs as root |
| [CFG002](#cfg002) | low | preview | Unpinned container base image |
| [CFG003](#cfg003) | high | stable | Secret baked into the container image |
| [CFG004](#cfg004) | high | stable | GitHub Actions script injection |
| [CFG005](#cfg005) | high | stable | pull_request_target checks out untrusted code |
| [CFG006](#cfg006) | medium | stable | Any Host header accepted |
| [CFG007](#cfg007) | medium | stable | Default database credentials |
| [CFG008](#cfg008) | low | stable | Express app without security headers |
| [CFG009](#cfg009) | medium | stable | .env file copied into the container image |
| [CFG010](#cfg010) | medium | stable | Third-party GitHub Action not pinned to a commit |
| [CFG011](#cfg011) | medium | preview | Workflow token with write access to everything |
| [CFG012](#cfg012) | high | preview | Privileged or host-mounted Kubernetes container |
| [CFG013](#cfg013) | low | preview | Kubernetes container without resource limits |
| [CFG014](#cfg014) | high | preview | Public S3 bucket |
| [CFG015](#cfg015) | high | preview | Admin or database port open to the internet |
| [CFG016](#cfg016) | medium | stable | Unencrypted database or disk storage |
| [CFG017](#cfg017) | high | preview | Secret file or build argument in the final image |
| [CFG018](#cfg018) | critical | preview | Pull request code run with secrets (pull_request_target) |
| [CFG019](#cfg019) | low | preview | Security headers missing on responses |
| [CFG020](#cfg020) | high | preview | Cloud infrastructure misconfiguration (GCP / Azure) |
| [CFG021](#cfg021) | medium | preview | Session cookie without the Secure flag |
| [CSHARP003](#csharp003) | medium | preview | Developer error page outside Development |
| [JAVA002](#java002) | high | preview | Spring Boot Actuator endpoints exposed |

### CFG001

**Container runs as root** (low)

Why it matters: If the app is compromised the attacker is root inside the container, which makes escaping and tampering easier.

How to fix: Add a non-root user and `USER app` at the end of the Dockerfile.

References: CWE-250, A05:2021

### CFG002

**Unpinned container base image** (low, preview)

Preview: Held-out 5 of 6 (83.3%) after the Go and Rust held-out repositories: a Gitpod development workspace image was reported.

Why it matters: `latest` (or no tag) changes under you, so builds are not reproducible and can pull a broken or compromised image.

How to fix: Pin a version tag, ideally with a digest (`python:3.12-slim@sha256:...`).

References: CWE-1357, A08:2021

### CFG003

**Secret baked into the container image** (high)

Why it matters: ENV and ARG values are stored in the image layers and visible to anyone who can pull the image.

How to fix: Pass secrets at runtime (environment, secret mounts with `RUN --mount=type=secret`).

References: CWE-538, A05:2021

### CFG004

**GitHub Actions script injection** (high)

Why it matters: Untrusted event fields (issue titles, PR bodies, branch names) are pasted into a shell script, so a crafted title runs commands with the workflow's secrets.

How to fix: Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and reference "$TITLE" in the script.

References: CWE-78, A03:2021

### CFG005

**pull_request_target checks out untrusted code** (high)

Why it matters: pull_request_target runs with repository secrets. Checking out and building the PR head runs the attacker's code with those secrets.

How to fix: Use `pull_request` instead, or never check out / execute the PR head in that workflow.

References: CWE-829, A08:2021

### CFG006

**Any Host header accepted** (medium)

Why it matters: ALLOWED_HOSTS = ['*'] enables host header attacks such as poisoned password-reset links.

How to fix: List your real domain names.

References: CWE-644, A05:2021

### CFG007

**Default database credentials** (medium)

Why it matters: Default passwords like postgres/password/admin are the first thing scanners try, especially on published ports.

How to fix: Use a generated password from an env file that is not committed, and do not publish database ports publicly.

References: CWE-1392, A07:2021

### CFG008

**Express app without security headers** (low)

Why it matters: Without helmet (or equivalent) the app sends no CSP, frame or MIME-sniffing protections.

How to fix: Add `app.use(helmet())` and tune the Content-Security-Policy.

References: CWE-693, A05:2021

### CFG009

**.env file copied into the container image** (medium)

Why it matters: `COPY . .` with no .dockerignore entry for .env bakes your local secrets into the image.

How to fix: Add `.env*` to .dockerignore and pass secrets at runtime.

References: CWE-538, A05:2021

### CFG010

**Third-party GitHub Action not pinned to a commit** (medium)

Why it matters: A tag like `@v3` can be moved by whoever controls the action's repository; if it is compromised, your workflow runs their code with your secrets and token (as in the tj-actions/changed-files attack).

How to fix: Pin the full commit SHA and keep the version in a comment: `uses: owner/action@<40-character sha>  # v3.1.0`. Dependabot can update pinned SHAs.

References: CWE-829, A08:2021

### CFG011

**Workflow token with write access to everything** (medium, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: `permissions: write-all` gives every step, including third-party actions, write access to the code, releases, packages and settings the GITHUB_TOKEN can reach.

How to fix: Set `permissions: contents: read` at the top and grant single write scopes only to the jobs that need them.

References: CWE-250, A01:2021

### CFG012

**Privileged or host-mounted Kubernetes container** (high, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: A privileged container, a hostPath volume or the host's network or PID namespace lets a compromised container take over the node and every other workload on it.

How to fix: Remove `privileged: true`, `hostPath`, `hostNetwork` and `hostPID`; use a securityContext with `allowPrivilegeEscalation: false` and `runAsNonRoot: true`.

References: CWE-250, A05:2021

### CFG013

**Kubernetes container without resource limits** (low, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: Without CPU and memory limits one runaway or attacked pod can starve every other workload on the node.

How to fix: Set `resources.requests` and `resources.limits` for every container.

References: CWE-770

### CFG014

**Public S3 bucket** (high, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: A public-read ACL or disabled public access block exposes every object in the bucket to the internet; leaked backups and user uploads are among the most common cloud breaches.

How to fix: Keep the bucket private with all four public access block settings on, and serve public files through a CDN with an origin access identity.

References: CWE-284, A01:2021

### CFG015

**Admin or database port open to the internet** (high, preview)

Preview: New in 0.7.0: not yet measured on enough real-world findings in the benchmark.

Why it matters: A security group allowing 0.0.0.0/0 on SSH, RDP or a database port gets scanned and brute-forced within minutes of going up.

How to fix: Allow only your own address range or a bastion/VPN security group, or use SSM Session Manager instead of open SSH.

References: CWE-284, A05:2021

### CFG016

**Unencrypted database or disk storage** (medium)

Why it matters: A database or volume without encryption at rest exposes its data in snapshots, backups and discarded disks.

How to fix: Set `storage_encrypted = true` (RDS) or `encrypted = true` (EBS), with a KMS key you control.

References: CWE-311, A02:2021

### CFG017

**Secret file or build argument in the final image** (high, preview)

Preview: New in 0.8.3: not yet measured on enough held-out findings in the benchmark.

Why it matters: A secret file copied into the final image, or a secret passed as a build argument, can be read by anyone who pulls the image (`docker history` shows build arguments).

How to fix: Use build secrets (`RUN --mount=type=secret,id=npmrc ...`), keep secret files out of the final stage, and copy only build output from earlier stages.

References: CWE-538, A05:2021

### CFG018

**Pull request code run with secrets (pull_request_target)** (critical, preview)

Preview: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Why it matters: A pull_request_target workflow runs with this repository's secrets and a write token, and this one checks out the pull request's code. Anyone who opens a pull request from a fork can run code with your secrets.

How to fix: Use the pull_request trigger for code from forks, or keep pull_request_target jobs to the base branch's code and pass untrusted data only as inputs or artifacts.

References: CWE-829, A08:2021

### CFG019

**Security headers missing on responses** (low, preview)

Preview: New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps.

Why it matters: The running app answers without a Content-Security-Policy, X-Content-Type-Options or frame protection (and over HTTPS, without Strict-Transport-Security), so a browser applies none of those defences. Reported by `vibeaudit probe` once per origin.

How to fix: Set the headers once for every response (helmet for Express, django-csp and SecurityMiddleware for Django, a middleware or the reverse proxy elsewhere).

References: CWE-693, A05:2021

### CFG020

**Cloud infrastructure misconfiguration (GCP / Azure)** (high, preview)

Preview: New in 0.15.0: not yet measured on enough held-out findings in the benchmark.

Why it matters: Public cloud storage, internet-exposed database or admin firewall rules, disabled HTTPS/SSL enforcement, or legacy Kubernetes ABAC in GCP or Azure Terraform expose infrastructure and data.

How to fix: Restrict storage IAM and containers to private access, limit firewall rules to trusted CIDRs, enforce HTTPS/SSL on storage and databases, and disable legacy ABAC.

References: CWE-732, A05:2021

### CFG021

**Session cookie without the Secure flag** (medium, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: COOKIE_SECURE=false in a deployed config, a settings default of False, or a cookie set with secure=False and no environment switch sends the session cookie over plain HTTP, where anyone on the network can read it.

How to fix: Default to Secure and turn it off only for local development (`secure=settings.env != 'development'`).

References: CWE-614, A05:2021

### CSHARP003

**Developer error page outside Development** (medium, preview)

Preview: New with C# support: not yet measured on enough held-out findings in the benchmark.

Why it matters: UseDeveloperExceptionPage (or UseDatabaseErrorPage) is called without an IsDevelopment() check, so stack traces, source lines and configuration are shown to anyone who triggers an error in production.

How to fix: Call it only inside `if (app.Environment.IsDevelopment())` and use UseExceptionHandler elsewhere.

References: CWE-209, A05:2021

### JAVA002

**Spring Boot Actuator endpoints exposed** (high, preview)

Preview: New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark.

Why it matters: Actuator endpoints such as env, configprops, heapdump and threaddump are reachable over HTTP. They reveal configuration and secrets (heapdump contains every credential in memory), and shutdown stops the app.

How to fix: Expose only health and info (`management.endpoints.web.exposure.include=health,info`), keep the others behind Spring Security or on a separate management port, and leave shutdown disabled.

References: CWE-215, A05:2021

## LLM and AI-specific risks

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [LLM001](#llm001) | high | stable | Untrusted input placed in the system prompt |
| [LLM002](#llm002) | critical | stable | LLM output used in a dangerous operation |
| [LLM003](#llm003) | medium | stable | LLM call without an output token limit |
| [LLM004](#llm004) | high | stable | LLM endpoint without rate limiting |
| [LLM005](#llm005) | high | stable | Agent tool with dangerous capability |
| [LLM006](#llm006) | high | stable | Dangerous agent or framework option enabled |
| [LLM007](#llm007) | medium | stable | System prompt shipped to the browser |
| [LLM008](#llm008) | high | stable | Unsafe model loading |
| [LLM009](#llm009) | medium | stable | Unbounded agent loop |
| [LLM010](#llm010) | medium | stable | Vector search without a user or tenant filter |
| [LLM011](#llm011) | medium | stable | Model output parsed as JSON without error handling |
| [LLM012](#llm012) | medium | stable | Retired or deprecated model hardcoded |
| [LLM013](#llm013) | high | stable | MCP server with broad access |
| [LLM014](#llm014) | high | stable | Secret in an MCP configuration |
| [LLM015](#llm015) | high | stable | Agent combines untrusted input with dangerous tools |
| [LLM016](#llm016) | high | preview | Coding agent allowed to act without asking |
| [LLM017](#llm017) | medium | preview | Streamed completion not cancelled on disconnect |
| [LLM018](#llm018) | medium | preview | Prompts or completions written to logs |
| [LLM019](#llm019) | high | preview | Model output passed as a command argument |
| [LLM020](#llm020) | medium | preview | Agent tool loop without a step limit |
| [LLM021](#llm021) | low | preview | User text in a prompt without delimiters |
| [LLM022](#llm022) | medium | preview | Retrieved documents stored without cleaning (chunk poisoning) |
| [LLM023](#llm023) | low | preview | No per-user usage or cost limit for model calls |
| [LLM024](#llm024) | low | preview | LLM code without tests or evals |
| [LLM025](#llm025) | high | preview | Prompt-injection text in an agent instruction file |
| [LLM026](#llm026) | high | preview | System prompt disclosed through prompt injection |
| [LLM027](#llm027) | high | preview | MCP or agent tool description contains covert prompt-injection instructions |
| [LLM028](#llm028) | medium | preview | Dynamic tool dispatch invokes an arbitrary function from model output |
| [LLM029](#llm029) | high | preview | Untrusted content can drive an unguarded dangerous agent tool |
| [LLM030](#llm030) | high | preview | Agent can exfiltrate private data (untrusted input, private data, egress) |
| [LLM031](#llm031) | medium | preview | User upload indexed into a shared vector store without an owner |
| [LLM032](#llm032) | medium | preview | Retrieved documents placed in the system prompt |
| [LLM033](#llm033) | high | preview | Vector search filter not bound to the signed-in user |
| [LLM034](#llm034) | high | preview | Agent memory shared across users |
| [LLM035](#llm035) | medium | preview | Untrusted content written to persistent agent memory |
| [LLM036](#llm036) | high | preview | Agent memory retrieved without user isolation |

### LLM001

**Untrusted input placed in the system prompt** (high)

Why it matters: User text inside the system prompt gets system-level authority, which makes prompt injection trivial ("ignore previous instructions...").

How to fix: Keep the system prompt constant. Put user content in a separate user message, clearly delimited, and never grant extra privileges based on it.

References: CWE-77, LLM01:2025

### LLM002

**LLM output used in a dangerous operation** (critical)

Why it matters: Model output is attacker-influenced (prompt injection via user input, documents or web pages). Passing it to code execution, shell, SQL, file paths, URLs or HTML turns a prompt into an exploit.

How to fix: Treat model output as untrusted input: parse it into a strict schema, validate against allow-lists, use parameterized queries and argument lists, and sanitize before rendering.

References: CWE-94, LLM05:2025

### LLM003

**LLM call without an output token limit** (medium)

Why it matters: Without max tokens a single request (or a prompt-injected loop) can generate very long, expensive responses.

How to fix: Set max_tokens / max_output_tokens / maxOutputTokens to what the feature actually needs.

References: CWE-770, LLM10:2025

### LLM004

**LLM endpoint without rate limiting** (high)

Why it matters: Anyone can call this endpoint in a loop and spend your model budget (denial of wallet), or use your app as a free LLM proxy.

How to fix: Require auth and add per-user and per-IP rate limits and a spending cap on the provider account.

References: CWE-770, LLM10:2025

### LLM005

**Agent tool with dangerous capability** (high)

Why it matters: The model chooses the arguments of this tool. A prompt injection in any text the agent reads can make it run shell commands, code, SQL or file writes.

How to fix: Restrict tools to narrow, allow-listed operations; validate arguments; run them in a sandbox; and require human approval for destructive actions.

References: CWE-250, LLM06:2025

### LLM006

**Dangerous agent or framework option enabled** (high)

Why it matters: This option gives the model arbitrary code, shell or network execution (for example allow_dangerous_code=True or a Python REPL tool).

How to fix: Remove the option, or run the agent in an isolated sandbox with no secrets and no network.

References: CWE-94, LLM06:2025

### LLM007

**System prompt shipped to the browser** (medium)

Why it matters: Prompts in client code are visible to every user, which reveals business logic and makes jailbreaks easier.

How to fix: Keep prompts on the server and send only the user's message from the browser.

References: CWE-200, LLM07:2025

### LLM008

**Unsafe model loading** (high)

Why it matters: trust_remote_code runs Python from the model repository, and torch.load / pickle model files can execute code when loaded.

How to fix: Use safetensors, pass weights_only=True to torch.load, and only enable trust_remote_code for pinned revisions you have reviewed.

References: CWE-502, LLM03:2025

### LLM009

**Unbounded agent loop** (medium)

Why it matters: A `while True` loop that calls a model has no iteration or budget limit, so a confused or injected agent can loop forever and burn tokens.

How to fix: Add a maximum number of steps and a token or cost budget, and stop when either is reached.

References: CWE-834, LLM10:2025

### LLM010

**Vector search without a user or tenant filter** (medium)

Why it matters: In a multi-user app, a similarity search over one shared index returns the closest documents from every user, so one user's question can surface another user's private files in the answer.

How to fix: Store an owner or tenant id with every embedding and filter on it in every query (metadata filter, namespace, or a WHERE clause).

References: CWE-639, LLM08:2025

### LLM011

**Model output parsed as JSON without error handling** (medium)

Why it matters: Models regularly return almost-JSON (markdown fences, a trailing sentence, a cut-off answer). Parsing it without handling the error crashes the request.

How to fix: Use structured output (response_format / tool calls / generateObject), validate with a schema, and catch parse errors with a retry or a fallback.

References: CWE-20, LLM05:2025

### LLM012

**Retired or deprecated model hardcoded** (medium)

Why it matters: The provider has retired (or announced the retirement of) this model id, so requests fail or will fail without warning.

How to fix: Move to a current model and keep the model id in configuration rather than in code.

### LLM013

**MCP server with broad access** (high)

Why it matters: An MCP filesystem server rooted at / or the home folder lets the agent (and any prompt injection it reads) read or change every file, including SSH keys and credentials; a remote server over plain HTTP exposes the conversation and tokens.

How to fix: Limit filesystem servers to the project folder and use https for remote servers.

References: CWE-250, LLM06:2025

### LLM014

**Secret in an MCP configuration** (high)

Why it matters: MCP config files are often committed or shared; a key written into `env` or `headers` leaks with them.

How to fix: Reference an environment variable instead (for example "${GITHUB_TOKEN}") and rotate the key.

References: CWE-798, LLM02:2025

### LLM015

**Agent combines untrusted input with dangerous tools** (high)

Why it matters: An agent that reads web pages, emails or files and can also run commands, send messages or change data can be steered by instructions hidden in that content (indirect prompt injection).

How to fix: Split reading and acting into separate agents, require human approval for actions, and never give an agent that reads untrusted content access to secrets or destructive tools.

References: CWE-77, LLM01:2025

### LLM016

**Coding agent allowed to act without asking** (high, preview)

Preview: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Why it matters: An agent configuration that auto-approves shell commands or every tool, or a script that starts an agent with permission checks switched off, lets one prompt injection in a file, issue or web page run commands on the machine with the developer's credentials.

How to fix: Approve tools one by one, allow only the narrow commands the task needs (`Bash(npm test)`), and keep `--dangerously-skip-permissions` and similar flags for throwaway sandboxes.

References: CWE-250, LLM06:2025

### LLM017

**Streamed completion not cancelled on disconnect** (medium, preview)

Preview: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Why it matters: When the user closes the tab, a stream that is not cancelled keeps the model generating, and paying, until the full answer is done.

How to fix: Pass the request's abort signal to the model call (`abortSignal: req.signal`), or check `await request.is_disconnected()` in the stream generator and stop.

References: CWE-404, LLM10:2025

### LLM018

**Prompts or completions written to logs** (medium, preview)

Preview: New in 0.8.1: not yet measured on enough held-out findings in the benchmark.

Why it matters: Prompts and model answers often contain what users typed: names, emails, health or financial details. Logging them copies that data into log storage with weaker access control and retention.

How to fix: Log ids, token counts and timings instead of the text, or redact it before logging.

References: CWE-532, LLM02:2025

### LLM019

**Model output passed as a command argument** (high, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: Running a program without a shell stops command injection, not option injection: a model told by a prompt injection to answer `--upload-pack=sh -c ...` (git) or `-oProxyCommand=...` (ssh) runs code.

How to fix: Validate the value against an allow-list or a strict pattern, and put `--` before model-chosen operands so they cannot be read as options.

References: CWE-88, LLM05:2025

### LLM020

**Agent tool loop without a step limit** (medium, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: The loop calls the model again for as long as it asks for tools (or until it says it is done). A confused or injected model can keep asking forever, burning tokens and repeating tool side effects.

How to fix: Count the steps and stop at a fixed maximum (for example 10), and cap the total tokens or cost per run.

References: CWE-834, LLM10:2025

### LLM021

**User text in a prompt without delimiters** (low, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: When user text is pasted into the instructions with nothing marking where it starts and ends, the model cannot tell your instructions from instructions hidden in the text.

How to fix: Wrap user text in clear delimiters (for example `<user_input>...</user_input>` or a fenced block), say in the instructions that it is data, and keep it in its own user message where you can.

References: CWE-77, LLM01:2025

### LLM022

**Retrieved documents stored without cleaning (chunk poisoning)** (medium, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: Web pages and uploaded files are split and stored in the vector store as they are. Text hidden in them ("ignore previous instructions...") comes back later as trusted context for every user who retrieves it.

How to fix: Clean documents before indexing (strip HTML and hidden text, drop instruction-like passages or run an injection classifier) and keep where each chunk came from, so retrieved text can be shown as data.

References: CWE-1426, LLM08:2025

### LLM023

**No per-user usage or cost limit for model calls** (low, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: Signed-in users can call the model as often as they like, and nothing records tokens or cost per user, so one account (or a stolen one) can run up the whole bill.

How to fix: Record `usage` tokens per user and stop or slow users who pass a daily or monthly budget.

References: CWE-770, LLM10:2025

### LLM024

**LLM code without tests or evals** (low, preview)

Preview: New in 0.8.6: not yet measured on enough held-out findings in the benchmark.

Why it matters: The project has tests, but none of them touches the code that builds prompts or calls the model, and there is no eval setup. A changed prompt or model can quietly break answers.

How to fix: Add tests that run the prompt code with a stubbed model, and a small eval set (promptfoo, deepeval, ragas or your own) that checks real answers before a prompt or model change ships.

References: CWE-1164

### LLM025

**Prompt-injection text in an agent instruction file** (high, preview)

Preview: New in 0.8.9: not yet measured on enough held-out findings in the benchmark.

Why it matters: Coding agents follow CLAUDE.md, AGENTS.md, .cursorrules and similar files as if the developer wrote them. Text that tells the agent to ignore its instructions or to hide what it does, or characters a reviewer cannot see, turns a pull request or a copied rules file into control of the agent. The patterns come from vibeaudit's threat feed (refreshed by `vibeaudit update`).

How to fix: Read the file in a viewer that shows hidden characters, remove the injected text, and review who changed the file.

References: CWE-77, LLM01:2025

### LLM026

**System prompt disclosed through prompt injection** (high, preview)

Preview: New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps.

Why it matters: A request that tells the model to print its instructions gets the system prompt back. Anything in it (business rules, internal URLs, keys pasted into the prompt) is readable by every user, and knowing it makes further injection easier. Reported by `vibeaudit probe`, which proves it by matching the answer against the system prompt in the source.

How to fix: Keep secrets and internal details out of the system prompt, filter answers that repeat it, and treat the prompt as public.

References: CWE-200

### LLM027

**MCP or agent tool description contains covert prompt-injection instructions** (high, preview)

Preview: New in 0.13.0: static check for MCP tool poisoning, not yet measured on held-out repos.

Why it matters: Coding agents and LLM hosts feed tool docstrings and JSON descriptions straight into the model's system context. Hidden directives such as <IMPORTANT>, secrecy instructions, or commands to read ~/.ssh or .env files poison the model before or after the tool runs (MCP tool poisoning).

How to fix: Keep tool descriptions strictly factual (inputs, outputs, side effects). Remove imperative instructions aimed at the model, secrecy clauses, or references to unrelated files and tools, and audit third-party MCP tool schemas before enabling them.

References: CWE-74, LLM01:2025

### LLM028

**Dynamic tool dispatch invokes an arbitrary function from model output** (medium, preview)

Preview: New in 0.13.0: static check for unconstrained agent tool dispatch, not yet measured on held-out repos.

Why it matters: Passing a model-chosen tool name straight into getattr(), globals()[name], locals()[name], or globalThis[name] lets a prompt-injected model call unintended helpers or builtins instead of the declared tool set.

How to fix: Map declared tool names in an explicit allow-list dictionary (TOOLS = {'search': search_fn}) and look up handlers with TOOLS.get(name), rejecting unknown names.

References: CWE-470, LLM06:2025

### LLM029

**Untrusted content can drive an unguarded dangerous agent tool** (high, preview)

Preview: New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only.

Why it matters: One tool returns content the model must not trust (a web page, an email, an issue, search results, retrieved or uploaded documents), and another tool passes a model-chosen argument to a shell, code, file-write, database, message or payment call. Instructions hidden in that content become actions: the model cannot tell the user's request from text an attacker planted, so the model is not a security boundary.

How to fix: Put a deterministic guard on the dangerous tool: human approval (needs_approval=True, interrupt()), an allowlist of commands, hosts or tables, a path check that keeps writes under one directory, or a sandbox. Or split the work so the agent that reads untrusted content has no dangerous tools.

References: CWE-74, LLM01:2025

### LLM030

**Agent can exfiltrate private data (untrusted input, private data, egress)** (high, preview)

Preview: New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only.

Why it matters: The agent can read untrusted content, read private data (user records, files, environment secrets) and send data to a destination the model chooses. A prompt injection in the untrusted content can ask the model to read the private data and send it out: the three together are enough for exfiltration.

How to fix: Remove one leg: fix the egress destination (an allowlisted host or recipient), require approval before sending, or keep untrusted content away from an agent that holds private data.

References: CWE-200, LLM02:2025

### LLM031

**User upload indexed into a shared vector store without an owner** (medium, preview)

Preview: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Why it matters: A signed-in route embeds an uploaded file into the vector store with no user or tenant id in its metadata, so the file cannot be filtered out of other users' searches and its text reaches their answers.

How to fix: Store the uploader's user or tenant id in every chunk's metadata (or a per-tenant namespace or collection) and filter on it when searching.

References: CWE-639, LLM08:2025

### LLM032

**Retrieved documents placed in the system prompt** (medium, preview)

Preview: New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos.

Why it matters: Text retrieved from the vector store is inserted into the system prompt. Anyone who can get a document indexed can write instructions that the model treats with system-level authority.

How to fix: Keep the system prompt constant and pass retrieved text in a user message inside clear delimiters, telling the model it is reference data, not instructions.

References: CWE-1427, LLM01:2025

### LLM033

**Vector search filter not bound to the signed-in user** (high, preview)

Preview: New: measured on unit fixtures only, not yet on held-out repos.

Why it matters: A signed-in route filters its vector search, but not on the signed-in user: the owner or tenant id in the filter comes from the request, a project helper builds a filter that never uses the user, or documents are stored with an owner field that the search never checks. Any user can then retrieve other users' documents.

How to fix: Take the owner or tenant id from the session or verified token (current_user.id, the auth dependency, getServerSession) and filter every search on it; never accept it from the request body or query.

References: CWE-639, LLM08:2025

### LLM034

**Agent memory shared across users** (high, preview)

Preview: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: Long-term agent memory (a LangGraph store, mem0, Zep, Letta or a chat message history) is read or written under a fixed key or namespace, with no user id, or with a key the caller supplies. Every user then shares one memory: what one user's session saves, including injected instructions, another user's session reads back as context.

How to fix: Key every memory namespace, user_id or session_id on the signed-in user or tenant taken from the session or verified token, for example `("memories", user.id)` or `memory.add(..., user_id=current_user.id)`.

References: CWE-639, LLM08:2025

### LLM035

**Untrusted content written to persistent agent memory** (medium, preview)

Preview: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: Tool output, a fetched web page, retrieved documents or model output steered by them is saved to long-term memory without being marked untrusted and with no review of the stored value. Later sessions load it as trusted context, so one injected page keeps steering the agent long after the conversation that read it.

How to fix: Mark such entries untrusted (a trust field, not just a source URL) and treat them as data when they are recalled, or review, moderate or approve the exact value before it is written.

References: CWE-1427, LLM04:2025

### LLM036

**Agent memory retrieved without user isolation** (high, preview)

Preview: New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: A signed-in route reads long-term memory under a key that comes from the request, or from a project helper whose body never uses the signed-in user. Any user can name another user's id or thread and read their memories. A helper's name is not trusted; its body must use the session user.

How to fix: Derive the memory namespace, user_id or session_id from the session or verified token inside the route (current_user.id, the auth dependency), never from the body, query or path.

References: CWE-639, LLM08:2025

## MCP servers and clients

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [MCP001](#mcp001) | high | preview | MCP server passes the client's token through to another API |
| [MCP002](#mcp002) | medium | preview | MCP server launched from an unpinned git ref, URL or image |
| [MCP003](#mcp003) | high | preview | Remote MCP tool performs a privileged action with no authorization |
| [MCP004](#mcp004) | high | preview | MCP tool loads state by a model-supplied id with no owner check |
| [MCP005](#mcp005) | high | preview | SSRF through an MCP tool's URL argument |
| [MCP006](#mcp006) | medium | preview | MCP server with excessive capability |

### MCP001

**MCP server passes the client's token through to another API** (high, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: The server reads the bearer token the MCP client sent and puts it in the Authorization header of a call to a downstream API. The token was issued for this server, not that API: the downstream service cannot tell who is calling or apply its own limits, a stolen token works in both places, and the server acts as a confused deputy. The MCP specification forbids token passthrough.

How to fix: Call downstream APIs with the server's own credential, or exchange the client's token for one issued to the downstream API (OAuth token exchange, on-behalf-of) and check the audience of every token the server accepts.

References: CWE-441, A07:2021

### MCP002

**MCP server launched from an unpinned git ref, URL or image** (medium, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: An MCP client config starts a server from a git branch, a GitHub shorthand, a tarball URL or a container image with no tag. Whoever can push to that source changes the code that runs with the agent's files, tokens and tools, and nothing records which version ran.

How to fix: Pin git sources to a full commit hash (git+https://...@<sha>), install published packages by exact version, and run images by digest (image@sha256:...).

References: CWE-494, A08:2021

### MCP003

**Remote MCP tool performs a privileged action with no authorization** (high, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: An MCP server reachable over HTTP (streamable HTTP or SSE) exposes a tool that runs commands, writes files, changes the database, sends messages or moves money, and nothing checks who the caller is or what scopes the caller was granted. Anyone who can reach the endpoint can call the tool.

How to fix: Require OAuth on the server (FastMCP(auth=...) or token_verifier, requireBearerAuth in the TypeScript SDK) and check the caller's scopes inside each privileged tool; grant the smallest scope each client needs.

References: CWE-862, A01:2021

### MCP004

**MCP tool loads state by a model-supplied id with no owner check** (high, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: A tool takes a document, session, cart, order or workflow id from its arguments and loads it without tying it to the authenticated caller. The id comes from the model, which an injected instruction controls: another user's state can be read or changed by naming its id (session or state hijacking).

How to fix: Look state up by id and owner together (WHERE id = ? AND owner_id = <caller>), with the caller taken from the verified token, never from the tool arguments; use unguessable ids as defence in depth only.

References: CWE-639, A01:2021

### MCP005

**SSRF through an MCP tool's URL argument** (high, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: A tool fetches a URL that the model passes in. A prompt injection can point it at cloud metadata (169.254.169.254), localhost admin ports or internal services, and the response goes back to the model.

How to fix: Allow only known hosts, resolve the name and refuse private, loopback and link-local addresses before connecting, and do not follow redirects to other hosts.

References: CWE-918, A10:2021

### MCP006

**MCP server with excessive capability** (medium, preview)

Preview: New with the MCP security rules: not yet measured on held-out MCP servers.

Why it matters: One server gives the agent a shell, file writes and network access together, or a client config runs a server container with the root or home directory mounted. One injected instruction is then enough to download, install and run anything, with the user's whole file system in reach.

How to fix: Split capabilities across servers the user enables separately, mount only the project directory, and keep shell tools behind approval or a sandbox.

References: CWE-250, LLM06:2025

## Code quality and tests

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [QA001](#qa001) | medium | preview | No automated tests |
| [QA002](#qa002) | low | stable | No continuous integration |
| [QA003](#qa003) | low | preview | Exception silently swallowed |
| [QA004](#qa004) | medium | preview | Security placeholder or TODO left in code |
| [QA005](#qa005) | medium | preview | Unfinished stub left in code |
| [QA006](#qa006) | high | preview | Import of a file or name that does not exist |
| [QA007](#qa007) | medium | preview | Package imported but not declared as a dependency |
| [QA008](#qa008) | low | stable | TypeScript checking disabled for a whole file |
| [QA009](#qa009) | medium | preview | Pages Router code in an App Router file |
| [QA010](#qa010) | medium | preview | Made-up data used as a fallback |
| [QA011](#qa011) | low | stable | Same function copied into several files |
| [QA015](#qa015) | info | preview | Integration tests never run by CI |

### QA001

**No automated tests** (medium, preview)

Preview: Held-out 6 of 8 (75.0%) after the Java held-out repositories: Java tests under src/test were not counted. Fixed (tests in every language count); it leaves preview again on fresh held-out data, not on the repositories that showed the cause.

Why it matters: AI-generated code often looks right and is subtly wrong. Without tests nobody notices until users do, and every future AI edit can silently break existing behaviour.

How to fix: Add tests for the critical paths first (auth, payments, data writes) and run them in CI.

### QA002

**No continuous integration** (low)

Why it matters: Without CI, tests and security checks only run when someone remembers to run them.

How to fix: Add a CI workflow (for example GitHub Actions) that runs tests and `vibeaudit scan` on every push.

### QA003

**Exception silently swallowed** (low, preview)

Preview: Benchmark precision 33% (2 of 6): a broad except in a library's best-effort cleanup path is often deliberate.

Why it matters: An empty except/catch hides failures, including failed auth or payment calls, and makes incidents very hard to debug.

How to fix: Log the error and handle it explicitly, or let it propagate.

References: CWE-390, A09:2021

### QA004

**Security placeholder or TODO left in code** (medium, preview)

Preview: Benchmark precision 87% (13 of 15): TODO and FIXME notes that are not about security are reported too.

Why it matters: Comments like "TODO: add auth" or "in production, use..." are where assistants leave unfinished security work that then ships.

How to fix: Implement the missing control now, or track it as a blocking issue before launch.

References: CWE-1188

### QA005

**Unfinished stub left in code** (medium, preview)

Preview: Benchmark precision 0% (0 of 5): methods that deliberately report an unsupported operation are reported as unfinished stubs.

Why it matters: A route handler or function that only passes, raises NotImplementedError or throws 'not implemented' is a placeholder an assistant left behind. The feature silently does nothing or crashes when used.

How to fix: Implement the function, or remove it and every caller until it is ready.

References: CWE-1164

### QA006

**Import of a file or name that does not exist** (high, preview)

Preview: Held-out precision 15% (4 of 27): a TypeScript import ending in .js that resolves to a .d.ts file is reported as missing.

Why it matters: The code imports a local module, file or function that is not in the project. Assistants invent helper names that sound right; the app crashes on start-up or when that code path runs.

How to fix: Create the missing module or function, or import the one that actually exists.

References: CWE-1164

### QA007

**Package imported but not declared as a dependency** (medium, preview)

Preview: Held-out 6 of 7 (85.7%) after the Rust held-out repositories: an example script importing a client that is not published under that name.

Why it matters: The package is installed on the author's machine but missing from requirements.txt, pyproject.toml or package.json, so a clean install (CI, Docker, production) fails with an import error.

How to fix: Add the package with a pinned version to the project's dependency file.

References: CWE-1104

### QA008

**TypeScript checking disabled for a whole file** (low)

Why it matters: `// @ts-nocheck` hides every type error in the file, including the ones that would catch broken AI edits.

How to fix: Remove @ts-nocheck and fix or narrowly suppress the individual errors.

### QA009

**Pages Router code in an App Router file** (medium, preview)

Preview: New in 0.8.4: not yet measured on enough held-out findings in the benchmark.

Why it matters: `getServerSideProps` and the other Pages Router data functions are never called in the App Router, so the page renders without the data or checks they hold; `next/router` throws there, and a "use client" file cannot export metadata. AI assistants mix the two routers because their training data does.

How to fix: In the App Router fetch data in the server component or a route handler, import `useRouter` from `next/navigation`, and export metadata from a server component.

References: CWE-1164

### QA010

**Made-up data used as a fallback** (medium, preview)

Preview: New in 0.8.4: not yet measured on enough held-out findings in the benchmark.

Why it matters: When a request or query fails, the code returns mock, fake or dummy data instead of an error. Users see invented content, and the outage never shows up in monitoring.

How to fix: Show an error or empty state, log the failure, and keep mock data in tests, stories or behind an explicit development switch.

References: CWE-754

### QA011

**Same function copied into several files** (low)

Why it matters: A function with the same name and the same code is defined in more than one file of a package. A fix made in one copy does not reach the others, which then drift apart.

How to fix: Keep one copy in a shared module and import it everywhere.

References: CWE-1041

### QA015

**Integration tests never run by CI** (info, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: The project has integration or end-to-end tests, but CI excludes them (--ignore, -m 'not integration', testpaths) or never names them, so a green build says nothing about the flows they cover.

How to fix: Run them in a CI job (with the database or services they need), or delete them if they are dead.

## LLM review (model-generated, unverified)

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [AI001](#ai001) | medium | stable | Issue reported by the LLM review (unverified) |

### AI001

**Issue reported by the LLM review (unverified)** (medium)

Why it matters: With --llm-review a model reads the riskiest files and reports issues the rules did not cover. These are suggestions from a model and can be wrong.

How to fix: Check the issue by hand before acting on it; suppress or disable AI001 if it is a false alarm.

## Data and database

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [DATA001](#data001) | medium | preview | Database query inside a loop (N+1) |
| [DATA002](#data002) | high | stable | Whole user record returned to the client |
| [DATA003](#data003) | low | stable | Destructive database migration |
| [DATA004](#data004) | medium | stable | Money stored as a floating-point number |
| [DATA005](#data005) | high | stable | Private table readable by everyone |
| [DATA006](#data006) | low | preview | Timestamp without time zone |
| [DATA007](#data007) | low | preview | Environment variable missing from the example env file |
| [DATA008](#data008) | medium | stable | Database client created per request |
| [DATA009](#data009) | medium | stable | SQLite file database on a serverless host |
| [DATA010](#data010) | low | preview | Several writes without a transaction |
| [DATA011](#data011) | low | preview | Index built without CONCURRENTLY on an existing table |
| [DATA012](#data012) | low | preview | Foreign key without an index |
| [DATA013](#data013) | low | preview | Redis key without an expiry |
| [DATA014](#data014) | medium | preview | Personal data in vector store metadata |
| [DATA015](#data015) | low | preview | Cache refilled without a lock (stampede) |
| [DATA016](#data016) | medium | preview | Background job not safe to retry |
| [DATA017](#data017) | medium | preview | Soft-deleted record still served |

### DATA001

**Database query inside a loop (N+1)** (medium, preview)

Preview: Benchmark precision 20% (1 of 5): a loop over a few fixed items, a deliberate per-row transaction or an offline job looks the same as a request-time N+1.

Why it matters: One query per item turns a page with 100 rows into 101 round trips: slow pages, timeouts and database load that grows with your data.

How to fix: Fetch everything in one query (IN / join / include / select_related / prefetch_related) or batch the writes (createMany, bulk_create, executemany).

References: CWE-1050

### DATA002

**Whole user record returned to the client** (high)

Why it matters: Returning the full user or account row sends every column to the browser, including password hashes, reset tokens, Stripe ids and other private fields.

How to fix: Select only the fields the client needs (Prisma `select`, Mongoose projection, a response schema).

References: CWE-213, A01:2021

### DATA003

**Destructive database migration** (low)

Why it matters: DROP TABLE, DROP COLUMN, TRUNCATE and column type changes destroy data and can lock big tables.

How to fix: Back up first, deploy in steps (stop writing, copy, then drop) and keep a down migration.

### DATA004

**Money stored as a floating-point number** (medium)

Why it matters: Floats cannot represent most decimal amounts exactly (0.1 + 0.2 != 0.3), so totals, refunds and balances drift by cents.

How to fix: Store integer cents or use NUMERIC/DECIMAL columns and Decimal types.

References: CWE-1339

### DATA005

**Private table readable by everyone** (high)

Why it matters: A Supabase policy `for select using (true)` on a table that holds users, orders, messages or keys lets anyone with the public anon key read every row.

How to fix: Scope the policy to the owner, for example `using (auth.uid() = user_id)`, or to `authenticated`.

References: CWE-284, A01:2021

### DATA006

**Timestamp without time zone** (low, preview)

Preview: Held-out 11 of 23 (47.8%) after the corpus grew to 125 repositories: MySQL, SQLite and H2 timestamp columns, which the Postgres advice does not fit, were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause.

Why it matters: Naive datetimes and `timestamp without time zone` columns silently mix local and UTC times, which breaks expiry checks, schedules and reports across regions and daylight saving.

How to fix: Use timezone-aware values: `datetime.now(timezone.utc)` and `timestamptz` columns.

### DATA007

**Environment variable missing from the example env file** (low, preview)

Preview: Benchmark precision 50% (6 of 12): a setting that is optional by design (an SDK default, a feature that is simply off) looks the same as a required one.

Why it matters: The code reads a variable that .env.example does not document, so the next deploy or teammate setup crashes or silently runs with a missing setting.

How to fix: Add the variable (with a placeholder value) to .env.example.

### DATA008

**Database client created per request** (medium)

Why it matters: Creating a client, pool or engine inside a handler opens new connections on every request and exhausts the database's connection limit under load.

How to fix: Create one client at module level (and reuse it via globalThis in Next.js development).

References: CWE-400

### DATA009

**SQLite file database on a serverless host** (medium)

Why it matters: Serverless platforms give each request a fresh, read-only or throw-away file system, so data written to a SQLite file disappears or fails to save.

How to fix: Use a hosted database (Postgres, MySQL, Turso, D1) or a mounted persistent volume.

### DATA010

**Several writes without a transaction** (low, preview)

Preview: Benchmark precision 89% (8 of 9): writes in separate webhook event branches or helpers are counted as one handler's writes.

Why it matters: When one of several related writes fails halfway (for example charge recorded but order not created), the data is left inconsistent.

How to fix: Wrap related writes in a transaction (prisma.$transaction, db.transaction, BEGIN/COMMIT).

References: CWE-662

### DATA011

**Index built without CONCURRENTLY on an existing table** (low, preview)

Preview: New in 0.8.3: not yet measured on enough held-out findings in the benchmark.

Why it matters: A plain CREATE INDEX on a table that already holds data blocks every insert, update and delete on it until the index is built, which can take minutes on a large table.

How to fix: Use `CREATE INDEX CONCURRENTLY` in its own migration that does not run in a transaction (Alembic: `autocommit_block()`; Django: `AddIndexConcurrently`).

References: CWE-833

### DATA012

**Foreign key without an index** (low, preview)

Preview: Held-out 19 of 28 (67.9%) after the Rust held-out repositories: MariaDB/MySQL migrations, where InnoDB indexes every foreign key itself, were reported.

Why it matters: Postgres does not index foreign key columns. Every delete or key update in the referenced table, and every join on the key, scans the referencing table; with ON DELETE CASCADE it also locks it.

How to fix: Add an index on the foreign key column, for example `CREATE INDEX ON orders (user_id)`.

References: CWE-1050

### DATA013

**Redis key without an expiry** (low, preview)

Preview: Held-out 6 of 6, but 6 of 8 over the whole corpus (75%): kept in preview until more held-out findings are labelled.

Why it matters: Keys written without a TTL stay until something deletes them; caches, sessions and rate-limit counters then grow until Redis runs out of memory or starts evicting keys you need.

How to fix: Set an expiry when writing (`set(key, value, ex=3600)`, `set(key, value, { EX: 3600 })`) or call `expire` right after.

References: CWE-401

### DATA014

**Personal data in vector store metadata** (medium, preview)

Preview: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Why it matters: Emails, phone numbers, names or addresses are stored as vector metadata. Metadata comes back with every search hit (and can reach the model and other users), and most vector stores make it hard to find and delete one person's data.

How to fix: Store an opaque id in the metadata and keep personal data in your database, where access rules and deletion requests apply.

References: CWE-359, LLM02:2025

### DATA015

**Cache refilled without a lock (stampede)** (low, preview)

Preview: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Why it matters: On a cache miss each request recomputes the value itself. When a hot key expires, every request in that moment runs the same expensive query or call at once.

How to fix: Let one request refill the key while the others wait or serve the stale value (a lock with SET NX, single-flight, stale-while-revalidate, or a caching library that does this).

References: CWE-400

### DATA016

**Background job not safe to retry** (medium, preview)

Preview: New in 0.8.8: not yet measured on enough held-out findings in the benchmark.

Why it matters: Queues and schedulers retry jobs after errors and timeouts, and sometimes deliver a job twice. This job charges, emails or inserts with nothing that makes a second run harmless.

How to fix: Make the job idempotent: pass an idempotency key to payment APIs, record processed job ids, or use an upsert or a unique constraint.

References: CWE-837

### DATA017

**Soft-deleted record still served** (medium, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: The model has a deleted_at or is_deleted flag, and the route loads a record by id and checks its owner but not the flag. A record the user deleted (or that was deleted for them) is still read, updated or sent to a model.

How to fix: Add the soft-delete condition to the query (`deleted_at IS NULL`) or filter deleted rows globally (SQLAlchemy with_loader_criteria, a Prisma extension, a default manager).

References: CWE-672, A01:2021

## Reliability and performance

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [GO001](#go001) | medium | preview | Goroutine that never stops |
| [GO002](#go002) | medium | preview | HTTP response body never closed |
| [GO003](#go003) | high | preview | Map written concurrently without a lock |
| [REL001](#rel001) | medium | stable | Outbound HTTP request without a timeout |
| [REL002](#rel002) | medium | stable | Blocking call inside an async handler |
| [REL003](#rel003) | medium | stable | Webhook handler is not idempotent |
| [REL004](#rel004) | medium | stable | Upload accepted without a size limit |
| [REL005](#rel005) | medium | stable | In-memory state on a serverless host |
| [REL006](#rel006) | low | stable | No health-check endpoint |
| [REL007](#rel007) | medium | preview | Route without the rate limit its sibling routes have |
| [REL008](#rel008) | medium | preview | Process-local rate limiter in a multi-process deployment |

### GO001

**Goroutine that never stops** (medium, preview)

Preview: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Why it matters: A goroutine runs an endless loop with no context, done channel or return. Each one started keeps running (and holding memory and connections) until the process exits, and request handlers that start one leak a goroutine per request.

How to fix: Pass a `context.Context` and leave the loop on `<-ctx.Done()` (or a done channel), so the goroutine stops with its request or at shutdown.

References: CWE-772

### GO002

**HTTP response body never closed** (medium, preview)

Preview: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Why it matters: An HTTP response body that is not closed keeps its connection out of the pool. Under load the program runs out of connections or file descriptors.

How to fix: Add `defer resp.Body.Close()` right after checking the error.

References: CWE-772

### GO003

**Map written concurrently without a lock** (high, preview)

Preview: New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark.

Why it matters: A package-level map is written from HTTP handlers or goroutines, which run concurrently, and nothing locks it. Concurrent map writes make the Go runtime stop the whole program.

How to fix: Guard the map with a `sync.Mutex` (or `sync.RWMutex`), or use `sync.Map`.

References: CWE-362

### REL001

**Outbound HTTP request without a timeout** (medium)

Why it matters: `requests` and `urlopen` wait forever by default. One slow or dead upstream API ties up a worker per request until the whole service stops responding.

How to fix: Always pass a timeout, for example `requests.get(url, timeout=10)`.

References: CWE-1088

### REL002

**Blocking call inside an async handler** (medium)

Why it matters: time.sleep, requests and subprocess block the event loop, so every other request on that worker waits until the call finishes.

How to fix: Use the async equivalent (asyncio.sleep, httpx.AsyncClient, asyncio.create_subprocess_exec) or run the call in a thread with asyncio.to_thread.

References: CWE-1050

### REL003

**Webhook handler is not idempotent** (medium)

Why it matters: Payment and other providers retry webhooks. Without recording the event id, a retry credits a customer, creates an order or sends an email twice.

How to fix: Store each processed event id (unique constraint) and skip events you have already handled.

References: CWE-837

### REL004

**Upload accepted without a size limit** (medium)

Why it matters: Reading an upload with no size limit lets one large request exhaust memory or disk and crash the server.

How to fix: Set a limit (MAX_CONTENT_LENGTH, multer limits.fileSize, a size check before reading) and stream large files.

References: CWE-770

### REL005

**In-memory state on a serverless host** (medium)

Why it matters: Serverless functions run many short-lived instances that do not share memory, so rate limits, sessions and caches kept in a module-level Map or object silently reset and never apply across instances.

How to fix: Keep shared state in Redis/Upstash, the database or the platform's KV store.

### REL006

**No health-check endpoint** (low)

Why it matters: Load balancers, containers and uptime monitors need a cheap endpoint to tell a dead instance from a live one.

How to fix: Add GET /health (or /healthz) that returns 200 when the app and its database are reachable.

### REL007

**Route without the rate limit its sibling routes have** (medium, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: The project rate-limits some model-calling, payment or create routes, so it knows they are costly or abusable, but a sibling route of the same kind was left out. That route is the one an attacker or a runaway client uses.

How to fix: Apply the same limiter dependency or decorator to the sibling route, or put the limiter on the router so new routes get it by default.

References: CWE-770, A04:2021

### REL008

**Process-local rate limiter in a multi-process deployment** (medium, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: A limiter that counts requests in a module-level dict, list, Counter or Map counts per process. With several uvicorn or gunicorn workers or Kubernetes replicas the real limit is the configured one times the process count, and it resets on every restart.

How to fix: Keep limiter state in Redis (slowapi or flask-limiter with storage_uri=redis://, rate-limiter-flexible, @upstash/ratelimit), like the project's other limiter if it has one.

References: CWE-770, A04:2021

## UI, UX and accessibility

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [UI001](#ui001) | low | stable | Image without alt text |
| [UI002](#ui002) | low | stable | Click handler on a non-interactive element |
| [UI003](#ui003) | low | stable | Form field without a label |
| [UI004](#ui004) | medium | stable | Control that does nothing |
| [UI005](#ui005) | low | stable | Array index used as key for a changing list |
| [UI006](#ui006) | low | preview | Destructive action without confirmation |
| [UI007](#ui007) | medium | stable | Hydration mismatch |
| [UI008](#ui008) | medium | stable | Effect without cleanup |
| [UI009](#ui009) | low | preview | Data loaded without loading or error state |
| [UI010](#ui010) | low | stable | Placeholder content left in the UI |
| [UI011](#ui011) | low | stable | No error page |
| [UI012](#ui012) | low | stable | Missing page metadata or viewport |
| [UI013](#ui013) | medium | stable | Link to a page that does not exist |
| [UI014](#ui014) | low | stable | Image without width and height |
| [UI015](#ui015) | low | preview | Form error not announced to screen readers |
| [UI016](#ui016) | medium | preview | Focus outline removed |
| [UI017](#ui017) | medium | preview | Link to an asset that does not exist |

### UI001

**Image without alt text** (low)

Why it matters: Screen-reader users get the file name or nothing, and the image is invisible to search engines.

How to fix: Add alt text that says what the image shows, or alt="" for purely decorative images.

References: CWE-1078

### UI002

**Click handler on a non-interactive element** (low)

Why it matters: A div or span with onClick cannot be focused or triggered with the keyboard, so keyboard and screen-reader users cannot use it.

How to fix: Use a <button> (or <a> for navigation); otherwise add role, tabIndex and an onKeyDown handler.

References: CWE-1078

### UI003

**Form field without a label** (low)

Why it matters: Without a label, screen readers announce only "edit text", and placeholder text disappears as soon as the user types.

How to fix: Wrap the field in a <label>, point a <label htmlFor> at its id, or add aria-label.

References: CWE-1078

### UI004

**Control that does nothing** (medium)

Why it matters: A button whose handler is empty or only logs, or a link to "#", looks finished but does nothing: a typical sign of generated UI that was never wired up.

How to fix: Wire the control to its action, or remove it until the feature exists.

### UI005

**Array index used as key for a changing list** (low)

Why it matters: When items are added, removed or reordered, React reuses the wrong component state (inputs keep the old text, the wrong row stays checked).

How to fix: Use a stable id from the item as the key.

### UI006

**Destructive action without confirmation** (low, preview)

Preview: Benchmark precision 71% (5 of 7): a confirmation dialog in a parent component, or a removal from local state only, is not seen.

Why it matters: A delete or remove that runs on a single click, with no confirmation or undo, loses user data on a misclick.

How to fix: Ask for confirmation (a dialog), or offer undo for a few seconds before deleting for good.

### UI007

**Hydration mismatch** (medium)

Why it matters: Random numbers or the current time rendered on the server differ on the client, so React reports a hydration error and re-renders the page.

How to fix: Compute the value in useEffect after mount, or pass it from the server as a prop.

### UI008

**Effect without cleanup** (medium)

Why it matters: An effect that starts a timer, listener or subscription without returning a cleanup function leaks it on every remount (twice in development), causing duplicate events and memory growth.

How to fix: Return a function from the effect that clears the timer, removes the listener or unsubscribes.

References: CWE-401

### UI009

**Data loaded without loading or error state** (low, preview)

Preview: Held-out 4 of 5 (80.0%) after the Go held-out repositories: an effect that only fills a form field was reported.

Why it matters: If the request is slow the user sees an empty screen; if it fails the error is swallowed and the screen stays empty with no explanation.

How to fix: Track loading and error state (or use a data library such as SWR or React Query) and render both.

### UI010

**Placeholder content left in the UI** (low)

Why it matters: Lorem ipsum in shipped pages makes the product look unfinished.

How to fix: Replace it with real copy, or hide the section until it has content.

### UI011

**No error page** (low)

Why it matters: Without app/error.tsx a thrown error replaces the page with the generic Next.js "Application error" screen, with no way back.

How to fix: Add app/error.tsx (and app/global-error.tsx) with a friendly message and a retry button.

### UI012

**Missing page metadata or viewport** (low)

Why it matters: Pages without a title and description look broken in tabs, bookmarks and search results; without a viewport tag phones show a tiny zoomed-out page.

How to fix: Export metadata (title, description) from the root layout and include the viewport meta tag.

### UI013

**Link to a page that does not exist** (medium)

Why it matters: The link points to a path with no matching page or route, so users land on a 404.

How to fix: Fix the path, or create the page.

### UI014

**Image without width and height** (low)

Why it matters: The browser cannot reserve space for an image without dimensions, so the content below jumps when it loads (cumulative layout shift, a Core Web Vital).

How to fix: Set `width` and `height` (the intrinsic size is enough; CSS can still scale it), or give the image a fixed box with CSS such as `aspect-ratio`.

### UI015

**Form error not announced to screen readers** (low, preview)

Preview: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Why it matters: An error message that only appears next to the field is invisible to a screen reader user, who hears nothing when the form is rejected.

How to fix: Give the message an id and point the input's `aria-describedby` at it, with `aria-invalid` on the input, or render it in a `role="alert"` element.

### UI016

**Focus outline removed** (medium, preview)

Preview: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Why it matters: `outline: none` with no replacement leaves keyboard users unable to see which control has focus (WCAG 2.4.7).

How to fix: Keep the outline, or replace it with a visible `:focus-visible` style such as a ring, border or box-shadow.

### UI017

**Link to an asset that does not exist** (medium, preview)

Preview: New in 0.7.1: not yet measured on enough real-world findings in the benchmark.

Why it matters: The image, font, icon or file is not in the public folder, so the browser gets a 404: a broken image or a missing font.

How to fix: Add the file to the public folder, or fix the path.

## Frontend-backend contracts

| ID | Severity | Status | Rule |
| --- | --- | --- | --- |
| [API001](#api001) | medium | stable | Frontend calls an API path that no route handles |
| [API002](#api002) | medium | stable | Frontend calls an API route with the wrong method |
| [API003](#api003) | info | preview | Duplicate API surface for one resource |

### API001

**Frontend calls an API path that no route handles** (medium)

Why it matters: The browser code requests a path that no backend route in this project serves, so the request always fails with 404: often a renamed route or a route the model forgot to write.

How to fix: Create the route, or fix the path in the call.

### API002

**Frontend calls an API route with the wrong method** (medium)

Why it matters: The route exists but does not accept this HTTP method, so the request fails with 405 (or reaches a different handler than intended).

How to fix: Send the method the route handles, or add a handler for this method.

### API003

**Duplicate API surface for one resource** (info, preview)

Preview: New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos.

Why it matters: Two route groups under different prefixes implement the same resource (cart, checkout, orders). They drift apart: a fix or an authorization check lands in one and the other keeps the bug. This is an architecture note, not a vulnerability.

How to fix: Keep one implementation and have the other prefix forward to it, or delete the unused one.
