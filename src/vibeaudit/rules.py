"""The rule catalog: every check vibeaudit can report, with why it matters and how to fix it."""
from __future__ import annotations

import dataclasses
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

CATEGORIES = {
    "secrets": "Secrets",
    "supply-chain": "Dependencies and supply chain",
    "backend": "Backend security",
    "frontend": "Frontend security",
    "auth": "Authentication and authorization",
    "config": "Configuration and deployment",
    "llm": "LLM and AI-specific risks",
    "mcp": "MCP servers and clients",
    "quality": "Code quality and tests",
    "llm-review": "LLM review (model-generated, unverified)",
    "data": "Data and database",
    "reliability": "Reliability and performance",
    "ui": "UI, UX and accessibility",
    "contracts": "Frontend-backend contracts",
    "custom": "Custom rules (plugins)",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    why: str
    fix: str
    cwe: str = ""
    owasp: str = ""
    asi: str = ""  # OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10), filled from AGENTIC below
    # A preview rule is reported but does not count toward --fail-on or the score (unless --include-preview).
    # See STABILITY.md: new rules start as preview, and a rule can be moved back to preview with a reason.
    preview: bool = False
    preview_reason: str = ""
    # A preview rule for a bug class where a miss costs more than a false alarm (injection, XSS): its findings
    # still count toward --fail-on and the score unless --no-gate-severe-preview. See STABILITY.md.
    gates_in_preview: bool = False
    # experimental | preview | stable | deprecated; filled below from `preview`, `deprecated` and the evidence snapshot
    maturity: str = ""
    deprecated: bool = False  # keeps its ID reserved; see STABILITY.md


LEVELS = ("experimental", "preview", "stable", "deprecated")
MIN_LABELLED = 5  # a rule is measured once this many of its held-out findings are labelled
PROMOTION_PRECISION = 0.9
CRITICAL_TARGET = 30  # labelled held-out findings a critical rule aims for (30 to 50), beyond the bar of MIN_LABELLED
# the evidence behind a stable rule, from the snapshot: a promotion record, held-out data that meets the bar today, or
# neither (stable before promotion records were kept, and not yet revalidated on fresh held-out findings)
EVIDENCE_STATES = ("promoted", "held-out", "legacy-evidence")


NEW_SEMANTIC = "New with the semantic engine hardening rules: measured on paired regression fixtures only, not yet on held-out repos."
NEW_CTL = "New with the hallucinated-control and security test-quality rules: measured on unit fixtures only, not yet on held-out repos."
NEW_MEMORY = "New with the agent memory rules: measured on unit fixtures only, not yet on held-out repos."
NEW_MCP = "New with the MCP security rules: not yet measured on held-out MCP servers."
NEW_IN_AUTHZ = "New in 0.29.0 (object-level authorization and RAG isolation): not yet measured on held-out repos."
NEW_TRUST = "New with the trust-boundary rules: measured on unit fixtures and the voice ground-truth set only, not yet on held-out repos."
NEW_VOICE = "New with the voice-AI rules: measured on unit fixtures and an external voice set labelled by one person, not yet independently re-labelled."
NEW_SUPPLY = "New with the SBOM and supply-chain checks: measured on unit fixtures only, not yet on held-out repos."
NEW_LOGIC = "New with the logic-flaw rules: measured on unit fixtures and one audited set of apps only, not yet on held-out repos."
NEW_REVIEW = "New with the review-gap rules: measured on unit fixtures only, not yet on held-out repos."
NEW_IN_0160 ="New in 0.16.0: not yet measured on enough held-out findings in the benchmark."
NEW_IN_0150 = "New in 0.15.0: not yet measured on enough held-out findings in the benchmark."
NEW_JVM = "New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark."
NEW_IN_089 = "New in 0.8.9: not yet measured on enough held-out findings in the benchmark."
NEW_IN_0100 = "New in 0.10.0 (Go): not yet measured on enough held-out findings in the benchmark."
NEW_IN_JAVA = "New with Java and Kotlin support: not yet measured on enough held-out findings in the benchmark."
NEW_IN_CSHARP = "New with C# support: not yet measured on enough held-out findings in the benchmark."
NEW_IN_088 = "New in 0.8.8: not yet measured on enough held-out findings in the benchmark."
NEW_IN_087 = "New in 0.8.7: not yet measured on enough held-out findings in the benchmark."
NEW_IN_086 = "New in 0.8.6: not yet measured on enough held-out findings in the benchmark."
NEW_IN_085 = "New in 0.8.5: measured on seeded cases only, since it depends on OSV data."
NEW_IN_084 = "New in 0.8.4: not yet measured on enough held-out findings in the benchmark."
NEW_IN_083 = "New in 0.8.3: not yet measured on enough held-out findings in the benchmark."
NEW_IN_081 = "New in 0.8.1: not yet measured on enough held-out findings in the benchmark."
NEW_IN_072 = "New in 0.7.2: not yet measured on enough held-out findings in the benchmark."
NEW_IN_071 = "New in 0.7.1: not yet measured on enough real-world findings in the benchmark."
NEW_IN_070 = "New in 0.7.0: not yet measured on enough real-world findings in the benchmark."

_R = [
    # ---------------------------------------------------------------- secrets
    Rule("SEC001", "Hardcoded API key or access token", "secrets", "critical",
         "A real credential is committed in source. Anyone with read access to the repo, a fork, a build log "
         "or the shipped bundle can use it, and bots scrape public repos for keys within minutes.",
         "Revoke and rotate the key now (deleting it from the file does not remove it from git history). "
         "Load it from an environment variable or a secret manager on the server only.",
         "CWE-798", "A07:2021", preview=True, gates_in_preview=True,
         preview_reason="Held-out 2 of 17 (11.8%) after the corpus grew to 125 repositories: test vectors of a "
                        "secret-redaction library were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause."),
    Rule("SEC002", "Private key committed", "secrets", "critical",
         "A private key in the repository lets anyone impersonate the service or decrypt its traffic.",
         "Revoke the key, generate a new one, store it outside the repo (secret manager or mounted file) "
         "and purge it from git history.", "CWE-321", "A02:2021"),
    Rule("SEC003", "High-entropy secret assigned in code", "secrets", "high",
         "A variable named like a secret holds a random-looking literal. This is usually a real token "
         "pasted in while prototyping.",
         "Move the value to an environment variable or secret manager and rotate it if it was ever pushed.",
         "CWE-798", "A07:2021",
         preview=True,
         preview_reason="Benchmark precision 82% (9 of 11): public client keys and documented demo tokens look "
                       "like secrets."),
    Rule("SEC004", "Hardcoded or default signing secret", "secrets", "high",
         "Session cookies and JWTs are signed with this secret. If it is in the code, or falls back to a "
         "default when the env var is missing, anyone can forge a login as any user, including admins.",
         "Read the secret from the environment and fail at startup if it is missing. Never provide a "
         "fallback default. Generate it with a CSPRNG (for example `python -c \"import secrets; "
         "print(secrets.token_urlsafe(48))\"`).", "CWE-321", "A02:2021", preview=True, gates_in_preview=True,
         preview_reason="Held-out 0 of 34 after the corpus grew to 125 repositories: Rust test helpers named "
                        "session(...) and a cookiecutter placeholder were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause."),
    Rule("SEC005", "Database URL with embedded password", "secrets", "high",
         "A connection string for a remote database includes the password, giving direct database access "
         "to anyone who reads the code.",
         "Put the full URL in an environment variable (DATABASE_URL) and rotate the password.",
         "CWE-798", "A07:2021"),
    Rule("SEC006", "Environment file committed to git", "secrets", "high",
         ".env files hold the app's real secrets. Once committed they stay in git history even after "
         "deletion.",
         "Remove it with `git rm --cached .env`, add `.env*` (with `!.env.example`) to .gitignore, rotate "
         "every secret it contained, and commit a .env.example with placeholder values instead.",
         "CWE-538", "A05:2021", preview=True,
         preview_reason="Held-out 0 of 6 in 0.24.0: committed template .env files (.env.dev, .env.local.demo, "
                        ".env.erb) with placeholder values or secrets read at deploy time."),
    Rule("SEC007", "Environment file not git-ignored", "secrets", "medium",
         "A .env file exists but .gitignore does not cover it, so the next `git add .` publishes every secret.",
         "Add `.env*` and `!.env.example` to .gitignore.", "CWE-538", "A05:2021"),
    Rule("SEC008", "Secret exposed to the browser through a public env var", "secrets", "critical",
         "Variables prefixed NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, NUXT_PUBLIC_, PUBLIC_ or GATSBY_ are copied "
         "into the JavaScript bundle that every visitor downloads. A secret here is public.",
         "Rename the variable without the public prefix, use it only in server code (API route, server "
         "action, edge function), and rotate the key because it has already shipped.",
         "CWE-200", "A01:2021"),
    Rule("SEC009", "Supabase service_role key outside the server", "secrets", "critical",
         "The service_role key bypasses every Row Level Security policy. In client code or the repo it "
         "gives anyone full read and write access to the whole database.",
         "Use only the anon key in the browser. Keep service_role in server-only env vars, rotate it in the "
         "Supabase dashboard, and move privileged queries to an API route or edge function.",
         "CWE-798", "A01:2021"),
    Rule("SEC010", "Secret written to logs", "secrets", "medium",
         "Logs are copied to hosting dashboards, log services and screenshots. Printing a key leaks it there.",
         "Remove the log line or log only a masked prefix (first 4 characters).", "CWE-532", "A09:2021"),
    Rule("SEC011", "Hardcoded password", "secrets", "high",
         "A password literal in code (often an admin or database password) is shared with everyone who can "
         "read the repo and cannot be rotated without a deploy.",
         "Read it from an environment variable or secret manager. For user accounts, store only "
         "bcrypt/argon2 hashes.", "CWE-259", "A07:2021",
         preview=True,
         preview_reason="Benchmark precision 89% (24 of 27): field values and patterns that only mention a "
                        "password are reported too."),
    # ------------------------------------------------------------- supply chain
    Rule("DEP001", "Dependency does not exist on the registry", "supply-chain", "critical",
         "AI assistants regularly invent plausible package names. Attackers register those names "
         "(slopsquatting) so the next install runs their code.",
         "Remove the dependency or replace it with the real package you meant. If it is a private package, "
         "configure your private registry (.npmrc scope or pip --index-url) and suppress this finding.",
         "CWE-1357", "LLM03:2025"),
    Rule("DEP002", "Package name looks like a typo of a popular package", "supply-chain", "high",
         "Typosquatted packages copy a popular name with one character changed and ship malware in install "
         "scripts.",
         "Check the spelling against the official package. If this is the package you meant, suppress the "
         "finding.", "CWE-1357", "A06:2021"),
    Rule("DEP003", "Very new package", "supply-chain", "medium",
         "The package was first published only days ago. Freshly registered packages are how hallucinated "
         "names get weaponised.",
         "Confirm the package, its maintainer and its source repository before trusting it. Pin an exact "
         "version.", "CWE-1357", "A06:2021"),
    Rule("DEP004", "Dependency with known vulnerabilities", "supply-chain", "high",
         "The pinned version has published security advisories (from the OSV database).",
         "Upgrade to a fixed version listed in the advisory.", "CWE-1395", "A06:2021"),
    Rule("DEP005", "Dependencies are not locked", "supply-chain", "low",
         "Without a lockfile or pinned versions every install can pull a different, possibly compromised, "
         "version.",
         "Commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock) or pin "
         "exact versions in requirements.txt.", "CWE-1357", "A08:2021"),
    Rule("DEP006", "Install script downloads and runs remote code", "supply-chain", "high",
         "An npm lifecycle script fetches code from the network at install time, which bypasses lockfiles "
         "and review.",
         "Remove the script or vendor the downloaded file with a checksum.", "CWE-494", "A08:2021"),
    Rule("DEP007", "MCP server launched from an unpinned package", "supply-chain", "medium",
         "The agent config runs `npx -y` / `uvx` on a package without a version, so a malicious update "
         "gets code execution inside your AI assistant.",
         "Pin an exact version, for example `npx -y some-mcp-server@1.2.3`.", "CWE-1357", "LLM03:2025"),
    Rule("DEP008", "Extra package index (dependency confusion)", "supply-chain", "medium",
         "With --extra-index-url pip takes the highest version of a name from any index, so anyone who "
         "publishes your private package's name on PyPI with a higher version gets their code installed.",
         "Use a single index that proxies PyPI (--index-url), or pin each private package to its index "
         "(uv `[[tool.uv.index]]` with `explicit = true`) and use hashes.", "CWE-427", "A08:2021",
         preview=True, preview_reason=NEW_IN_070),
    Rule("DEP009", "Transitive dependency with known vulnerabilities", "supply-chain", "high",
         "A package installed through the lockfile, though no manifest names it, has published vulnerabilities. "
         "It ships with the app like any direct dependency.",
         "Update the direct dependency that pulls it in, or pin a fixed version with an override (npm "
         "`overrides`, pnpm or yarn `resolutions`, a constraint file for Python).", "CWE-1395", "A06:2021",
         preview=True, preview_reason=NEW_IN_085),
    Rule("DEP010", "Lockfile without integrity hashes", "supply-chain", "low",
         "An integrity hash in the lockfile is what makes an install fail when the registry, a mirror or a proxy hands "
         "out different bytes than the ones that were reviewed. Entries without one are accepted as they come.",
         "Regenerate the lockfile with the current package manager and the default registry, and commit go.sum for Go.",
         "CWE-353", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP011", "Lockfile out of step with the manifest", "supply-chain", "low",
         "When the manifest changed and the lockfile did not, the next install resolves the difference by itself, so what "
         "runs is not what was reviewed, and strict installs (`npm ci`, `uv sync --locked`) fail.",
         "Run the package manager's lock command, commit both files together, and install in CI with the strict command.",
         "CWE-1357", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP012", "Locked package from an unexpected source", "supply-chain", "medium",
         "Reviewers rarely read lockfile diffs, so an edited `resolved` URL is a way to swap a package for another one "
         "(lockfile injection). A git repository or a plain-HTTP address can also change after the review.",
         "Check where the entry came from. Regenerate the lockfile from the manifest, or name the private registry in the "
         "package manager's settings file.", "CWE-494", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP013", "Internal package open to dependency confusion", "supply-chain", "medium",
         "An internal package asked for by a plain name is taken from whichever source has it. Anyone can publish that name "
         "on the public registry with a higher version, and the next install runs their code.",
         "Refer to packages of the same repository with `workspace:`, give internal packages a scope mapped to your "
         "registry, and tie each source to its packages (uv and Poetry `explicit`, NuGet packageSourceMapping).",
         "CWE-427", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP014", "Suspicious install script", "supply-chain", "high",
         "Install hooks run on every developer machine and CI runner before anyone looks at the code. Fetching and running "
         "unchecked files, hiding a payload in base64, or reading credentials there is how npm and PyPI malware works.",
         "Remove the hook. If a binary has to be downloaded, pin its URL and compare its SHA-256 before running it.",
         "CWE-506", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP015", "Workflow step image unpinned, or action pin changed", "supply-chain", "medium",
         "A container image tag can be moved to other code at any time, and so can a release tag. One version pinned to two "
         "commits, or a pin its tag no longer points to, means one of them is not the release the comment names.",
         "Use `docker://image@sha256:...`, and look up the commit of the release tag before pinning it.",
         "CWE-829", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    Rule("DEP016", "Package risk signal: publisher or provenance", "supply-chain", "low",
         "A first release by a new publisher, or a release that lost the build provenance earlier ones had, precedes many "
         "package takeovers. Most such changes are harmless: this is a reason to look, not a vulnerability.",
         "Read the release notes and the diff of that version before taking it, or stay on the version before.",
         "CWE-1357", "A08:2021", preview=True, preview_reason=NEW_SUPPLY),
    # ---------------------------------------------------------------- backend
    Rule("BE001", "SQL injection", "backend", "high",
         "Building SQL with string formatting lets an attacker change the query: read other users' data, "
         "bypass login or drop tables.",
         "Use parameterized queries (`cursor.execute(\"... WHERE id = %s\", (id,))`, Prisma `$queryRaw` "
         "tagged templates, or the ORM query builder).", "CWE-89", "A03:2021"),
    Rule("BE002", "Command injection", "backend", "critical",
         "User-controlled data reaches a shell command, giving the attacker remote code execution on the "
         "server.",
         "Avoid the shell: pass an argument list (`subprocess.run([\"tool\", arg])`, `execFile`) and "
         "validate the input against an allow-list.", "CWE-78", "A03:2021",
         preview=True,
         preview_reason="Benchmark precision 50% (4 of 8): build scripts and developer CLIs that run their own "
                        "commands are reported too.",
         gates_in_preview=True),
    Rule("BE003", "Dynamic code execution", "backend", "critical",
         "eval/exec/new Function runs strings as code. With attacker-influenced input it is remote code "
         "execution.",
         "Remove eval. Parse data with json.loads / JSON.parse or ast.literal_eval, and dispatch through an "
         "explicit allow-list of functions.", "CWE-95", "A03:2021",
         preview=True,
         preview_reason="Benchmark precision 36% (4 of 11): code a library or tool executes by design (config "
                        "files, a debugger console, code samples in a tutorial page) is reported too.",
         gates_in_preview=True),
    Rule("BE004", "Unsafe deserialization", "backend", "high",
         "pickle, marshal, dill and yaml.load can execute code while loading. Loading untrusted data is "
         "remote code execution.",
         "Use JSON, or yaml.safe_load. Only unpickle files you created yourself and that nobody else can "
         "write.", "CWE-502", "A08:2021",
         preview=True,
         preview_reason="Benchmark precision 36% (4 of 11): pickle or shelve reading the application's own "
                        "stored data looks the same as reading untrusted input.",
         gates_in_preview=True),
    Rule("BE005", "Server-side request forgery (SSRF)", "backend", "high",
         "The server fetches a URL chosen by the user, which can reach internal services and cloud metadata "
         "endpoints (credentials).",
         "Allow-list hosts, block private and link-local IPs after DNS resolution, and do not follow "
         "redirects to other hosts.", "CWE-918", "A10:2021"),
    Rule("BE006", "Path traversal", "backend", "high",
         "A user-controlled path reaches the file system, so `../../etc/passwd` or a symlink inside the base "
         "directory can read or overwrite unintended files.",
         "Resolve both the candidate path and allowed base canonically (`Path.resolve()` / `os.path.realpath()`) and "
         "verify containment (`resolved.is_relative_to(base)` or `os.path.commonpath`); note canonical checks still "
         "have an inherent TOCTOU window if symlinks can be modified concurrently, so restrict writable symlinks or "
         "use `O_NOFOLLOW` where required.", "CWE-22", "A01:2021"),
    Rule("BE007", "Server-side template injection", "backend", "high",
         "Rendering a user-controlled string as a template executes template code on the server.",
         "Render a fixed template file and pass user data as variables.", "CWE-1336", "A03:2021"),
    Rule("BE008", "Open redirect", "backend", "medium",
         "Redirecting to a user-supplied URL lets phishing links borrow your domain.",
         "Only redirect to relative paths or an allow-list of hosts.", "CWE-601", "A01:2021",
         preview=True,
         preview_reason="Benchmark precision 83% (5 of 6): a redirect target that comes from the application's "
                        "own results is reported too.",
         gates_in_preview=True),
    Rule("BE009", "Mass assignment", "backend", "high",
         "The whole request body is written into a database model, so a user can set fields like `role`, "
         "`is_admin` or `credits` by adding them to the request.",
         "Copy only the allowed fields explicitly, or validate with a schema that whitelists fields.",
         "CWE-915", "A04:2021"),
    Rule("BE010", "NoSQL injection", "backend", "high",
         "Passing request values straight into a MongoDB query lets attackers send operators like "
         "`{\"$ne\": null}` and bypass login checks.",
         "Validate types with a schema (zod, joi) or cast to String, and use express-mongo-sanitize.",
         "CWE-943", "A03:2021"),
    Rule("BE011", "Debug mode enabled", "backend", "medium",
         "Debug mode shows stack traces, settings and (in Flask/Werkzeug) an interactive console that gives "
         "remote code execution.",
         "Drive debug from an environment variable that is off by default, and never deploy with it on.",
         "CWE-489", "A05:2021"),
    Rule("BE012", "Insecure CORS policy", "backend", "high",
         "Allowing any or a reflected origin together with credentials lets any website call your API as the "
         "logged-in user. (An open origin without credentials is not reported: no cookies are sent.)",
         "List the exact origins you trust. Never combine a wildcard or reflected origin with "
         "credentials.", "CWE-942", "A05:2021"),
    Rule("BE013", "TLS certificate verification disabled", "backend", "medium",
         "Turning off certificate checks allows man-in-the-middle attackers to read and change traffic, "
         "including API keys.",
         "Remove verify=False / rejectUnauthorized:false. Fix the certificate chain or pass a CA bundle.",
         "CWE-295", "A02:2021"),
    Rule("BE014", "Weak or plaintext password storage", "backend", "high",
         "Passwords compared in plaintext or hashed with fast hashes (MD5/SHA) are cracked in minutes after "
         "a database leak.",
         "Hash with bcrypt, scrypt or argon2 (passlib, bcrypt, argon2-cffi, bcryptjs) and compare with the "
         "library's verify function.", "CWE-916", "A02:2021"),
    Rule("BE015", "Insecure randomness for secrets", "backend", "medium",
         "random / Math.random are predictable. Tokens, OTPs and reset codes made with them can be guessed.",
         "Use `secrets.token_urlsafe()` in Python or `crypto.randomUUID()` / `crypto.randomBytes()` in "
         "JavaScript.", "CWE-338", "A02:2021"),
    Rule("BE016", "JWT signature not verified", "backend", "high",
         "Decoding a JWT without verifying its signature (or allowing alg none) means anyone can mint a "
         "token for any user.",
         "Use jwt.verify / jwt.decode with the secret and an explicit algorithms list, and keep expiry "
         "checks on.", "CWE-347", "A07:2021"),
    Rule("BE017", "Internal error details sent to the client", "backend", "low",
         "Stack traces and exception text reveal file paths, queries and library versions that help an "
         "attacker.",
         "Log the details on the server and return a generic error message with a request id.",
         "CWE-209", "A05:2021"),
    Rule("BE018", "No server-side input validation", "backend", "medium",
         "The backend reads request bodies but no validation library is used on the server. Validation done "
         "only in the browser is bypassed by calling the API directly.",
         "Validate every request body on the server with a schema (zod, valibot, joi, pydantic, "
         "marshmallow): types, lengths, ranges and allowed fields.", "CWE-602", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 67% (6 of 9): hand-written validation (type checks, 422 responses) is "
                       "not recognised, only known validation libraries."),
    Rule("BE019", "Payment amount taken from the client", "backend", "high",
         "The price sent to the payment provider comes from the request, so anyone can pay one cent for "
         "anything by editing the request.",
         "Send only a product or plan id from the client and look the price up on the server.", "CWE-472",
         "A04:2021", preview=True, preview_reason=NEW_IN_072),
    Rule("BE020", "Email header injection", "backend", "medium",
         "A value placed into a raw email header can contain a line break and add its own headers (Bcc, "
         "another subject), turning the form into a spam relay.",
         "Reject values with CR or LF, and build messages with an API that validates headers "
         "(`email.message.EmailMessage`, a mail SDK) instead of formatting header lines.", "CWE-93", "A03:2021",
         preview=True, preview_reason=NEW_IN_072),
    Rule("BE021", "XML external entity (XXE) processing enabled", "backend", "high",
         "An XML parser that resolves external entities or DTDs lets an attacker read local server files "
         "or trigger server-side requests (SSRF) through a crafted XML upload.",
         "Disable DTD processing and external entity resolution (defusedxml in Python, "
         "disallow-doctype-decl in Java/Kotlin, DtdProcessing.Prohibit in C#, avoid LIBXML_NOENT in PHP "
         "and noent: true in libxmljs).",
         "CWE-611", "A05:2021", preview=True, preview_reason=NEW_IN_0150),
    Rule("BE022", "Graph or analytics query injection (Cypher / KQL)", "backend", "high",
         "Building a Cypher (Neo4j/FalkorDB/Memgraph) or KQL (Azure Data Explorer) query with string "
         "formatting or concatenation lets an attacker or prompt-injected agent alter the query and "
         "read or modify unauthorized data.",
         "Pass dynamic values as query parameters (Cypher `$param` maps or KQL `ClientRequestProperties` "
         "parameters) rather than interpolating them into the query string.",
         "CWE-943", "A03:2021", preview=True, preview_reason=NEW_IN_0160),
    Rule("BE023", "Regular expression vulnerable to ReDoS", "backend", "medium",
         "A nested quantifier inside a regular expression can cause catastrophic backtracking on crafted "
         "input, freezing the server event loop or worker thread (denial of service).",
         "Remove nested quantifiers (such as `([0-9]+)+`), anchor or flatten the pattern, or use linear-time "
         "matching or validation helpers.",
         "CWE-1333", "A06:2021", preview=True,
         preview_reason="New rule: not yet measured on enough held-out findings in the benchmark."),
    # --------------------------------------------------------------- frontend
    Rule("FE001", "Cross-site scripting through a raw HTML sink", "frontend", "high",
         "Inserting unsanitized data as HTML (innerHTML, dangerouslySetInnerHTML, v-html, {@html}, |safe) "
         "lets an attacker run JavaScript in other users' browsers and steal their sessions.",
         "Render as text, or sanitize with DOMPurify (or bleach on the server) before inserting HTML.",
         "CWE-79", "A03:2021",
         preview=True,
         preview_reason="Benchmark precision 67% (20 of 30): the source of the HTML is often not visible in the "
                       "file (markdown from the repo, CMS content, constants), so trusted content is reported too.",
         gates_in_preview=True),
    Rule("FE002", "LLM or secret API called directly from the browser", "frontend", "critical",
         "Calling OpenAI, Anthropic, Gemini and similar APIs from client code ships the API key to every "
         "visitor, who can then run up your bill or abuse the account.",
         "Call the provider from a server route or edge function that holds the key, and have the browser "
         "call your own endpoint (with auth and rate limiting).", "CWE-522", "LLM02:2025"),
    Rule("FE003", "Authorization state kept in browser storage", "frontend", "high",
         "Roles, admin flags or plan limits read from localStorage/sessionStorage can be edited by any user "
         "in the dev tools.",
         "Decide permissions on the server from the verified session, and treat client-side checks as "
         "display only.", "CWE-602", "A01:2021"),
    Rule("FE004", "postMessage handler without origin check", "frontend", "medium",
         "Any website can send messages to this window. Without checking event.origin the handler trusts "
         "attacker data.",
         "Compare event.origin against an exact allow-list before using event.data.", "CWE-346", "A01:2021"),
    Rule("FE005", "Auth token stored in localStorage", "frontend", "low",
         "Any XSS bug can read localStorage and steal the token, so one script injection becomes account "
         "takeover.",
         "Prefer httpOnly, Secure, SameSite cookies for session tokens.", "CWE-922", "A04:2021"),
    Rule("FE006", "Production source maps enabled", "frontend", "low",
         "Public source maps hand out your original source code, comments and sometimes internal URLs.",
         "Disable browser source maps in production or upload them privately to your error tracker.",
         "CWE-540", "A05:2021"),
    Rule("FE007", "Hardcoded localhost URL in frontend code", "frontend", "low",
         "A localhost API URL works on the developer's machine and silently breaks (or calls the visitor's "
         "own machine) in production.",
         "Read the API base URL from configuration or use relative paths.", "CWE-1188", "A05:2021",
         preview=True,
         preview_reason="Benchmark precision 86% (6 of 7): a localhost URL used only when the app itself runs on "
                        "localhost is reported too."),
    Rule("FE008", "Server action exposes a server secret", "frontend", "high",
         "A server action returns a secret from the server environment, or an inline server action closes over one. "
         "Return values go to the browser, and Next.js sends closed-over values to the browser (encrypted) too.",
         "Never return secrets from server actions, and read secrets inside the action body instead of closing over "
         "them.", "CWE-200", "A02:2021", preview=True, preview_reason=NEW_IN_087),
    # ------------------------------------------------------------------- auth
    Rule("AUTH001", "State-changing endpoint without authentication", "auth", "high",
         "This endpoint creates, changes or deletes data but no authentication check was found, so anyone "
         "on the internet can call it directly, whatever the UI shows.",
         "Require a verified session or token in the handler (or in middleware that covers it). If the "
         "endpoint is meant to be public, add rate limiting and suppress the finding with a comment.",
         "CWE-306", "A01:2021"),
    Rule("AUTH002", "Admin endpoint without a role check", "auth", "high",
         "An /admin route that only checks that a user is logged in (or nothing at all) lets any user act "
         "as an administrator.",
         "Check the user's role from the server-side session or database in the handler or middleware.",
         "CWE-285", "A01:2021"),
    Rule("AUTH003", "Possible insecure direct object reference (IDOR)", "auth", "medium",
         "The handler changes a record by the id in the URL but never compares it with the current user, "
         "so any logged-in user can change anyone's data by changing the id.",
         "Scope the query by owner (`where id = ? and user_id = current_user.id`) or check ownership "
         "before writing.", "CWE-639", "A01:2021"),
    Rule("AUTH004", "Webhook without signature verification", "auth", "high",
         "Without verifying the provider's signature anyone can post fake events, for example marking an "
         "order as paid.",
         "Verify the signature with the provider SDK (stripe.webhooks.constructEvent, svix, hmac compare) "
         "using the raw request body.", "CWE-345", "A08:2021"),
    Rule("AUTH005", "Supabase table without Row Level Security", "auth", "high",
         "With RLS off, the public anon key (which ships in every Supabase frontend) can read and write the "
         "entire table.",
         "Run `alter table <name> enable row level security;` and add policies that scope rows to "
         "`auth.uid()`.", "CWE-284", "A01:2021", preview=True,
         preview_reason="Held-out 0 of 29 after the corpus grew to 125 repositories: migrations of a project that "
                        "does not use Supabase were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause."),
    Rule("AUTH006", "Permissive Supabase policy", "auth", "high",
         "A policy with `using (true)` or `with check (true)` for writes lets every user modify every row.",
         "Scope the policy, for example `using (auth.uid() = user_id)`.", "CWE-284", "A01:2021"),
    Rule("AUTH007", "Open Firebase security rules", "auth", "critical",
         "Rules that allow reads or writes for everyone (or until a date, the default test mode) expose the "
         "whole database to anyone with the public config.",
         "Require `request.auth != null` and match the document owner, for example "
         "`allow read, write: if request.auth.uid == userId;`.", "CWE-284", "A01:2021"),
    Rule("AUTH008", "Auth check stub always succeeds", "auth", "critical",
         "A function that is supposed to verify a token, password or permission just returns true. It is a "
         "placeholder an assistant left behind and it disables security for everything that relies on it.",
         "Implement the real check (verify signature, expiry, user and role) or use a maintained auth "
         "library.", "CWE-287", "A07:2021"),
    Rule("AUTH009", "CSRF protection disabled", "auth", "medium",
         "With CSRF checks off, another website can submit forms to this endpoint using the visitor's "
         "session cookie.",
         "Keep CSRF protection on, or use token (not cookie) auth for the endpoint.", "CWE-352", "A01:2021"),
    Rule("AUTH010", "Login endpoint without rate limiting", "auth", "medium",
         "Without rate limiting, login and reset endpoints can be brute-forced or used for credential "
         "stuffing.",
         "Add rate limiting (flask-limiter, slowapi, express-rate-limit, @upstash/ratelimit) by IP and by "
         "account.", "CWE-307", "A07:2021"),
    Rule("AUTH011", "JWT accepted without pinned algorithms", "auth", "high",
         "When the verifier does not fix the algorithm, an attacker can pick it: sign a token with the "
         "public key as an HMAC secret, or use an algorithm the code never meant to allow.",
         "Pass exactly the algorithm you issue tokens with, for example `algorithms=[\"HS256\"]`, and never "
         "mix HMAC and public-key algorithms in one list.", "CWE-347", "A02:2021",
         preview=True, preview_reason=NEW_IN_072),
    Rule("AUTH012", "Session cookie without SameSite and no CSRF protection", "auth", "medium",
         "A cookie the browser sends on cross-site requests, with no CSRF token, lets another website submit "
         "forms and API calls as the logged-in user.",
         "Set `SameSite=Lax` (or `Strict`) on session cookies and add a CSRF token for state-changing "
         "requests.", "CWE-352", "A01:2021", preview=True, preview_reason=NEW_IN_072),
    Rule("AUTH013", "Webhook signature without replay protection", "auth", "medium",
         "A valid signed webhook request that is captured once (logs, a proxy, a leaked request) can be sent "
         "again and again, repeating the payment or the state change.",
         "Sign and check a timestamp and reject old requests, or store processed event ids.", "CWE-294",
         "A07:2021", preview=True, preview_reason=NEW_IN_072),
    Rule("AUTH014", "Rate limit keyed on a client-controlled header", "auth", "medium",
         "X-Forwarded-For is whatever the client sends unless a trusted proxy overwrites it, so each request "
         "can claim a new address and the limit never applies.",
         "Use the address your proxy sets (configure `trust proxy` / ProxyFix and read `req.ip`), take the "
         "last hop, or key the limit on the authenticated user.", "CWE-348", "A04:2021",
         preview=True, preview_reason=NEW_IN_072),
    Rule("AUTH015", "Password change keeps old sessions valid", "auth", "medium",
         "After a password change or reset, every existing session and refresh token still works. Someone who "
         "stole the account stays signed in after the owner changes the password.",
         "Revoke the user's other sessions and refresh tokens when the password changes (delete them, bump a "
         "token version, or sign out with a global scope).", "CWE-613", "A07:2021",
         preview=True, preview_reason=NEW_IN_087),
    Rule("AUTH016", "Query not scoped to the current tenant", "auth", "high",
         "The table has a tenant column (org_id, team_id, workspace_id), but this signed-in route reads or changes it "
         "without filtering by the user's tenant, so users can reach other organizations' data.",
         "Filter every query on tenant-scoped tables by the current user's tenant, or enforce it in the database "
         "(row level security).", "CWE-639", "A01:2021", preview=True, preview_reason=NEW_IN_087),
    Rule("AUTH017", "Admin or feature-flag endpoint without a role check", "auth", "high",
         "An admin, feature-flag or maintenance endpoint changes state for everyone, and any signed-in user can call "
         "it. (Endpoints with no authentication at all are AUTH001.)",
         "Check an admin role or permission in the handler or in middleware on the admin routes.", "CWE-285",
         "A01:2021", preview=True, preview_reason=NEW_IN_087),
    Rule("AUTH018", "Next.js middleware matcher skips API routes", "auth", "high",
         "Middleware enforces authentication, but `config.matcher` excludes `/api` (or only matches non-API pages) while "
         "API routes without inline auth checks exist.",
         "Remove the `api` exclusion from `config.matcher` or enforce authentication inside every API route handler.",
         "CWE-863", "A01:2021", preview=True, preview_reason="New in 0.17.0: waiting for held-out benchmark validation."),
    Rule("AUTH019", "Role taken from the client request", "auth", "high",
         "The code decides access by a role or admin flag read from the request body, query, headers or cookies. "
         "The client sets those, so any user can send `role: admin` and pass the check.",
         "Read the role from the server-side session, a verified token's claims or the database, never from the "
         "request.", "CWE-807", "A01:2021", preview=True, preview_reason=NEW_IN_AUTHZ),
    Rule("CTL001", "Security check that always passes", "auth", "high",
         "A function named as an auth or permission check returns True for every caller, or has an empty body where "
         "it should raise. It reads like a control, so callers rely on it, but it lets everyone through.",
         "Implement the check (compare the caller's identity, role or ownership and raise or return False on a "
         "mismatch), or delete it so callers cannot rely on it.", "CWE-285", "A01:2021", preview=True, preview_reason=NEW_CTL),
    Rule("CTL002", "Sanitizer that returns its input unchanged", "auth", "high",
         "A function named sanitize, escape or clean returns its argument untouched. Code that calls it believes "
         "the value is safe to render or query with.",
         "Use a vetted escaper (html.escape, markupsafe, DOMPurify, parameterized queries) or remove the function.",
         "CWE-116", "A03:2021", preview=True, preview_reason=NEW_CTL),
    Rule("CTL003", "Authorization flag hard-coded to true", "auth", "high",
         "A flag such as is_admin, authorized or skip_auth is set to true and never changes, so the check it feeds "
         "always passes. This is a typical leftover from a demo or a debugging session.",
         "Derive the flag from the authenticated user (role, ownership, session) or delete the bypass.",
         "CWE-284", "A01:2021", preview=True, preview_reason=NEW_CTL),
    Rule("CTL004", "Security check that can never run", "auth", "high",
         "A validation or auth call sits after an unconditional return or raise, or under `if False`, so it never "
         "executes even though the code appears to check.",
         "Move the check before the return, or remove the dead branch and add the check where it runs.",
         "CWE-561", "A01:2021", preview=True, preview_reason=NEW_CTL),
    Rule("CTL005", "Auth middleware defined but never used", "auth", "medium",
         "A guard or auth middleware is defined but no route, router or app refers to it. The project looks "
         "protected while every endpoint is open.",
         "Mount it (app.use, a router dependency or a decorator on each route) or delete it.",
         "CWE-306", "A07:2021", preview=True, preview_reason=NEW_CTL),
    Rule("JAVA001", "Spring controllers with no security configuration", "auth", "high",
         "The project has no Spring Security filter chain, so every controller endpoint without @PreAuthorize, "
         "@Secured or @RolesAllowed answers anyone. (A single endpoint left open by an existing configuration is "
         "AUTH001.)",
         "Add spring-boot-starter-security and a SecurityFilterChain that requires authentication "
         "(`.anyRequest().authenticated()`), and open only the public paths with `.requestMatchers(...).permitAll()`.",
         "CWE-306", "A01:2021", preview=True, preview_reason=NEW_JVM),
    Rule("JAVA002", "Spring Boot Actuator endpoints exposed", "config", "high",
         "Actuator endpoints such as env, configprops, heapdump and threaddump are reachable over HTTP. They reveal "
         "configuration and secrets (heapdump contains every credential in memory), and shutdown stops the app.",
         "Expose only health and info (`management.endpoints.web.exposure.include=health,info`), keep the others "
         "behind Spring Security or on a separate management port, and leave shutdown disabled.", "CWE-215",
         "A05:2021", preview=True, preview_reason=NEW_IN_JAVA),
    Rule("JAVA003", "Security chain permits every request", "auth", "high",
         "The Spring Security filter chain ends in `anyRequest().permitAll()` (or permits `/**`), so it protects "
         "nothing: every endpoint without its own annotation answers anyone.",
         "End the chain with `anyRequest().authenticated()` and list the public paths explicitly before it.",
         "CWE-862", "A01:2021", preview=True, preview_reason=NEW_IN_JAVA),
    Rule("JAVA004", "Polymorphic deserialization without an allow-list", "backend", "critical",
         "Jackson default typing or class-based type ids (`JsonTypeInfo.Id.CLASS`), or XStream without an allow-list, "
         "let the JSON or XML name the class to create. A gadget class on the classpath turns a request into remote "
         "code execution.",
         "Use name-based type ids with a fixed set of subtypes, or a `BasicPolymorphicTypeValidator` that allows only "
         "your own packages; call `allowTypes` (or `setupDefaultSecurity`) on XStream.", "CWE-502", "A08:2021",
         preview=True, preview_reason=NEW_IN_JAVA),
    Rule("CSHARP001", "ASP.NET Core endpoints with no authorization", "auth", "high",
         "The project uses no [Authorize], RequireAuthorization or fallback policy anywhere, so every controller "
         "action and minimal-API endpoint answers anyone. (A single endpoint left open in a project that does "
         "authorize is AUTH001.)",
         "Add authentication and a fallback policy that requires an authenticated user "
         "(`options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()`), and "
         "mark the public endpoints with [AllowAnonymous].", "CWE-306", "A01:2021", preview=True,
         preview_reason=NEW_IN_CSHARP),
    Rule("CSHARP002", "Deserialization that lets the payload pick the type", "backend", "critical",
         "Json.NET with TypeNameHandling other than None (and no SerializationBinder), or BinaryFormatter and its "
         "relatives, create whatever type the payload names. A gadget type turns a request into remote code "
         "execution.",
         "Leave TypeNameHandling at None (or add an ISerializationBinder that allows only your own types), and "
         "replace BinaryFormatter with System.Text.Json.", "CWE-502", "A08:2021", preview=True,
         preview_reason=NEW_IN_CSHARP),
    Rule("CSHARP003", "Developer error page outside Development", "config", "medium",
         "UseDeveloperExceptionPage (or UseDatabaseErrorPage) is called without an IsDevelopment() check, so stack "
         "traces, source lines and configuration are shown to anyone who triggers an error in production.",
         "Call it only inside `if (app.Environment.IsDevelopment())` and use UseExceptionHandler elsewhere.",
         "CWE-209", "A05:2021", preview=True, preview_reason=NEW_IN_CSHARP),
    # ----------------------------------------------------------------- config
    Rule("CFG001", "Container runs as root", "config", "low",
         "If the app is compromised the attacker is root inside the container, which makes escaping and "
         "tampering easier.",
         "Add a non-root user and `USER app` at the end of the Dockerfile.", "CWE-250", "A05:2021"),
    Rule("CFG002", "Unpinned container base image", "config", "low",
         "`latest` (or no tag) changes under you, so builds are not reproducible and can pull a broken or "
         "compromised image.",
         "Pin a version tag, ideally with a digest (`python:3.12-slim@sha256:...`).", "CWE-1357", "A08:2021",
         preview=True, preview_reason="Held-out 5 of 6 (83.3%) after the Go and Rust held-out repositories: a Gitpod "
                                      "development workspace image was reported."),
    Rule("CFG003", "Secret baked into the container image", "config", "high",
         "ENV and ARG values are stored in the image layers and visible to anyone who can pull the image.",
         "Pass secrets at runtime (environment, secret mounts with `RUN --mount=type=secret`).",
         "CWE-538", "A05:2021"),
    Rule("CFG004", "GitHub Actions script injection", "config", "high",
         "Untrusted event fields (issue titles, PR bodies, branch names) are pasted into a shell script, so "
         "a crafted title runs commands with the workflow's secrets.",
         "Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) "
         "and reference \"$TITLE\" in the script.", "CWE-78", "A03:2021"),
    Rule("CFG005", "pull_request_target checks out untrusted code", "config", "high",
         "pull_request_target runs with repository secrets. Checking out and building the PR head runs "
         "the attacker's code with those secrets.",
         "Use `pull_request` instead, or never check out / execute the PR head in that workflow.",
         "CWE-829", "A08:2021"),
    Rule("CFG006", "Any Host header accepted", "config", "medium",
         "ALLOWED_HOSTS = ['*'] enables host header attacks such as poisoned password-reset links.",
         "List your real domain names.", "CWE-644", "A05:2021"),
    Rule("CFG007", "Default database credentials", "config", "medium",
         "Default passwords like postgres/password/admin are the first thing scanners try, especially on "
         "published ports.",
         "Use a generated password from an env file that is not committed, and do not publish database "
         "ports publicly.", "CWE-1392", "A07:2021"),
    Rule("CFG008", "Express app without security headers", "config", "low",
         "Without helmet (or equivalent) the app sends no CSP, frame or MIME-sniffing protections.",
         "Add `app.use(helmet())` and tune the Content-Security-Policy.", "CWE-693", "A05:2021"),
    Rule("CFG009", ".env file copied into the container image", "config", "medium",
         "`COPY . .` with no .dockerignore entry for .env bakes your local secrets into the image.",
         "Add `.env*` to .dockerignore and pass secrets at runtime.", "CWE-538", "A05:2021"),
    Rule("CFG010", "Third-party GitHub Action not pinned to a commit", "config", "medium",
         "A tag like `@v3` can be moved by whoever controls the action's repository; if it is compromised, "
         "your workflow runs their code with your secrets and token (as in the tj-actions/changed-files "
         "attack).",
         "Pin the full commit SHA and keep the version in a comment: "
         "`uses: owner/action@<40-character sha>  # v3.1.0`. Dependabot can update pinned SHAs.",
         "CWE-829", "A08:2021"),
    Rule("CFG011", "Workflow token with write access to everything", "config", "medium",
         "`permissions: write-all` gives every step, including third-party actions, write access to the "
         "code, releases, packages and settings the GITHUB_TOKEN can reach.",
         "Set `permissions: contents: read` at the top and grant single write scopes only to the jobs that "
         "need them.", "CWE-250", "A01:2021", preview=True, preview_reason=NEW_IN_070),
    Rule("CFG012", "Privileged or host-mounted Kubernetes container", "config", "high",
         "A privileged container, a hostPath volume or the host's network or PID namespace lets a "
         "compromised container take over the node and every other workload on it.",
         "Remove `privileged: true`, `hostPath`, `hostNetwork` and `hostPID`; use a securityContext with "
         "`allowPrivilegeEscalation: false` and `runAsNonRoot: true`.", "CWE-250", "A05:2021",
         preview=True, preview_reason=NEW_IN_070),
    Rule("CFG013", "Kubernetes container without resource limits", "config", "low",
         "Without CPU and memory limits one runaway or attacked pod can starve every other workload on the "
         "node.", "Set `resources.requests` and `resources.limits` for every container.", "CWE-770", "A05:2021",
         preview=True, preview_reason=NEW_IN_070),
    Rule("CFG014", "Public S3 bucket", "config", "high",
         "A public-read ACL or disabled public access block exposes every object in the bucket to the "
         "internet; leaked backups and user uploads are among the most common cloud breaches.",
         "Keep the bucket private with all four public access block settings on, and serve public files "
         "through a CDN with an origin access identity.", "CWE-284", "A01:2021",
         preview=True, preview_reason=NEW_IN_070),
    Rule("CFG015", "Admin or database port open to the internet", "config", "high",
         "A security group allowing 0.0.0.0/0 on SSH, RDP or a database port gets scanned and brute-forced "
         "within minutes of going up.",
         "Allow only your own address range or a bastion/VPN security group, or use SSM Session Manager "
         "instead of open SSH.", "CWE-284", "A05:2021", preview=True, preview_reason=NEW_IN_070),
    Rule("CFG016", "Unencrypted database or disk storage", "config", "medium",
         "A database or volume without encryption at rest exposes its data in snapshots, backups and "
         "discarded disks.", "Set `storage_encrypted = true` (RDS) or `encrypted = true` (EBS), with a KMS "
         "key you control.", "CWE-311", "A02:2021"),
    Rule("CFG017", "Secret file or build argument in the final image", "config", "high",
         "A secret file copied into the final image, or a secret passed as a build argument, can be read by "
         "anyone who pulls the image (`docker history` shows build arguments).",
         "Use build secrets (`RUN --mount=type=secret,id=npmrc ...`), keep secret files out of the final stage, "
         "and copy only build output from earlier stages.", "CWE-538", "A05:2021",
         preview=True, preview_reason=NEW_IN_083),
    Rule("CFG018", "Pull request code run with secrets (pull_request_target)", "config", "critical",
         "A pull_request_target workflow runs with this repository's secrets and a write token, and this one checks "
         "out the pull request's code. Anyone who opens a pull request from a fork can run code with your secrets.",
         "Use the pull_request trigger for code from forks, or keep pull_request_target jobs to the base branch's code "
         "and pass untrusted data only as inputs or artifacts.", "CWE-829", "A08:2021",
         preview=True, preview_reason=NEW_IN_088),
    # -------------------------------------------------------------------- llm
    Rule("LLM001", "Untrusted input placed in the system prompt", "llm", "high",
         "User text inside the system prompt gets system-level authority, which makes prompt injection "
         "trivial (\"ignore previous instructions...\").",
         "Keep the system prompt constant. Put user content in a separate user message, clearly delimited, "
         "and never grant extra privileges based on it.", "CWE-77", "LLM01:2025"),
    Rule("LLM002", "LLM output used in a dangerous operation", "llm", "critical",
         "Model output is attacker-influenced (prompt injection via user input, documents or web pages). "
         "Passing it to code execution, shell, SQL, file paths, URLs or HTML turns a prompt into an exploit.",
         "Treat model output as untrusted input: parse it into a strict schema, validate against "
         "allow-lists, use parameterized queries and argument lists, and sanitize before rendering.",
         "CWE-94", "LLM05:2025"),
    Rule("LLM003", "LLM call without an output token limit", "llm", "medium",
         "Without max tokens a single request (or a prompt-injected loop) can generate very long, expensive "
         "responses.",
         "Set max_tokens / max_output_tokens / maxOutputTokens to what the feature actually needs.",
         "CWE-770", "LLM10:2025"),
    Rule("LLM004", "LLM endpoint without rate limiting", "llm", "high",
         "Anyone can call this endpoint in a loop and spend your model budget (denial of wallet), or use your "
         "app as a free LLM proxy.",
         "Require auth and add per-user and per-IP rate limits and a spending cap on the provider account.",
         "CWE-770", "LLM10:2025"),
    Rule("LLM005", "Agent tool with dangerous capability", "llm", "high",
         "The model chooses the arguments of this tool. A prompt injection in any text the agent reads can "
         "make it run shell commands, code, SQL or file writes.",
         "Restrict tools to narrow, allow-listed operations; validate arguments; run them in a sandbox; and "
         "require human approval for destructive actions.", "CWE-250", "LLM06:2025"),
    Rule("LLM006", "Dangerous agent or framework option enabled", "llm", "high",
         "This option gives the model arbitrary code, shell or network execution (for example "
         "allow_dangerous_code=True or a Python REPL tool).",
         "Remove the option, or run the agent in an isolated sandbox with no secrets and no network.",
         "CWE-94", "LLM06:2025"),
    Rule("LLM007", "System prompt shipped to the browser", "llm", "medium",
         "Prompts in client code are visible to every user, which reveals business logic and makes "
         "jailbreaks easier.",
         "Keep prompts on the server and send only the user's message from the browser.", "CWE-200",
         "LLM07:2025"),
    Rule("LLM008", "Unsafe model loading", "llm", "high",
         "trust_remote_code runs Python from the model repository, and torch.load / pickle model files can "
         "execute code when loaded.",
         "Use safetensors, pass weights_only=True to torch.load, and only enable trust_remote_code for "
         "pinned revisions you have reviewed.", "CWE-502", "LLM03:2025"),
    Rule("LLM009", "Unbounded agent loop", "llm", "medium",
         "A `while True` loop that calls a model has no iteration or budget limit, so a confused or "
         "injected agent can loop forever and burn tokens.",
         "Add a maximum number of steps and a token or cost budget, and stop when either is reached.",
         "CWE-834", "LLM10:2025"),
    # ---------------------------------------------------------------- go
    Rule("GO001", "Goroutine that never stops", "reliability", "medium",
         "A goroutine runs an endless loop with no context, done channel or return. Each one started keeps "
         "running (and holding memory and connections) until the process exits, and request handlers that start "
         "one leak a goroutine per request.",
         "Pass a `context.Context` and leave the loop on `<-ctx.Done()` (or a done channel), so the goroutine stops "
         "with its request or at shutdown.", "CWE-772", "A04:2021", preview=True, preview_reason=NEW_IN_0100),
    Rule("GO002", "HTTP response body never closed", "reliability", "medium",
         "An HTTP response body that is not closed keeps its connection out of the pool. Under load the program "
         "runs out of connections or file descriptors.",
         "Add `defer resp.Body.Close()` right after checking the error.", "CWE-772", "A04:2021",
         preview=True, preview_reason=NEW_IN_0100),
    Rule("GO003", "Map written concurrently without a lock", "reliability", "high",
         "A package-level map is written from HTTP handlers or goroutines, which run concurrently, and nothing "
         "locks it. Concurrent map writes make the Go runtime stop the whole program.",
         "Guard the map with a `sync.Mutex` (or `sync.RWMutex`), or use `sync.Map`.", "CWE-362", "A04:2021",
         preview=True, preview_reason=NEW_IN_0100),
    Rule("GO004", "SQL built with string formatting (Go)", "backend", "medium",
         "The query text is built with `fmt.Sprintf` or `+`. Today's values may be safe, but the next change that "
         "passes user input turns it into SQL injection. (Request data in the query is BE001.)",
         "Use placeholders (`?` or `$1`) and pass values as arguments, e.g. `db.Raw(\"... WHERE id = ?\", id)`.",
         "CWE-89", "A03:2021", preview=True, preview_reason=NEW_IN_0100),
    # ---------------------------------------------------------------- quality
    Rule("QA001", "No automated tests", "quality", "medium",
         "AI-generated code often looks right and is subtly wrong. Without tests nobody notices until users "
         "do, and every future AI edit can silently break existing behaviour.",
         "Add tests for the critical paths first (auth, payments, data writes) and run them in CI.",
         "CWE-1078", "A04:2021",
         preview=True, preview_reason="Held-out 6 of 8 (75.0%) after the Java held-out repositories: Java tests under "
                                      "src/test were not counted. Fixed (tests in every language count); it leaves "
                                      "preview again on fresh held-out data, not on the repositories that showed the cause."),
    Rule("QA002", "No continuous integration", "quality", "low",
         "Without CI, tests and security checks only run when someone remembers to run them.",
         "Add a CI workflow (for example GitHub Actions) that runs tests and `vibeaudit scan` on every push.",
         "CWE-1059", "A05:2021"),
    Rule("QA003", "Exception silently swallowed", "quality", "low",
         "An empty except/catch hides failures, including failed auth or payment calls, and makes incidents "
         "very hard to debug.",
         "Log the error and handle it explicitly, or let it propagate.", "CWE-390", "A09:2021",
         preview=True,
         preview_reason="Benchmark precision 33% (2 of 6): a broad except in a library's best-effort cleanup path "
                       "is often deliberate."),
    Rule("QA004", "Security placeholder or TODO left in code", "quality", "medium",
         "Comments like \"TODO: add auth\" or \"in production, use...\" are where assistants leave "
         "unfinished security work that then ships.",
         "Implement the missing control now, or track it as a blocking issue before launch.", "CWE-1188", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 87% (13 of 15): TODO and FIXME notes that are not about security "
                        "are reported too."),
    Rule("QA005", "Unfinished stub left in code", "quality", "medium",
         "A route handler or function that only passes, raises NotImplementedError or throws 'not implemented' is "
         "a placeholder an assistant left behind. The feature silently does nothing or crashes when used.",
         "Implement the function, or remove it and every caller until it is ready.", "CWE-1164", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 0% (0 of 5): methods that deliberately report an unsupported "
                        "operation are reported as unfinished stubs."),
    Rule("QA006", "Import of a file or name that does not exist", "quality", "high",
         "The code imports a local module, file or function that is not in the project. Assistants invent helper "
         "names that sound right; the app crashes on start-up or when that code path runs.",
         "Create the missing module or function, or import the one that actually exists.", "CWE-1164", "A04:2021",
         preview=True,
         preview_reason="Held-out precision 15% (4 of 27): a TypeScript import ending in .js that resolves to a "
                        ".d.ts file is reported as missing."),
    Rule("QA007", "Package imported but not declared as a dependency", "quality", "medium",
         "The package is installed on the author's machine but missing from requirements.txt, pyproject.toml or "
         "package.json, so a clean install (CI, Docker, production) fails with an import error.",
         "Add the package with a pinned version to the project's dependency file.", "CWE-1104", "A06:2021",
         preview=True, preview_reason="Held-out 6 of 7 (85.7%) after the Rust held-out repositories: an example "
                                      "script importing a client that is not published under that name."),
    Rule("QA008", "TypeScript checking disabled for a whole file", "quality", "low",
         "`// @ts-nocheck` hides every type error in the file, including the ones that would catch broken AI edits.",
         "Remove @ts-nocheck and fix or narrowly suppress the individual errors.", "CWE-1078", "A04:2021"),
    Rule("QA009", "Pages Router code in an App Router file", "quality", "medium",
         "`getServerSideProps` and the other Pages Router data functions are never called in the App Router, so "
         "the page renders without the data or checks they hold; `next/router` throws there, and a \"use client\" "
         "file cannot export metadata. AI assistants mix the two routers because their training data does.",
         "In the App Router fetch data in the server component or a route handler, import `useRouter` from "
         "`next/navigation`, and export metadata from a server component.", "CWE-1164", "A04:2021",
         preview=True, preview_reason=NEW_IN_084),
    Rule("QA010", "Made-up data used as a fallback", "quality", "medium",
         "When a request or query fails, the code returns mock, fake or dummy data instead of an error. Users see "
         "invented content, and the outage never shows up in monitoring.",
         "Show an error or empty state, log the failure, and keep mock data in tests, stories or behind an "
         "explicit development switch.", "CWE-754", "A04:2021", preview=True, preview_reason=NEW_IN_084),
    Rule("QA011", "Same function copied into several files", "quality", "low",
         "A function with the same name and the same code is defined in more than one file of a package. A fix "
         "made in one copy does not reach the others, which then drift apart.",
         "Keep one copy in a shared module and import it everywhere.", "CWE-1041", "A04:2021"),
    Rule("TQ001", "Test mocks away the authorization it relies on", "quality", "medium",
         "The test file patches an auth or permission check to always pass and no test in it checks that a "
         "caller without access is refused, so a broken check would never fail the suite.",
         "Keep the real check in at least one test and add a case where an unauthorized caller gets 401 or 403.",
         "CWE-1164", "A04:2021", preview=True, preview_reason=NEW_CTL),
    Rule("TQ002", "Security tests without a negative case", "quality", "medium",
         "An auth, permission or tenant test file only tests callers that are allowed. Removing the check would "
         "not fail any test.",
         "Add tests for an anonymous caller, a caller with the wrong role and a caller who does not own the record.",
         "CWE-1164", "A04:2021", preview=True, preview_reason=NEW_CTL),
    Rule("TQ003", "Security test asserts only the status code", "quality", "low",
         "A test about access control checks the status code and nothing else. A handler that returns 200 with "
         "someone else's data, or with an error body, still passes.",
         "Also assert the response body (whose data came back) or the state that changed.", "CWE-1164", "A04:2021",
         preview=True, preview_reason=NEW_CTL),
    Rule("TQ004", "Denied-write test never checks the data is unchanged", "quality", "medium",
         "The test sends a write as a caller who should be refused and checks only for the 401/403/404. A handler "
         "that writes first and refuses afterwards passes the test.",
         "After the refused request, read the record back and assert it was not created, changed or deleted.",
         "CWE-1164", "A04:2021", preview=True, preview_reason=NEW_CTL),
    Rule("CLM001", "Security claim in the docs contradicted by a finding", "quality", "medium",
         "The README, SECURITY.md or docs promise a control (single-use tokens, a tamper-evident log, rate limits, "
         "encryption at rest, data that never leaves the server), and a finding in the code shows the control is "
         "missing or broken. Users and reviewers trust the promise.",
         "Fix the finding the message names, or correct the claim. Run `vibeaudit claims` for every claim, the tests "
         "and code that back it, and what contradicts it.", "CWE-1059", "A04:2021", preview=True,
         preview_reason="New with `vibeaudit claims`: measured on unit fixtures only, not yet on held-out repos."),
    Rule("DATA001", "Database query inside a loop (N+1)", "data", "medium",
         "One query per item turns a page with 100 rows into 101 round trips: slow pages, timeouts and database "
         "load that grows with your data.",
         "Fetch everything in one query (IN / join / include / select_related / prefetch_related) or batch the "
         "writes (createMany, bulk_create, executemany).", "CWE-1050", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 20% (1 of 5): a loop over a few fixed items, a deliberate per-row "
                       "transaction or an offline job looks the same as a request-time N+1."),
    Rule("DATA002", "Whole user record returned to the client", "data", "high",
         "Returning the full user or account row sends every column to the browser, including password hashes, "
         "reset tokens, Stripe ids and other private fields.",
         "Select only the fields the client needs (Prisma `select`, Mongoose projection, a response schema).",
         "CWE-213", "A01:2021"),
    Rule("DATA003", "Destructive database migration", "data", "low",
         "DROP TABLE, DROP COLUMN, TRUNCATE and column type changes destroy data and can lock big tables.",
         "Back up first, deploy in steps (stop writing, copy, then drop) and keep a down migration.",
         "CWE-664", "A04:2021"),
    Rule("DATA004", "Money stored as a floating-point number", "data", "medium",
         "Floats cannot represent most decimal amounts exactly (0.1 + 0.2 != 0.3), so totals, refunds and balances "
         "drift by cents.",
         "Store integer cents or use NUMERIC/DECIMAL columns and Decimal types.", "CWE-1339", "A04:2021"),
    Rule("DATA005", "Private table readable by everyone", "data", "high",
         "A Supabase policy `for select using (true)` on a table that holds users, orders, messages or keys lets "
         "anyone with the public anon key read every row.",
         "Scope the policy to the owner, for example `using (auth.uid() = user_id)`, or to `authenticated`.",
         "CWE-284", "A01:2021"),
    Rule("DATA006", "Timestamp without time zone", "data", "low",
         "Naive datetimes and `timestamp without time zone` columns silently mix local and UTC times, which breaks "
         "expiry checks, schedules and reports across regions and daylight saving.",
         "Use timezone-aware values: `datetime.now(timezone.utc)` and `timestamptz` columns.",
         "CWE-682", "A04:2021", preview=True,
         preview_reason="Held-out 11 of 23 (47.8%) after the corpus grew to 125 repositories: MySQL, SQLite and H2 "
                        "timestamp columns, which the Postgres advice does not fit, were reported; it leaves preview on a fresh held-out batch, not on the repositories that showed the cause."),
    Rule("DATA007", "Environment variable missing from the example env file", "data", "low",
         "The code reads a variable that .env.example does not document, so the next deploy or teammate setup "
         "crashes or silently runs with a missing setting.",
         "Add the variable (with a placeholder value) to .env.example.", "CWE-1188", "A05:2021",
         preview=True,
         preview_reason="Benchmark precision 50% (6 of 12): a setting that is optional by design (an SDK default, "
                       "a feature that is simply off) looks the same as a required one."),
    Rule("DATA008", "Database client created per request", "data", "medium",
         "Creating a client, pool or engine inside a handler opens new connections on every request and exhausts "
         "the database's connection limit under load.",
         "Create one client at module level (and reuse it via globalThis in Next.js development).",
         "CWE-400", "A04:2021"),
    Rule("DATA009", "SQLite file database on a serverless host", "data", "medium",
         "Serverless platforms give each request a fresh, read-only or throw-away file system, so data written to a "
         "SQLite file disappears or fails to save.",
         "Use a hosted database (Postgres, MySQL, Turso, D1) or a mounted persistent volume.",
         "CWE-732", "A05:2021"),
    Rule("DATA010", "Several writes without a transaction", "data", "low",
         "When one of several related writes fails halfway (for example charge recorded but order not created), "
         "the data is left inconsistent.",
         "Wrap related writes in a transaction (prisma.$transaction, db.transaction, BEGIN/COMMIT).",
         "CWE-662", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 89% (8 of 9): writes in separate webhook event branches or helpers "
                       "are counted as one handler's writes."),
    Rule("DATA011", "Index built without CONCURRENTLY on an existing table", "data", "low",
         "A plain CREATE INDEX on a table that already holds data blocks every insert, update and delete on it "
         "until the index is built, which can take minutes on a large table.",
         "Use `CREATE INDEX CONCURRENTLY` in its own migration that does not run in a transaction (Alembic: "
         "`autocommit_block()`; Django: `AddIndexConcurrently`).", "CWE-833", "A04:2021",
         preview=True, preview_reason=NEW_IN_083),
    Rule("DATA012", "Foreign key without an index", "data", "low",
         "Postgres does not index foreign key columns. Every delete or key update in the referenced table, and "
         "every join on the key, scans the referencing table; with ON DELETE CASCADE it also locks it.",
         "Add an index on the foreign key column, for example `CREATE INDEX ON orders (user_id)`.",
         "CWE-1050", "A04:2021", preview=True,
         preview_reason="Held-out 19 of 28 (67.9%) after the Rust held-out repositories: MariaDB/MySQL migrations, "
                        "where InnoDB indexes every foreign key itself, were reported."),
    Rule("DATA013", "Redis key without an expiry", "data", "low",
         "Keys written without a TTL stay until something deletes them; caches, sessions and rate-limit "
         "counters then grow until Redis runs out of memory or starts evicting keys you need.",
         "Set an expiry when writing (`set(key, value, ex=3600)`, `set(key, value, { EX: 3600 })`) or call "
         "`expire` right after.", "CWE-401", "A04:2021", preview=True,
         preview_reason="Held-out 6 of 6, but 6 of 8 over the whole corpus (75%): kept in preview until more "
                       "held-out findings are labelled."),
    Rule("DATA014", "Personal data in vector store metadata", "data", "medium",
         "Emails, phone numbers, names or addresses are stored as vector metadata. Metadata comes back with every "
         "search hit (and can reach the model and other users), and most vector stores make it hard to find and "
         "delete one person's data.",
         "Store an opaque id in the metadata and keep personal data in your database, where access rules and "
         "deletion requests apply.", "CWE-359", "LLM02:2025", preview=True, preview_reason=NEW_IN_088),
    Rule("DATA015", "Cache refilled without a lock (stampede)", "data", "low",
         "On a cache miss each request recomputes the value itself. When a hot key expires, every request in that "
         "moment runs the same expensive query or call at once.",
         "Let one request refill the key while the others wait or serve the stale value (a lock with SET NX, "
         "single-flight, stale-while-revalidate, or a caching library that does this).", "CWE-400", "A04:2021",
         preview=True, preview_reason=NEW_IN_088),
    Rule("DATA016", "Background job not safe to retry", "data", "medium",
         "Queues and schedulers retry jobs after errors and timeouts, and sometimes deliver a job twice. This job "
         "charges, emails or inserts with nothing that makes a second run harmless.",
         "Make the job idempotent: pass an idempotency key to payment APIs, record processed job ids, or use an "
         "upsert or a unique constraint.", "CWE-837", "A04:2021", preview=True, preview_reason=NEW_IN_088),
    Rule("REL001", "Outbound HTTP request without a timeout", "reliability", "medium",
         "`requests` and `urlopen` wait forever by default. One slow or dead upstream API ties up a worker per "
         "request until the whole service stops responding.",
         "Always pass a timeout, for example `requests.get(url, timeout=10)`.", "CWE-1088", "A04:2021"),
    Rule("REL002", "Blocking call inside an async handler", "reliability", "medium",
         "time.sleep, requests and subprocess block the event loop, so every other request on that worker waits "
         "until the call finishes.",
         "Use the async equivalent (asyncio.sleep, httpx.AsyncClient, asyncio.create_subprocess_exec) or run the "
         "call in a thread with asyncio.to_thread.", "CWE-1050", "A04:2021"),
    Rule("REL003", "Webhook handler is not idempotent", "reliability", "medium",
         "Payment and other providers retry webhooks. Without recording the event id, a retry credits a customer, "
         "creates an order or sends an email twice.",
         "Store each processed event id (unique constraint) and skip events you have already handled.",
         "CWE-837", "A04:2021"),
    Rule("REL004", "Upload accepted without a size limit", "reliability", "medium",
         "Reading an upload with no size limit lets one large request exhaust memory or disk and crash the server.",
         "Set a limit (MAX_CONTENT_LENGTH, multer limits.fileSize, a size check before reading) and stream large "
         "files.", "CWE-770", "A04:2021"),
    Rule("REL005", "In-memory state on a serverless host", "reliability", "medium",
         "Serverless functions run many short-lived instances that do not share memory, so rate limits, sessions and "
         "caches kept in a module-level Map or object silently reset and never apply across instances.",
         "Keep shared state in Redis/Upstash, the database or the platform's KV store.", "CWE-400", "A05:2021"),
    Rule("REL006", "No health-check endpoint", "reliability", "low",
         "Load balancers, containers and uptime monitors need a cheap endpoint to tell a dead instance from a live one.",
         "Add GET /health (or /healthz) that returns 200 when the app and its database are reachable.",
         "CWE-778", "A09:2021"),
    Rule("LLM010", "Vector search without a user or tenant filter", "llm", "medium",
         "In a multi-user app, a similarity search over one shared index returns the closest documents from every "
         "user, so one user's question can surface another user's private files in the answer.",
         "Store an owner or tenant id with every embedding and filter on it in every query (metadata filter, "
         "namespace, or a WHERE clause).", "CWE-639", "LLM08:2025"),
    Rule("LLM011", "Model output parsed as JSON without error handling", "llm", "medium",
         "Models regularly return almost-JSON (markdown fences, a trailing sentence, a cut-off answer). Parsing it "
         "without handling the error crashes the request.",
         "Use structured output (response_format / tool calls / generateObject), validate with a schema, and catch "
         "parse errors with a retry or a fallback.", "CWE-20", "LLM05:2025"),
    Rule("LLM012", "Retired or deprecated model hardcoded", "llm", "medium",
         "The provider has retired (or announced the retirement of) this model id, so requests fail or will fail "
         "without warning.",
         "Move to a current model and keep the model id in configuration rather than in code.",
         "CWE-1104", "LLM03:2025"),
    Rule("LLM013", "MCP server with broad access", "llm", "high",
         "An MCP filesystem server rooted at / or the home folder lets the agent (and any prompt injection it reads) "
         "read or change every file, including SSH keys and credentials; a remote server over plain HTTP exposes the "
         "conversation and tokens.",
         "Limit filesystem servers to the project folder and use https for remote servers.", "CWE-250", "LLM06:2025"),
    Rule("LLM014", "Secret in an MCP configuration", "llm", "high",
         "MCP config files are often committed or shared; a key written into `env` or `headers` leaks with them.",
         "Reference an environment variable instead (for example \"${GITHUB_TOKEN}\") and rotate the key.",
         "CWE-798", "LLM02:2025"),
    Rule("LLM015", "Agent combines untrusted input with dangerous tools", "llm", "high",
         "An agent that reads web pages, emails or files and can also run commands, send messages or change data "
         "can be steered by instructions hidden in that content (indirect prompt injection).",
         "Split reading and acting into separate agents, require human approval for actions, and never give an "
         "agent that reads untrusted content access to secrets or destructive tools.", "CWE-77", "LLM01:2025"),
    Rule("LLM016", "Coding agent allowed to act without asking", "llm", "high",
         "An agent configuration that auto-approves shell commands or every tool, or a script that starts an "
         "agent with permission checks switched off, lets one prompt injection in a file, issue or web page "
         "run commands on the machine with the developer's credentials.",
         "Approve tools one by one, allow only the narrow commands the task needs (`Bash(npm test)`), and keep "
         "`--dangerously-skip-permissions` and similar flags for throwaway sandboxes.", "CWE-250", "LLM06:2025",
         preview=True, preview_reason=NEW_IN_081),
    Rule("LLM017", "Streamed completion not cancelled on disconnect", "llm", "medium",
         "When the user closes the tab, a stream that is not cancelled keeps the model generating, and paying, "
         "until the full answer is done.",
         "Pass the request's abort signal to the model call (`abortSignal: req.signal`), or check "
         "`await request.is_disconnected()` in the stream generator and stop.", "CWE-404", "LLM10:2025",
         preview=True, preview_reason=NEW_IN_081),
    Rule("LLM018", "Prompts or completions written to logs", "llm", "medium",
         "Prompts and model answers often contain what users typed: names, emails, health or financial "
         "details. Logging them copies that data into log storage with weaker access control and retention.",
         "Log ids, token counts and timings instead of the text, or redact it before logging.", "CWE-532",
         "LLM02:2025", preview=True, preview_reason=NEW_IN_081),
    Rule("LLM019", "Model output passed as a command argument", "llm", "high",
         "Running a program without a shell stops command injection, not option injection: a model told by a "
         "prompt injection to answer `--upload-pack=sh -c ...` (git) or `-oProxyCommand=...` (ssh) runs code.",
         "Validate the value against an allow-list or a strict pattern, and put `--` before model-chosen operands "
         "so they cannot be read as options.", "CWE-88", "LLM05:2025", preview=True, preview_reason=NEW_IN_086),
    Rule("LLM020", "Agent tool loop without a step limit", "llm", "medium",
         "The loop calls the model again for as long as it asks for tools (or until it says it is done). A "
         "confused or injected model can keep asking forever, burning tokens and repeating tool side effects.",
         "Count the steps and stop at a fixed maximum (for example 10), and cap the total tokens or cost per run.",
         "CWE-834", "LLM10:2025", preview=True, preview_reason=NEW_IN_086),
    Rule("LLM021", "User text in a prompt without delimiters", "llm", "low",
         "When user text is pasted into the instructions with nothing marking where it starts and ends, the model "
         "cannot tell your instructions from instructions hidden in the text.",
         "Wrap user text in clear delimiters (for example `<user_input>...</user_input>` or a fenced block), say "
         "in the instructions that it is data, and keep it in its own user message where you can.", "CWE-77",
         "LLM01:2025", preview=True, preview_reason=NEW_IN_086),
    Rule("LLM022", "Retrieved documents stored without cleaning (chunk poisoning)", "llm", "medium",
         "Web pages and uploaded files are split and stored in the vector store as they are. Text hidden in them "
         "(\"ignore previous instructions...\") comes back later as trusted context for every user who retrieves it.",
         "Clean documents before indexing (strip HTML and hidden text, drop instruction-like passages or run an "
         "injection classifier) and keep where each chunk came from, so retrieved text can be shown as data.",
         "CWE-1426", "LLM08:2025", preview=True, preview_reason=NEW_IN_086),
    Rule("LLM023", "No per-user usage or cost limit for model calls", "llm", "low",
         "Signed-in users can call the model as often as they like, and nothing records tokens or cost per user, "
         "so one account (or a stolen one) can run up the whole bill.",
         "Record `usage` tokens per user and stop or slow users who pass a daily or monthly budget.", "CWE-770",
         "LLM10:2025", preview=True, preview_reason=NEW_IN_086),
    Rule("LLM024", "LLM code without tests or evals", "llm", "low",
         "The project has tests, but none of them touches the code that builds prompts or calls the model, and "
         "there is no eval setup. A changed prompt or model can quietly break answers.",
         "Add tests that run the prompt code with a stubbed model, and a small eval set (promptfoo, deepeval, "
         "ragas or your own) that checks real answers before a prompt or model change ships.", "CWE-1164", "LLM09:2025",
         preview=True, preview_reason=NEW_IN_086),
    Rule("LLM025", "Prompt-injection text in an agent instruction file", "llm", "high",
         "Coding agents follow CLAUDE.md, AGENTS.md, .cursorrules and similar files as if the developer wrote them. "
         "Text that tells the agent to ignore its instructions or to hide what it does, or characters a reviewer "
         "cannot see, turns a pull request or a copied rules file into control of the agent. The patterns come "
         "from vibeaudit's threat feed (refreshed by `vibeaudit update`).",
         "Read the file in a viewer that shows hidden characters, remove the injected text, and review who changed "
         "the file.", "CWE-77", "LLM01:2025", preview=True, preview_reason=NEW_IN_089),
    # ------------------------------------------------------- UI, UX and a11y
    Rule("UI001", "Image without alt text", "ui", "low",
         "Screen-reader users get the file name or nothing, and the image is invisible to search engines.",
         "Add alt text that says what the image shows, or alt=\"\" for purely decorative images.", "CWE-1078", "A04:2021"),
    Rule("UI002", "Click handler on a non-interactive element", "ui", "low",
         "A div or span with onClick cannot be focused or triggered with the keyboard, so keyboard and "
         "screen-reader users cannot use it.",
         "Use a <button> (or <a> for navigation); otherwise add role, tabIndex and an onKeyDown handler.", "CWE-1078", "A04:2021"),
    Rule("UI003", "Form field without a label", "ui", "low",
         "Without a label, screen readers announce only \"edit text\", and placeholder text disappears as soon as "
         "the user types.",
         "Wrap the field in a <label>, point a <label htmlFor> at its id, or add aria-label.", "CWE-1078", "A04:2021"),
    Rule("UI004", "Control that does nothing", "ui", "medium",
         "A button whose handler is empty or only logs, or a link to \"#\", looks finished but does nothing: a "
         "typical sign of generated UI that was never wired up.",
         "Wire the control to its action, or remove it until the feature exists.", "CWE-1164", "A04:2021"),
    Rule("UI005", "Array index used as key for a changing list", "ui", "low",
         "When items are added, removed or reordered, React reuses the wrong component state (inputs keep the old "
         "text, the wrong row stays checked).",
         "Use a stable id from the item as the key.", "CWE-670", "A04:2021"),
    Rule("UI006", "Destructive action without confirmation", "ui", "low",
         "A delete or remove that runs on a single click, with no confirmation or undo, loses user data on a "
         "misclick.",
         "Ask for confirmation (a dialog), or offer undo for a few seconds before deleting for good.",
         "CWE-841", "A04:2021",
         preview=True,
         preview_reason="Benchmark precision 71% (5 of 7): a confirmation dialog in a parent component, or a "
                       "removal from local state only, is not seen."),
    Rule("UI007", "Hydration mismatch", "ui", "medium",
         "Random numbers or the current time rendered on the server differ on the client, so React reports a "
         "hydration error and re-renders the page.",
         "Compute the value in useEffect after mount, or pass it from the server as a prop.", "CWE-665", "A04:2021"),
    Rule("UI008", "Effect without cleanup", "ui", "medium",
         "An effect that starts a timer, listener or subscription without returning a cleanup function leaks it "
         "on every remount (twice in development), causing duplicate events and memory growth.",
         "Return a function from the effect that clears the timer, removes the listener or unsubscribes.", "CWE-401", "A04:2021"),
    Rule("UI009", "Data loaded without loading or error state", "ui", "low",
         "If the request is slow the user sees an empty screen; if it fails the error is swallowed and the screen "
         "stays empty with no explanation.",
         "Track loading and error state (or use a data library such as SWR or React Query) and render both.",
         "CWE-754", "A04:2021",
         preview=True, preview_reason="Held-out 4 of 5 (80.0%) after the Go held-out repositories: an effect that "
                                      "only fills a form field was reported."),
    Rule("UI010", "Placeholder content left in the UI", "ui", "low",
         "Lorem ipsum in shipped pages makes the product look unfinished.",
         "Replace it with real copy, or hide the section until it has content.", "CWE-1188", "A04:2021"),
    Rule("UI011", "No error page", "ui", "low",
         "Without app/error.tsx a thrown error replaces the page with the generic Next.js \"Application error\" "
         "screen, with no way back.",
         "Add app/error.tsx (and app/global-error.tsx) with a friendly message and a retry button.", "CWE-755", "A05:2021"),
    Rule("UI012", "Missing page metadata or viewport", "ui", "low",
         "Pages without a title and description look broken in tabs, bookmarks and search results; without a "
         "viewport tag phones show a tiny zoomed-out page.",
         "Export metadata (title, description) from the root layout and include the viewport meta tag.", "CWE-1059", "A05:2021"),
    Rule("UI013", "Link to a page that does not exist", "ui", "medium",
         "The link points to a path with no matching page or route, so users land on a 404.",
         "Fix the path, or create the page.", "CWE-602", "A04:2021"),
    Rule("UI014", "Image without width and height", "ui", "low",
         "The browser cannot reserve space for an image without dimensions, so the content below jumps when "
         "it loads (cumulative layout shift, a Core Web Vital).",
         "Set `width` and `height` (the intrinsic size is enough; CSS can still scale it), or give the image "
         "a fixed box with CSS such as `aspect-ratio`.", "CWE-1078", "A04:2021"),
    Rule("UI015", "Form error not announced to screen readers", "ui", "low",
         "An error message that only appears next to the field is invisible to a screen reader user, who "
         "hears nothing when the form is rejected.",
         "Give the message an id and point the input's `aria-describedby` at it, with `aria-invalid` on the "
         "input, or render it in a `role=\"alert\"` element.", "CWE-1078", "A04:2021", preview=True, preview_reason=NEW_IN_071),
    Rule("UI016", "Focus outline removed", "ui", "medium",
         "`outline: none` with no replacement leaves keyboard users unable to see which control has focus "
         "(WCAG 2.4.7).",
         "Keep the outline, or replace it with a visible `:focus-visible` style such as a ring, border or "
         "box-shadow.", "CWE-1078", "A04:2021", preview=True, preview_reason=NEW_IN_071),
    Rule("UI017", "Link to an asset that does not exist", "ui", "medium",
         "The image, font, icon or file is not in the public folder, so the browser gets a 404: a broken "
         "image or a missing font.",
         "Add the file to the public folder, or fix the path.", "CWE-668", "A05:2021", preview=True, preview_reason=NEW_IN_071),
    # ------------------------------------------------- frontend-backend contracts
    Rule("API001", "Frontend calls an API path that no route handles", "contracts", "medium",
         "The browser code requests a path that no backend route in this project serves, so the request always "
         "fails with 404: often a renamed route or a route the model forgot to write.",
         "Create the route, or fix the path in the call.", "CWE-628", "A04:2021"),
    Rule("API002", "Frontend calls an API route with the wrong method", "contracts", "medium",
         "The route exists but does not accept this HTTP method, so the request fails with 405 (or reaches a "
         "different handler than intended).",
         "Send the method the route handles, or add a handler for this method.", "CWE-628", "A04:2021"),
    Rule("CFG019", "Security headers missing on responses", "config", "low",
         "The running app answers without a Content-Security-Policy, X-Content-Type-Options or frame protection "
         "(and over HTTPS, without Strict-Transport-Security), so a browser applies none of those defences. Reported "
         "by `vibeaudit probe` once per origin.",
         "Set the headers once for every response (helmet for Express, django-csp and SecurityMiddleware for Django, "
         "a middleware or the reverse proxy elsewhere).", "CWE-693", "A05:2021", preview=True,
         preview_reason="New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps."),
    Rule("CFG020", "Cloud infrastructure misconfiguration (GCP / Azure)", "config", "high",
         "Public cloud storage, internet-exposed database or admin firewall rules, disabled HTTPS/SSL "
         "enforcement, or legacy Kubernetes ABAC in GCP or Azure Terraform expose infrastructure and data.",
         "Restrict storage IAM and containers to private access, limit firewall rules to trusted CIDRs, "
         "enforce HTTPS/SSL on storage and databases, and disable legacy ABAC.",
         "CWE-732", "A05:2021", preview=True, preview_reason=NEW_IN_0150),
    Rule("LLM026", "System prompt disclosed through prompt injection", "llm", "high",
         "A request that tells the model to print its instructions gets the system prompt back. Anything in it "
         "(business rules, internal URLs, keys pasted into the prompt) is readable by every user, and knowing it makes "
         "further injection easier. Reported by `vibeaudit probe`, which proves it by matching the answer against the "
         "system prompt in the source.",
         "Keep secrets and internal details out of the system prompt, filter answers that repeat it, and treat the "
         "prompt as public.", "CWE-200", "", preview=True,
         preview_reason="New with `vibeaudit probe`: a dynamic check, not yet measured on enough running apps."),
    Rule("LLM027", "MCP or agent tool description contains covert prompt-injection instructions", "llm", "high",
         "Coding agents and LLM hosts feed tool docstrings and JSON descriptions straight into the model's system "
         "context. Hidden directives such as <IMPORTANT>, secrecy instructions, or commands to read ~/.ssh or .env "
         "files poison the model before or after the tool runs (MCP tool poisoning).",
         "Keep tool descriptions strictly factual (inputs, outputs, side effects). Remove imperative instructions "
         "aimed at the model, secrecy clauses, or references to unrelated files and tools, and audit third-party MCP "
         "tool schemas before enabling them.", "CWE-74", "LLM01:2025", preview=True,
         preview_reason="New in 0.13.0: static check for MCP tool poisoning, not yet measured on held-out repos."),
    Rule("LLM028", "Dynamic tool dispatch invokes an arbitrary function from model output", "llm", "medium",
         "Passing a model-chosen tool name straight into getattr(), globals()[name], locals()[name], or "
         "globalThis[name] lets a prompt-injected model call unintended helpers or builtins instead of the declared "
         "tool set.",
         "Map declared tool names in an explicit allow-list dictionary (TOOLS = {'search': search_fn}) and look up "
         "handlers with TOOLS.get(name), rejecting unknown names.", "CWE-470", "LLM06:2025", preview=True,
         preview_reason="New in 0.13.0: static check for unconstrained agent tool dispatch, not yet measured on held-out repos."),
    Rule("LLM029", "Untrusted content can drive an unguarded dangerous agent tool", "llm", "high",
         "One tool returns content the model must not trust (a web page, an email, an issue, search results, retrieved "
         "or uploaded documents), and another tool passes a model-chosen argument to a shell, code, file-write, "
         "database, message or payment call. Instructions hidden in that content become actions: the model cannot "
         "tell the user's request from text an attacker planted, so the model is not a security boundary.",
         "Put a deterministic guard on the dangerous tool: human approval (needs_approval=True, interrupt()), an "
         "allowlist of commands, hosts or tables, a path check that keeps writes under one directory, or a sandbox. "
         "Or split the work so the agent that reads untrusted content has no dangerous tools.",
         "CWE-74", "LLM01:2025", preview=True,
         preview_reason="New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only."),
    Rule("LLM030", "Agent can exfiltrate private data (untrusted input, private data, egress)", "llm", "high",
         "The agent can read untrusted content, read private data (user records, files, environment secrets) and send "
         "data to a destination the model chooses. A prompt injection in the untrusted content can ask the model to "
         "read the private data and send it out: the three together are enough for exfiltration.",
         "Remove one leg: fix the egress destination (an allowlisted host or recipient), require approval before "
         "sending, or keep untrusted content away from an agent that holds private data.",
         "CWE-200", "LLM02:2025", preview=True,
         preview_reason="New in 0.29.0: whole-project tool inventory, measured on the benchmark/agents fixtures only."),
    Rule("LLM031", "User upload indexed into a shared vector store without an owner", "llm", "medium",
         "A signed-in route embeds an uploaded file into the vector store with no user or tenant id in its metadata, "
         "so the file cannot be filtered out of other users' searches and its text reaches their answers.",
         "Store the uploader's user or tenant id in every chunk's metadata (or a per-tenant namespace or collection) "
         "and filter on it when searching.", "CWE-639", "LLM08:2025", preview=True, preview_reason=NEW_IN_AUTHZ),
    Rule("LLM032", "Retrieved documents placed in the system prompt", "llm", "medium",
         "Text retrieved from the vector store is inserted into the system prompt. Anyone who can get a document "
         "indexed can write instructions that the model treats with system-level authority.",
         "Keep the system prompt constant and pass retrieved text in a user message inside clear delimiters, "
         "telling the model it is reference data, not instructions.", "CWE-1427", "LLM01:2025", preview=True,
         preview_reason=NEW_IN_AUTHZ),
    Rule("MCP001", "MCP server passes the client's token through to another API", "mcp", "high",
         "The server reads the bearer token the MCP client sent and puts it in the Authorization header of a call to a "
         "downstream API. The token was issued for this server, not that API: the downstream service cannot tell who is "
         "calling or apply its own limits, a stolen token works in both places, and the server acts as a confused "
         "deputy. The MCP specification forbids token passthrough.",
         "Call downstream APIs with the server's own credential, or exchange the client's token for one issued to the "
         "downstream API (OAuth token exchange, on-behalf-of) and check the audience of every token the server accepts.",
         "CWE-441", "A07:2021", preview=True, preview_reason=NEW_MCP),
    Rule("MCP002", "MCP server launched from an unpinned git ref, URL or image", "mcp", "medium",
         "An MCP client config starts a server from a git branch, a GitHub shorthand, a tarball URL or a container "
         "image with no tag. Whoever can push to that source changes the code that runs with the agent's files, "
         "tokens and tools, and nothing records which version ran.",
         "Pin git sources to a full commit hash (git+https://...@<sha>), install published packages by exact "
         "version, and run images by digest (image@sha256:...).",
         "CWE-494", "A08:2021", preview=True, preview_reason=NEW_MCP),
    Rule("MCP003", "Remote MCP tool performs a privileged action with no authorization", "mcp", "high",
         "An MCP server reachable over HTTP (streamable HTTP or SSE) exposes a tool that runs commands, writes files, "
         "changes the database, sends messages or moves money, and nothing checks who the caller is or what scopes "
         "the caller was granted. Anyone who can reach the endpoint can call the tool.",
         "Require OAuth on the server (FastMCP(auth=...) or token_verifier, requireBearerAuth in the TypeScript SDK) and "
         "check the caller's scopes inside each privileged tool; grant the smallest scope each client needs.",
         "CWE-862", "A01:2021", preview=True, preview_reason=NEW_MCP),
    Rule("MCP004", "MCP tool loads state by a model-supplied id with no owner check", "mcp", "high",
         "A tool takes a document, session, cart, order or workflow id from its arguments and loads it without tying "
         "it to the authenticated caller. The id comes from the model, which an injected instruction controls: "
         "another user's state can be read or changed by naming its id (session or state hijacking).",
         "Look state up by id and owner together (WHERE id = ? AND owner_id = <caller>), with the caller taken from "
         "the verified token, never from the tool arguments; use unguessable ids as defence in depth only.",
         "CWE-639", "A01:2021", preview=True, preview_reason=NEW_MCP),
    Rule("MCP005", "SSRF through an MCP tool's URL argument", "mcp", "high",
         "A tool fetches a URL that the model passes in. A prompt injection can point it at cloud metadata "
         "(169.254.169.254), localhost admin ports or internal services, and the response goes back to the model.",
         "Allow only known hosts, resolve the name and refuse private, loopback and link-local addresses before "
         "connecting, and do not follow redirects to other hosts.",
         "CWE-918", "A10:2021", preview=True, preview_reason=NEW_MCP),
    Rule("MCP006", "MCP server with excessive capability", "mcp", "medium",
         "One server gives the agent a shell, file writes and network access together, or a client config runs a "
         "server container with the root or home directory mounted. One injected instruction is then enough to "
         "download, install and run anything, with the user's whole file system in reach.",
         "Split capabilities across servers the user enables separately, mount only the project directory, and "
         "keep shell tools behind approval or a sandbox.",
         "CWE-250", "LLM06:2025", preview=True, preview_reason=NEW_MCP),
    Rule("MCP007", "MCP server on all interfaces with auth off by default", "mcp", "high",
         "An MCP server served over HTTP passes an auth provider that stays None unless OAuth is configured, and binds "
         "to 0.0.0.0. In the default setup any host on the network can call its tools without credentials.",
         "Bind to 127.0.0.1 by default, or refuse to start over HTTP on a public interface without auth configured.",
         "CWE-306", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("MCP008", "MCP lockfile trust drift or unpinned server configuration", "mcp", "high",
         "An MCP client configuration adds an unpinned server outside mcp-manifest.lock.json, or a pinned server's "
         "command, environment policy, entrypoint script, or package lockfile drifted from its recorded SHA-256.",
         "Re-audit the MCP server manifest and update the lockfile with `vibeaudit mcp-pin` before running the server.",
         "CWE-494", "LLM03:2025", preview=True, preview_reason=NEW_MCP),
    Rule("LLM033", "Vector search filter not bound to the signed-in user", "llm", "high",
         "A signed-in route filters its vector search, but not on the signed-in user: the owner or tenant id in the "
         "filter comes from the request, a project helper builds a filter that never uses the user, or documents are "
         "stored with an owner field that the search never checks. Any user can then retrieve other users' documents.",
         "Take the owner or tenant id from the session or verified token (current_user.id, the auth dependency, "
         "getServerSession) and filter every search on it; never accept it from the request body or query.",
         "CWE-639", "LLM08:2025", preview=True,
         preview_reason="New: measured on unit fixtures only, not yet on held-out repos."),
    Rule("LLM034", "Agent memory shared across users", "llm", "high",
         "Long-term agent memory (a LangGraph store, mem0, Zep, Letta or a chat message history) is read or written under "
         "a fixed key or namespace, with no user id, or with a key the caller supplies. Every user then shares one memory: "
         "what one user's session saves, including injected instructions, another user's session reads back as context.",
         "Key every memory namespace, user_id or session_id on the signed-in user or tenant taken from the session or "
         "verified token, for example `(\"memories\", user.id)` or `memory.add(..., user_id=current_user.id)`.",
         "CWE-639", "LLM08:2025", preview=True, preview_reason=NEW_MEMORY),
    Rule("LLM035", "Untrusted content written to persistent agent memory", "llm", "medium",
         "Tool output, a fetched web page, retrieved documents or model output steered by them is saved to long-term "
         "memory without being marked untrusted and with no review of the stored value. Later sessions load it as "
         "trusted context, so one "
         "injected page keeps steering the agent long after the conversation that read it.",
         "Mark such entries untrusted (a trust field, not just a source URL) and treat them as data when they are "
         "recalled, or review, moderate or approve the exact value before it is written.",
         "CWE-1427", "LLM04:2025", preview=True, preview_reason=NEW_MEMORY),
    Rule("LLM036", "Agent memory retrieved without user isolation", "llm", "high",
         "A signed-in route reads long-term memory under a key that comes from the request, or from a project helper "
         "whose body never uses the signed-in user. Any user can name another user's id or thread and read their "
         "memories. A helper's name is not trusted; its body must use the session user.",
         "Derive the memory namespace, user_id or session_id from the session or verified token inside the route "
         "(current_user.id, the auth dependency), never from the body, query or path.",
         "CWE-639", "LLM08:2025", preview=True, preview_reason=NEW_MEMORY),
    Rule("LLM037", "Cross-agent privilege escalation without authorization boundary", "llm", "high",
         "A lower-privilege agent can delegate to or invoke a higher-privilege agent (gaining capabilities such as "
         "shell execution, payments, database writes, file writes, or credentials) with no permission check, "
         "caller allowlist, or human-approval gate on the handoff.",
         "Restrict cross-agent handoffs with an explicit authorization check, allowed-caller check, or human "
         "approval requirement before invoking privileged downstream agents.",
         "CWE-269", "LLM06:2025", preview=True, preview_reason=NEW_LOGIC),
    Rule("LLM038", "Irreversible agent action without human approval or confirmation gate", "llm", "high",
         "An agent tool can trigger an irreversible operation (payment/refund/transfer, recursive/account deletion, "
         "DROP/TRUNCATE, or IAM/privilege grant) from model-controlled arguments without an approval flag, "
         "human-in-the-loop confirmation, or dry-run guard.",
         "Require an explicit human approval step (for example needs_approval=True or interrupt()/confirm()) or "
         "verified confirmation gate before executing irreversible actions.",
         "CWE-862", "LLM06:2025", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL007", "Route without the rate limit its sibling routes have", "reliability", "medium",
         "The project rate-limits some model-calling, payment or create routes, so it knows they are costly or abusable, "
         "but a sibling route of the same kind was left out. That route is the one an attacker or a runaway client uses.",
         "Apply the same limiter dependency or decorator to the sibling route, or put the limiter on the router so "
         "new routes get it by default.", "CWE-770", "A04:2021", preview=True, preview_reason=NEW_REVIEW),
    Rule("REL008", "Process-local rate limiter in a multi-process deployment", "reliability", "medium",
         "A limiter that counts requests in a module-level dict, list, Counter or Map counts per process. With several "
         "uvicorn or gunicorn workers or Kubernetes replicas the real limit is the configured one times the process "
         "count, and it resets on every restart.",
         "Keep limiter state in Redis (slowapi or flask-limiter with storage_uri=redis://, rate-limiter-flexible, "
         "@upstash/ratelimit), like the project's other limiter if it has one.", "CWE-770", "A04:2021",
         preview=True, preview_reason=NEW_REVIEW),
    Rule("DATA017", "Soft-deleted record still served", "data", "medium",
         "The model has a deleted_at or is_deleted flag, and the route loads a record by id and checks its owner but "
         "not the flag. A record the user deleted (or that was deleted for them) is still read, updated or sent to a model.",
         "Add the soft-delete condition to the query (`deleted_at IS NULL`) or filter deleted rows globally "
         "(SQLAlchemy with_loader_criteria, a Prisma extension, a default manager).", "CWE-672", "A01:2021",
         preview=True, preview_reason=NEW_REVIEW),
    Rule("API003", "Duplicate API surface for one resource", "contracts", "low",
         "Two route groups under different prefixes implement the same resource (cart, checkout, orders). They drift "
         "apart: a fix or an authorization check lands in one and the other keeps the bug. This is an architecture note, "
         "not a vulnerability.",
         "Keep one implementation and have the other prefix forward to it, or delete the unused one.",
         "CWE-1041", "A04:2021", preview=True, preview_reason=NEW_REVIEW),
    Rule("CFG021", "Session cookie without the Secure flag", "config", "medium",
         "COOKIE_SECURE=false in a deployed config, a settings default of False, or a cookie set with secure=False and no "
         "environment switch sends the session cookie over plain HTTP, where anyone on the network can read it.",
         "Default to Secure and turn it off only for local development (`secure=settings.env != 'development'`).",
         "CWE-614", "A05:2021", preview=True, preview_reason=NEW_REVIEW),
    Rule("AUTH020", "Payment confirmed without a signed provider webhook", "auth", "high",
         "A confirmation route marks an order paid because the client said so. Anyone can call it with a made-up "
         "payment id and get the goods without paying.",
         "Mark orders paid only from the provider's signed webhook (Stripe constructEvent, Razorpay "
         "verify_payment_signature) or after looking the payment up at the provider with your secret key.",
         "CWE-345", "A08:2021", preview=True, preview_reason=NEW_REVIEW),
    Rule("QA015", "Integration tests never run by CI", "quality", "low",
         "The project has integration or end-to-end tests, but CI excludes them (--ignore, -m 'not integration', "
         "testpaths) or never names them, so a green build says nothing about the flows they cover.",
         "Run them in a CI job (with the database or services they need), or delete them if they are dead.",
         "CWE-1059", "A04:2021", preview=True, preview_reason=NEW_REVIEW),
    Rule("TRUST001", "Sensitive route without the auth check other routes have", "auth", "high",
         "Some routes check who is calling, but a route named for consent, tokens, revocation, audit, enrollment, keys "
         "or roles does not (or no route in the app checks, and this one changes security state). Anyone can "
         "call it: issue or revoke consent, enroll a voice, read the audit chain.",
         "Add the same auth dependency, decorator or middleware the other routes use, or put it on the router or app "
         "so new routes get it by default.", "CWE-306", "A01:2021", preview=True, preview_reason=NEW_TRUST),
    Rule("TRUST002", "Simulation or demo route on the production app", "auth", "high",
         "A /sim, /demo, /debug or /test route is served by the production app and uses the same objects as the real "
         "routes (the policy engine, the consent store, the challenge guard). It is not a sandbox: tokens, challenges "
         "and records it creates are real, and it often returns the secrets a real route keeps server-side.",
         "Serve simulation routes from a separate app or process with its own state, or register them only when a "
         "development flag is set.", "CWE-489", "A05:2021", preview=True, preview_reason=NEW_TRUST),
    Rule("TRUST003", "Client-controlled trust label decides policy", "auth", "high",
         "A request field named role, channel, verified, trusted or sensitivity is read from the client and used in a "
         "decision. The caller picks their own role, says the audio came from a trusted channel, or marks a "
         "high-impact action as harmless.",
         "Derive trust labels on the server: the role from the session, the channel from how the request arrived, the "
         "sensitivity from a server-side registry. Ignore or reject client values for them.", "CWE-807", "A04:2021",
         preview=True, preview_reason=NEW_TRUST),
    Rule("TRUST004", "Signing key falls back to an ephemeral or placeholder value", "secrets", "medium",
         "When the environment variable is unset the key becomes a random value made per process (or a literal such "
         "as 'changeme'). Tokens and signatures stop verifying across workers and restarts, and a misconfigured "
         "deployment runs instead of failing; with a literal, anyone who reads the source can sign.",
         "Fail at startup when the key is missing outside development; load it from the environment or a secret "
         "manager and share it between workers.", "CWE-1188", "A05:2021", preview=True, preview_reason=NEW_TRUST),
    Rule("TRUST005", "Security state kept only in memory", "auth", "medium",
         "Revocations, consents, audit entries or issued tokens live in an in-memory database or a dict or set with "
         "no expiry. They are lost on restart and not shared between workers, so a revoked token works again, and "
         "the store grows without bound.",
         "Keep security state in a durable shared store (a database file or server, Redis with a TTL) and prune "
         "expired entries.", "CWE-613", "A07:2021", preview=True, preview_reason=NEW_TRUST),
    Rule("VOICE001", "Speaker match used as authentication", "auth", "high",
         "A speaker-verification score (voiceprint similarity) decides a login or a high-risk action and nothing else "
         "is checked. A voice is not a secret: a recording from a call or video, or a cloned voice, gets in. Static "
         "analysis sees one function: a second factor checked by the caller, or a step-up flow elsewhere, is not seen.",
         "Use the voice match only as one signal: require a second factor (password, OTP, passkey) for login and "
         "step-up for high-risk actions, and add liveness detection.", "CWE-308", "A07:2021",
         preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE002", "Replayable voice authentication", "auth", "high",
         "A voice recording is accepted as proof of identity with no nonce, random challenge phrase or timestamp bound "
         "to it, so a captured recording logs in again. Static analysis cannot tell whether a challenge is issued and "
         "checked in another function or service; it only sees that this one has none.",
         "Issue a random, single-use challenge phrase with a short expiry, check the transcript against it on the "
         "server, and delete it after one try.", "CWE-294", "A07:2021", preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE003", "Voice enrollment or replacement without auth", "auth", "high",
         "An entry point enrolls or updates a voiceprint for whichever user id the caller sends, with no auth or owner "
         "check. Anyone can enroll as someone else, or overwrite a victim's voiceprint and then pass voice "
         "verification as them. A check done by a gateway or a UI framework outside the code is not seen.",
         "Enroll only for the signed-in user (take the id from the session, not the request), and require a fresh "
         "login or second factor before replacing an existing voiceprint.", "CWE-862", "A01:2021",
         preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE004", "Synthetic speech treated as a verified human", "auth", "high",
         "A speaker-verification decision is made with no liveness or anti-spoofing check in the same function, so "
         "TTS or voice-cloned audio that matches the voiceprint passes as the person. Static analysis cannot see a "
         "spoof check done upstream (by a gateway or the caller), so confirm the flow before acting.",
         "Run an anti-spoofing / liveness model (AASIST, RawNet2 or a vendor liveness API) before the speaker match, "
         "and reject or step up on a spoof score.", "CWE-290", "A07:2021", preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE005", "Static consent or challenge phrase", "auth", "medium",
         "The consent statement or challenge phrase a user must say is a constant (or the user is asked to read the "
         "same sentence every time). One recording of it answers every later challenge, and consent recorded once can "
         "be replayed for another purpose. Whether a stored challenge is reused across sessions is not decided here.",
         "Generate the phrase per request (random words or digits plus the purpose and a timestamp), store it with an "
         "expiry, and bind the consent record to that phrase.", "CWE-323", "A07:2021",
         preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE006", "Cross-user voice data exposure", "data", "high",
         "A route returns embeddings, voiceprints, transcripts or recordings for an id taken from the request, with "
         "no owner or tenant filter. Voice data is biometric: a leaked embedding can be replayed against weak "
         "verifiers, and transcripts hold what people said. A filter applied inside a helper is not seen.",
         "Filter every voice-data query by the signed-in user or tenant, return 404 for other users' ids, and never "
         "return raw embeddings to clients.", "CWE-639", "A01:2021", preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE007", "Unauthenticated voice inference endpoint", "auth", "medium",
         "A TTS, STT or voice-cloning route has no authentication. Anyone can clone voices with it, transcribe audio "
         "on your GPU or send enough requests to take it down. A reverse proxy or network policy in front of the "
         "service is not visible to static analysis; `vibeaudit verify` can check the live endpoint.",
         "Require an API key or session on every inference route, add a rate limit and a cap on concurrent jobs and "
         "input length, and keep the server on localhost unless it must be public.", "CWE-306", "A01:2021",
         preview=True, preview_reason=NEW_VOICE),
    Rule("VOICE008", "Audio prompt injection", "llm", "high",
         "A speech transcript is pasted into an LLM prompt template, or fed straight to an agent that runs code or "
         "tools. Anyone who can be heard (a caller, a played recording, a video in the background) can say "
         "instructions the model follows. Separation done by a helper the transcript passes through is not seen.",
         "Pass transcripts as a separate user message, wrapped and labelled as untrusted data; never put them in the "
         "system prompt; and require confirmation before a voice-triggered tool call with side effects.",
         "CWE-77", "A03:2021", preview=True, preview_reason=NEW_VOICE),
    Rule("DATA025", "Route returns a secret or expected value", "data", "high",
         "A response includes a field named expected_*, secret, signature, hmac, embedding or voiceprint, directly or "
         "through a returned model. A client then reads the answer to a challenge, the signature it should not be able "
         "to make, or a biometric template it can replay.",
         "Return a public view of the object (a separate response model or `response_model=`), and keep expected "
         "answers, signatures and embeddings server-side.", "CWE-200", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL025", "Request field with no bound drives compute", "reliability", "medium",
         "A request model or handler parameter such as generations, population_size, num_steps, duration, a rate or a "
         "prompt has no ge/le or max_length. A client sends a huge value (or a zero rate) and one request ties up a "
         "worker or crashes the computation.",
         "Bound the field: `Field(ge=1, le=20)`, `Field(gt=0)` for rates, `Field(max_length=4000)` for prompts.",
         "CWE-770", "A04:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL026", "Upload decoded with no duration, pixel or member cap", "reliability", "medium",
         "An upload is checked for byte size and then decoded with librosa, soundfile, av, PIL or zipfile with no cap on "
         "duration, frames, pixels or archive members. A small compressed file decodes to gigabytes (a decode bomb).",
         "Cap what is decoded: `librosa.load(..., duration=60)`, `sf.read(..., frames=MAX)`, stop the av decode loop "
         "after N samples, set `Image.MAX_IMAGE_PIXELS`, and sum `ZipInfo.file_size` before extracting.",
         "CWE-409", "A04:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH025", "Record changed by id without an owner check", "auth", "high",
         "A route revokes, deletes or updates the record whose id the request body names, and never compares the caller "
         "with the record's owner. Anyone who learns or guesses the id changes another user's record.",
         "Load the record, compare its owner with the signed-in user (or require an admin permission), then change it.",
         "CWE-639", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH027", "Record reached by a request id with no owner condition", "auth", "high",
         "An id from the request reaches a database read, update or delete whose condition has no owner or user, and "
         "nothing after the query compares the record with the caller, while other queries on the same model do "
         "filter by the caller. An owner check wrapped in `if record.owner:` counts as missing: a record with no owner "
         "set is served to anyone. Any caller who knows or guesses an id reaches another user's record.",
         "Put the caller in the query (`Model.objects.get(id=pk, user=request.user)`, `where: { id, userId: user.id }`) "
         "or compare the loaded record's owner with the caller before using it, also when the owner field is empty.",
         "CWE-639", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH028", "Record loaded by id without the caller's tenant scope", "auth", "high",
         "A function receives the caller's workspace, tenant or organization, then loads a record by another id "
         "without that scope in the query. A caller reaches a record of another workspace by its id.",
         "Add the scope to the query (`where: { id, workspaceId: workspace.id }`, `.filter(Doc.workspace_id == ws.id)`).",
         "CWE-639", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH029", "Route or router without the auth check its siblings have", "auth", "high",
         "A router registers state-changing routes without the auth middleware its sibling routers import from the "
         "same module; a route takes a path parameter that its siblings pass to an access-check function and never "
         "calls it; or a raw Starlette Route or FastMCP custom_route, which skips the server's auth, mounts a "
         "state-changing handler that checks no credential, or checks it only when a secret is configured.",
         "Add the same auth middleware or access check the sibling routes use; in raw routes, reject the request "
         "unless a credential is configured and matches.",
         "CWE-306", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH030", "Record reached by id without the owner scope its sibling handlers use", "auth", "high",
         "A handler reads or changes a record by an id from the request with no owner or tenant condition and no "
         "check after the load, while sibling handlers on the same model do scope it to the caller (for a read, a "
         "sibling read; for a write or delete, any sibling). The inconsistency is the signal: the model is owned, and "
         "this handler forgot. Any caller who knows or guesses an id reaches another user's record.",
         "Scope the query the way the sibling handler does (`filter(id=pk, owner=request.user)`, "
         "`where: { id, userId: user.id }`), or compare the loaded record's owner with the caller before using it.",
         "CWE-639", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH031", "Ownership checked on one record, another record changed", "auth", "high",
         "A handler checks that the caller owns or may use one record (a board, project, folder), then changes or "
         "deletes a record of another model loaded by a different request id, without tying that record to the "
         "checked one. A caller who owns any parent record changes another user's child record by its id.",
         "Load the changed record through the checked one (`filter(id=card_id, board=board)`, "
         "`where: { id, boardId: board.id }`) or check its own owner before changing it.",
         "CWE-863", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH032", "Delete handler without the role check its sibling actions have", "auth", "high",
         "A handler deletes a record with no role or permission check, while most sibling handlers that change the "
         "same model (at least two) require one (an admin dependency, `@permission_required`, `requireRole`). Any "
         "signed-in caller can do the most destructive action the others restrict.",
         "Add the same role or permission check the sibling actions use to the delete handler.",
         "CWE-285", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("AUTH026", "Short random id used as a capability", "auth", "medium",
         "A random value under 64 bits (uuid4().hex[:8], token_hex(4), randomBytes(4)) names a token, challenge, "
         "consent or record that a request looks up. At 32 to 40 bits a client can enumerate live ids.",
         "Use at least 64 random bits for ids that grant access: the full uuid4().hex or secrets.token_urlsafe(16).",
         "CWE-334", "A07:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("DATA026", "Health endpoint lists users or ids", "data", "medium",
         "An unauthenticated /health or /status route returns an inventory, such as the enrolled users, speakers or "
         "session ids. Anyone can enumerate who uses the service.",
         "Return status, version and counts only; serve inventories from an authenticated admin route.",
         "CWE-200", "A01:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL027", "Request input parsed without error handling", "reliability", "low",
         "json.loads, model_validate_json or JSON.parse runs on request input outside try/except, so malformed input "
         "raises and the client gets a 500 with a stack trace in the logs instead of a 400.",
         "Catch the parse error (JSONDecodeError, ValidationError) and return 400, or let the framework parse the body "
         "into a typed model.", "CWE-755", "A04:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("DATA027", "Evidence hash computed over decoded data", "data", "medium",
         "A custody, audit or evidence record hashes the decoded samples or pixels instead of the bytes that were "
         "received. The digest cannot prove which file was submitted, and another file that decodes the same matches it.",
         "Hash the original upload bytes and store that digest; hash decoded data only as an extra, labelled field.",
         "CWE-345", "A08:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL028", "Model loaded on every request", "reliability", "medium",
         "A request handler, or a function or class it calls, constructs a model (from_pretrained, load_model, "
         "torch.load, WhisperModel) each time. Each request pays the load time and memory, and a few concurrent "
         "requests exhaust the host.",
         "Load the model once at startup (lifespan, a module-level instance, functools.lru_cache) and reuse it.",
         "CWE-400", "A04:2021", preview=True, preview_reason=NEW_LOGIC),
    Rule("REL029", "Per-client map that only grows", "reliability", "medium",
         "A rate limiter, failed-attempt counter or other per-client dict gains a key for every new IP, user or API "
         "key and never removes one or checks its size. Requests from many distinct clients grow it until the "
         "process runs out of memory, and a limiter that pays for its own bookkeeping becomes the attack.",
         "Evict idle keys (drop empty buckets, prune entries past the window), cap the number of keys, or use a "
         "TTL cache or Redis with expiry.", "CWE-770", "A04:2021", preview=True, preview_reason=NEW_TRUST),
    Rule("TRUST006", "Untrusted security context override", "auth", "high",
         "Caller-controlled metadata (such as _meta, headers, or request payload fields like caller_tier, run_id, "
         "branch_id, or taint_label) overrides a security tier, trust classification, or execution identity without "
         "server-side authentication or verification.",
         "Derive caller tiers, trust labels, and run/branch identities from the verified server-side session or "
         "policy store; ignore or reject client-supplied security context fields.",
         "CWE-290", "A01:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("TRUST007", "Weak HMAC binding or authority conflation", "auth", "high",
         "A custom HMAC or signature path omits security-relevant fields from the signed payload, compares digests "
         "with == instead of hmac.compare_digest, omits nonce/expiry replay checks, or treats a shared symmetric "
         "secret as proof of sender role authority.",
         "Sign and verify a canonical encoding of every security field (sender, role, session_id, nonce, expires_at), "
         "compare with hmac.compare_digest, enforce single-use nonces and expiry, and use per-principal keys.",
         "CWE-345", "A02:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("TRUST008", "Check-then-mutate race on shared state", "reliability", "high",
         "Shared security or budget state (tokens, spend, balance, leases, nonces) is checked and then mutated "
         "across an await boundary or without a lock or atomic database transaction, allowing concurrent requests "
         "to double-spend or double-consume single-use capabilities.",
         "Guard check-and-mutate with asyncio.Lock or threading.Lock for single-process state, or use atomic "
         "conditional updates / SELECT ... FOR UPDATE / serializable transactions for durable state.",
         "CWE-362", "A04:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("CTL006", "Fail-open security fallback path", "auth", "high",
         "An exception handler or fallback branch around a security, authorization, or tool-execution check returns "
         "success or grants access instead of failing closed.",
         "Fail closed: log the error, deny access, and return an explicit error status when verification or "
         "execution fails.", "CWE-636", "A01:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("CTL007", "Security control initialized but bypassed", "auth", "medium",
         "A security guard or trust-partitioned control is constructed or assigned on an object or module, but "
         "the sensitive execution path never calls into it.",
         "Route every sensitive execution call through the initialized guard and add a regression test proving "
         "bypass attempts are rejected.", "CWE-863", "A01:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("MCP009", "MCP tool fallback fabricates success", "mcp", "high",
         "An MCP or JSON-RPC gateway fallback handles a missing, disabled, or failing tool by returning a "
         "synthetic success payload instead of an error response.",
         "Return a JSON-RPC error object (with an error code and message) whenever a tool is unavailable or fails "
         "to execute.", "CWE-636", "A01:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("AUTH033", "Caller-controlled authorization header forwarded", "auth", "high",
         "An incoming request header containing credentials (such as X-Upstream-Authorization) is forwarded "
         "directly to an outbound HTTP request, letting callers hijack or relay credentials across origins.",
         "Strip untrusted authorization headers at the gateway and attach server-managed credentials scoped to "
         "an allow-listed destination.", "CWE-918", "A10:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("AUTH034", "Capability token consumed without expiry check", "auth", "high",
         "A capability or finality token is verified or consumed without checking its expiration timestamp, "
         "allowing stale or leaked tokens to be accepted indefinitely.",
         "Store an explicit expires_at timestamp on every capability token and reject tokens whose expiry has "
         "passed before marking them consumed.", "CWE-613", "A07:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("REL030", "Unverified aggregate commit status", "reliability", "high",
         "A coordinator loops over commit or apply calls, collects their outcomes, and returns a terminal success "
         "status (such as COMMITTED) without verifying that every required operation succeeded.",
         "Check all collected outcomes before returning COMMITTED, and return a failure/partial/aborted status "
         "with rollback or compensation when any step fails.", "CWE-755", "A04:2021",
         preview=True, preview_reason=NEW_SEMANTIC),
    Rule("REL031", "Sibling transition skips required guards", "auth", "high",
         "An alternate or bulk state-transition path (such as commit_join_atomic or batch_commit) omits "
         "validation, lease, or ancestry checks enforced by the primary transition path.",
         "Factor transition validation into a shared helper called by every entry point, or delegate batch "
         "transitions through the primary guarded method.", "CWE-863", "A01:2021",
         preview=True, preview_reason=NEW_SEMANTIC),
    Rule("REL032", "DAG edge builder lacks cycle detection", "reliability", "medium",
         "A dependency or ancestry graph builder adds parent/edge relationships without checking for self-loops, "
         "cycles, or invalid ancestry.",
         "Run cycle detection (for example graphlib.TopologicalSorter or DFS in-stack tracking) before accepting "
         "new edges and validate that every ancestor belongs to the same run.", "CWE-835", "A04:2021",
         preview=True, preview_reason=NEW_SEMANTIC),
    Rule("REL033", "Stale recovery snapshot or alert state", "reliability", "medium",
         "A recovery or rollback path completes without updating the clean/baseline snapshot or emits an alert "
         "status derived from pre-recovery state.",
         "Refresh the clean snapshot atomically after verified recovery and compute emitted alert telemetry from "
         "the post-recovery state.", "CWE-755", "A04:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("DATA028", "Immutable ledger entry overwritten silently", "data", "medium",
         "An append-only ledger, factor, or chunk store assigns directly by key without checking whether the ID "
         "already exists, allowing duplicate IDs to overwrite prior evidence.",
         "Reject duplicate IDs explicitly before insertion, or use an append-only store with unique constraints "
         "and content-addressed IDs.", "CWE-362", "A08:2021", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("DATA029", "SSD overwrite-shredding claim is unreliable", "data", "low",
         "A deletion helper overwrites a file with random bytes or zeros and unlinks it. On modern copy-on-write "
         "filesystems and wear-levelled SSDs, overwrites do not guarantee physical erasure of prior blocks.",
         "Use envelope encryption and destroy the per-file key (crypto-shredding), or document deletion as "
         "logical removal rather than guaranteed physical erasure.", "CWE-459", "A02:2021",
         preview=True, preview_reason=NEW_SEMANTIC),
    Rule("LLM039", "Approximate tokenizer fallback used", "llm", "medium",
         "A token-counting or encoding helper falls back to whitespace splitting, regex word counts, or length "
         "division (// 4), which can undercount special tokens, Unicode, or adversarial prompts.",
         "Fail closed or require the exact model tokenizer dependency instead of approximating token counts with "
         "string splitting or division.", "CWE-682", "LLM01:2025", preview=True, preview_reason=NEW_SEMANTIC),
    Rule("AI001", "Issue reported by the LLM review (unverified)", "llm-review", "medium",
         "With --llm-review a model reads the riskiest files and reports issues the rules did not cover. These are "
         "suggestions from a model and can be wrong.",
         "Check the issue by hand before acting on it; suppress or disable AI001 if it is a false alarm.",
         "CWE-710", "LLM09:2025"),
]

RULES: Dict[str, Rule] = {r.id: r for r in _R}

# Used by SARIF / GitHub code scanning to rank results.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


# OWASP Top 10 for Agentic Applications (2026): ASI01 goal hijack, ASI02 tool misuse, ASI03 identity and privilege
# abuse, ASI04 agentic supply chain, ASI05 unexpected code execution, ASI06 memory and context poisoning,
# ASI07 insecure inter-agent communication, ASI08 cascading failures, ASI09 human-agent trust exploitation,
# ASI10 rogue agents.
AGENTIC = {
    "LLM001": "ASI01", "LLM015": "ASI01", "LLM021": "ASI01", "LLM025": "ASI01", "LLM026": "ASI01", "LLM027": "ASI01",
    "LLM005": "ASI02", "LLM019": "ASI02", "LLM028": "ASI02", "LLM038": "ASI02", "LLM029": "ASI01", "LLM030": "ASI01",
    "LLM032": "ASI01",
    "LLM037": "ASI07",
    "LLM006": "ASI03", "LLM013": "ASI03", "LLM014": "ASI03", "LLM016": "ASI03",
    "LLM008": "ASI04", "LLM012": "ASI04",
    "LLM002": "ASI05",
    "LLM010": "ASI06", "LLM022": "ASI06", "LLM031": "ASI06", "LLM033": "ASI06",
    "LLM034": "ASI06", "LLM035": "ASI06", "LLM036": "ASI06",
    "LLM009": "ASI08", "LLM020": "ASI08",
    "MCP001": "ASI03", "MCP002": "ASI04", "MCP003": "ASI03", "MCP004": "ASI03", "MCP005": "ASI02", "MCP006": "ASI03", "MCP008": "ASI04", "MCP009": "ASI02",
    "TRUST006": "ASI03", "TRUST007": "ASI07", "TRUST008": "ASI08",
    "CTL006": "ASI08", "CTL007": "ASI03",
    "AUTH033": "ASI03", "AUTH034": "ASI03",
    "REL030": "ASI08", "REL031": "ASI03", "REL032": "ASI08", "REL033": "ASI08",
    "DATA028": "ASI06", "LLM039": "ASI01",
}
for _rid, _asi in AGENTIC.items():
    if _rid in RULES:
        RULES[_rid] = dataclasses.replace(RULES[_rid], asi=_asi)  # Rule is frozen


def _evidence() -> Dict[str, dict]:
    from importlib import resources

    from .store import loads_json

    try:
        data: Dict[str, dict] = loads_json(resources.files("vibeaudit").joinpath("data", "rule_evidence.json")
                                           .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return data


EVIDENCE = _evidence()


def wilson(tp: int, n: int, z: float = 1.96) -> Optional[List[float]]:
    """The 95% Wilson score interval of a precision tp/n, or None below MIN_LABELLED labelled findings, where an
    interval would be too wide to say anything."""
    if n < MIN_LABELLED:
        return None
    p = tp / n
    centre, half = (p + z * z / (2 * n)) / (1 + z * z / n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)]


def confidence(rid: str) -> Dict[str, Any]:
    """Held-out precision of a rule's gating findings from the evidence snapshot, with a level: high (>= 90%),
    medium (>= 75%), low, or unmeasured (fewer than MIN_LABELLED labelled held-out findings); its 95% interval once
    the sample supports one; the sample a rule of its severity aims for; and, for a stable rule, its evidence state."""
    ev = EVIDENCE.get(rid) or {}
    tp, fp = ev.get("heldout") or (0, 0)
    n = tp + fp
    p = round(tp / n, 3) if n >= MIN_LABELLED else None
    level = "unmeasured" if p is None else "high" if p >= PROMOTION_PRECISION else "medium" if p >= 0.75 else "low"
    r = RULES.get(rid)
    return {"level": level, "precision": p, "tp": tp, "labelled": n, "ci95": wilson(tp, n),
            "target": CRITICAL_TARGET if r is not None and r.severity == "critical" else MIN_LABELLED,
            "evidence": evidence_state(rid)}


def evidence_state(rid: str) -> Optional[str]:
    """promoted, held-out or legacy-evidence for a stable rule (see EVIDENCE_STATES); None for any other rule."""
    r = RULES.get(rid)
    return (EVIDENCE.get(rid) or {}).get("evidence") if r is not None and r.maturity == "stable" else None


def known_limitations(rid: str) -> List[str]:
    return list((EVIDENCE.get(rid) or {}).get("false_positive_causes") or [])


def _maturity(r: Rule) -> str:
    if r.deprecated:
        return "deprecated"
    if not r.preview:
        return "stable"
    return "preview" if confidence(r.id)["precision"] is not None else "experimental"


for _rid, _r in list(RULES.items()):
    RULES[_rid] = dataclasses.replace(_r, maturity=_r.maturity or _maturity(_r))
