# vibeaudit accuracy benchmark

This folder measures how often each rule is right. Results: [RESULTS.md](RESULTS.md) (generated, with the
table per rule) and [results.json](results.json). The policy that uses them: [STABILITY.md](../STABILITY.md).

## What is here

| Path | What it is |
| --- | --- |
| `corpus.json` | The public repositories, each pinned to an exact commit, with its licence, kind, language, split (tuned or held out) and, for pre-fix commits, the advisory. The README and docs/BENCHMARK.md give the current counts. |
| `labels/<repo>.json` | One entry per reviewed finding: rule, file, line, fingerprint, `tp` or `fp`, and a one-line reason. |
| `seeded/` | Small known-vulnerable apps with `expect: RULE` markers, for rules that real projects rarely trigger. |
| `baseline.json` | Per-rule precision and seeded recall (and per-repository counts) that the CI gate compares against. |
| `results.json`, `RESULTS.md` | The full results of the last `baseline` run. |

No code from the corpus is stored here: repositories are cloned at their pinned commit into
`$VIBEAUDIT_BENCH_DIR` (default `~/.cache/vibeaudit-bench`). Labels hold paths, line numbers, fingerprints
and our own one-line reasons, never secret values; several corpus repositories contain real-looking
credentials, which the review tooling masks. Repositories marked "none declared" have no licence file; we
only clone them for analysis and redistribute nothing from them.

## Corpus

The initial 53 repositories (0.6.0 to 0.8.x) are described and listed below; the Go, Java/Kotlin, C#, Rust and
PHP repositories added since are in corpus.json, with notes further down. The initial set was chosen to cover what vibeaudit is for and to keep it honest on code written by people who know what they
are doing:

- **ai-built (7):** apps generated with Lovable (found by the `lovable-tagger` dev dependency) that have
  Supabase edge functions, and other AI-assisted apps.
- **llm-app (8):** open-source chat, RAG and agent apps.
- **well-maintained (15):** frameworks, official templates and tutorials in Python and JavaScript/TypeScript.
  Almost everything reported here should be a false positive or a deliberate trade-off, so these keep the
  noise visible.
- **known-vulnerable (1):** a deliberately vulnerable Flask app.

| Repository | Kind | Source | Commit | Licence |
| --- | --- | --- | --- | --- |
| act-solo-ai | ai-built | afllewellyn/act-solo-ai | f4c6a6296c90 | none declared |
| helpdesk-flow-verse | ai-built | piyushraj04/helpdesk-flow-verse | c08ede8e4213 | none declared |
| learnathon-leaderboard | ai-built | BrainStation-23/learnathon-leaderboard | 87ee5a2d7c22 | none declared |
| physicalmediavault | ai-built | thamarakandabada/physicalmediavault | c411c1698cf6 | MIT |
| prompt-sculptor-49 | ai-built | amo-tech-ai/prompt-sculptor-49 | d60d5e9e66c6 | none declared |
| scriptforge-ai | ai-built | 3h0ll7/scriptforge-ai | 07f5342b53db | none declared |
| sync-plan-flow | ai-built | thefixer3x/sync-plan-flow | 9bbf2bf4b86d | none declared |
| ai-chatbot | llm-app | vercel/ai-chatbot | a8989b522fa3 | custom (see repository) |
| chat-langchain | llm-app | langchain-ai/chat-langchain | 1a5fbe967b47 | MIT |
| chatbot-ui | llm-app | mckaywrigley/chatbot-ui | 81328b61d2a4 | MIT |
| chatgpt-your-files | llm-app | supabase-community/chatgpt-your-files | 005fd90817fa | none declared |
| llm-examples | llm-app | streamlit/llm-examples | 7cf260745675 | Apache-2.0 |
| opengpts | llm-app | langchain-ai/opengpts | 8e7fef72e1f7 | MIT |
| openui | llm-app | wandb/openui | 42d7ab4ab665 | Apache-2.0 |
| sec-insights | llm-app | run-llama/sec-insights | a9b6da0f5c4b | MIT |
| bakerydemo | well-maintained | wagtail/bakerydemo | 890285b95dcf | BSD-3-Clause |
| commerce | well-maintained | vercel/commerce | f7521d57d29f | MIT |
| Django-Styleguide-Example | well-maintained | HackSoftware/Django-Styleguide-Example | a70ef43d7df0 | MIT |
| djangoproject.com | well-maintained | django/djangoproject.com | 83a027bb6aac | BSD-3-Clause |
| express | well-maintained | expressjs/express | 43fca52d28a4 | MIT |
| flask | well-maintained | pallets/flask | 49943b5a9441 | BSD-3-Clause |
| full-stack-fastapi-template | well-maintained | fastapi/full-stack-fastapi-template | aabb90126964 | MIT |
| microblog | well-maintained | miguelgrinberg/microblog | a975ef648643 | MIT |
| next-learn | well-maintained | vercel/next-learn | bb2558441a66 | MIT |
| nextjs-subscription-payments | well-maintained | vercel/nextjs-subscription-payments | bdd0813206e4 | MIT |
| node-express-boilerplate | well-maintained | hagopj13/node-express-boilerplate | 179ae84efec6 | MIT |
| node-express-realworld-example-app | well-maintained | gothinkster/node-express-realworld-example-app | 30b68e1e8814 | none declared |
| starlette | well-maintained | encode/starlette | 271c277da0ff | BSD-3-Clause |
| taxonomy | well-maintained | shadcn-ui/taxonomy | 298a8857c712 | MIT |
| werkzeug | well-maintained | pallets/werkzeug | 0f43c6ebd426 | BSD-3-Clause |
| Vulnerable-Flask-App | known-vulnerable | we45/Vulnerable-Flask-App | b6a4f97afd46 | none declared |

LinguaLearn (ai-built, tuned split) was removed from the corpus when its repository was deleted upstream; it can no longer be fetched or scanned.

## Tuned and held-out splits

Fixing a rule while looking at its false positives, and then measuring it on the same findings, flatters
the rule. So the corpus has two parts:

- **Tuned:** used to find and fix false positives. Its precision shows that known causes
  are fixed, nothing more.
- **Held-out (`"split": "heldout"` in corpus.json):** each language has its own; the first twelve were careconnect, thynk,
  langchain-nextjs-template, openai-assistants-quickstart, next-saas-stripe-starter, flasky, podinfo, terragoat and,
  since 0.8.0, damn-vulnerable-llm-agent, dvpwa, nodejs-whisper and waline.
  Their findings are labelled the same way, but **no rule is changed because of them**. Held-out precision
  is what decides whether a rule may leave preview ([STABILITY.md](../STABILITY.md)).

Rules for keeping the held-out split honest:

- A false positive seen only on held-out repositories is written down (below), not fixed.
- If one is worth fixing anyway, the repository it came from moves to the tuned split in the same change,
  and a new repository replaces it in the held-out split before any rule graduates on the new numbers.
- New rules are developed and tuned on the tuned split and on seeded cases only.

saas-starter moved to the tuned split when JavaScript taint started following calls: its BE008 false positive (`redirect(session.url)` after a Stripe call that took a request value) was worth fixing, and next-saas-stripe-starter (same kind, chosen before it was scanned) replaced it.
spring-boot-realworld-example-app moved to the tuned split with Java support: its AUTH001 false positives came from a parser bug (Spring Security matchers scoped to an HTTP method, `antMatchers(HttpMethod.GET, ...)`, were applied to every method), which was worth fixing; piggymetrics (a Spring Boot application, chosen and pinned before it was scanned) replaced it.

jira-meridian moved to the tuned split with Rust support: its project-specific Axum extractor `OrgContext` (a `FromRequestParts` impl that rejects unauthenticated requests) was not recognised as authentication, so AUTH001 reported about 60 member-only routes. Custom extractors are a common Rust pattern, so the cause was worth fixing; mCaptcha (an Actix-web application, chosen and pinned before it was scanned) replaced it.

torrent-aggregator and semantickernel-microservice moved to the tuned split with C# support, before any of their results were reported: their first scan showed two bugs worth fixing (a GetAsync call on any object was taken for an HTTP request, and a versioned route template such as `api/v{version:apiVersion}` cut the class attributes short, losing the route prefix). vibecodementor and Timinute (chosen and pinned before they were scanned) replaced them.

In the 125-repository growth (20 repositories added, 8 held out, chosen and pinned before they were scanned), stable held-out precision measured 76.8% (354 of 461): atuin alone contributed AUTH005 0/29 (RLS on a project that does not use Supabase), SEC004 29 of 34 false (Rust test helpers named session()), SEC001 15 of 17 false (test vectors of its secret-redaction library) and 8 of DATA006's 12 false (MySQL and SQLite timestamps; realworld-springboot-java's H2 schema added 4). Those four rules went back to preview (SEC001 and SEC004 still gate, see STABILITY.md); the published stable numbers exclude them from then on. They return to stable only on a fresh held-out batch, not on these repositories. The causes were then fixed in general form: AUTH005 needs a Supabase client in use (not the word), DATA006 reports SQL columns only for Postgres (by path, SQL dialect markers or the project's manifests), SEC004 reads session("...") as express-session only in JavaScript and skips template placeholders, and SEC001 skips sample keys in the tests of a secret redactor. The held-out repositories keep their labels and are not re-scored for graduation. Applying the DATA006 fix moved 6 tuned labels from true to false positive: bella-openapi (MySQL) and spring-boot-realworld-example-app (SQLite) were labelled before the dialect mattered.

A second fresh held-out batch for the Phase 5 languages (10 repositories, two each for Go, Java/Kotlin, C#, Rust and PHP, chosen and pinned before they were scanned) measured those languages; see STABILITY.md. Its false positives, recorded and not fixed: the project's own `@ApiKeySecured` annotation is not read as auth (kotlin-spring-realworld, JAVA001); an owner check inside the use case (`Find(accountId, userId)`) is not seen from the controller (clean-architecture-manga, AUTH003); IdentityServer's validated consent redirect (BE008); public sign-up routes (Pentaract, rustapi, AUTH001); LinkAce's `{!! !!}` output of values the model already escapes or renders as fixed views (FE001, 19 findings), its template env files with placeholder keys (SEC003, SEC006, CFG017), primary-key-indexed pivot columns (DATA012), a Helm `resources:` block set through `with` (CFG013) and setup routes closed by middleware once setup is complete (AUTH001); a published demo login (filament-demo, SEC003) and Laravel's server.php (BE006).

Rails held-out false positives (once-campfire, maybe), recorded and not fixed: AUTH001 on controllers that an `Authentication` concern protects with a `before_action` inside `included do` (58 findings); QA007 for packages pinned in config/importmap.rb; API001/API002 for member routes and `resource ... only: [:update]`; client-side rendering of the app's own HTML (FE001); a 1Password-backed .env.erb template (SEC006); a dev seed password (SEC003); admin-only controllers (AUTH003, BE009). The Authentication-concern cause was later fixed from a tuned repository with the same pattern (writebook); once-campfire and maybe keep their labels but no longer count as independent evidence for Ruby, so they are not re-scored to graduate it. With it fixed, 5 AUTH003 findings appear there for records found through `Current.user` / `Current.family` (CurrentAttributes), which is not read as an owner check; recorded, not fixed.

Known held-out false positives (not fixed, by the rule above): an import inside a code example held in a template string is checked as an import (llamacoder, QA006); `requestMatchers(GET, ...)` with a statically imported HttpMethod.GET is read as every method (realworld-springboot-java, AUTH001); a Rust handler named by path (`handlers::user::delete`) resolves to another function of that name (atuin, AUTH001); AUTH005 on SQL migrations of projects that do not use Supabase, and SEC004 on Rust test helpers named session() (atuin); a cookiecutter placeholder secret (fastapi-react, SEC004); with cross-function taint, Go reads the first argument of a prepared statement's QueryRow/Exec as SQL (govwa, BE001) and a fixed host with a value appended as an outbound URL (toWers, BE005); PHP input checks in DVWA's impossible level (numeric IP octets before ping, BE002; a random upload name, BE006) and its setup script seeding fixed rows (BE001); Laravel's development-server router server.php (laravel-realworld-example-app, BE006); a public registration route (laravel-realworld-example-app, AUTH001); symfony-demo's demo-only .env.local.demo (SEC006); a Symfony attribute group `#[Route('/profile'), IsGranted(...)]` is read for the route but not for IsGranted, so AUTH001 reports symfony-demo's profile pages; DATA012 on MariaDB/MySQL migrations, where InnoDB indexes every foreign key itself (mCaptcha); an `export const enum` is not seen as an export (mCaptcha, QA006); secrets in `#[cfg(test)]` modules (svix-webhooks, SEC003 and SEC004); chi routers mounted with `r.Mount` inside an `r.Group` that adds JWT and role middleware are not followed, so AUTH001 and AUTH002 report go-base's protected admin and app routes; a `.env_example` file is not recognised as an example (toWers, CFG009); API001 does not recognise `route.tsx` files
(openai-assistants-quickstart); CFG013 misses a templated Helm `resources:` block whose template is on the
next line (podinfo); `_test.go` files are not treated as tests (podinfo, SEC003); DEBUG and CSRF settings
inside development and testing config classes (flasky, BE011 and AUTH009); `|safe` on HTML already cleaned
with bleach (flasky, FE001).

Since 0.8.0 also not fixed: QA006 reports a TypeScript import ending in `.js` that resolves to a `.d.ts`
file (waline, 23 findings; QA006 is preview because of it); FE001 on comment HTML that the project
sanitizes before storing (waline).

## Newer advisory set: tuned2 and heldout2 (2026-12)

89 more vulnerable locations in recall.json, from GitHub security advisories in open-source web apps
(Python, JavaScript/TypeScript, PHP, Go), LLM and agent apps and MCP servers, weighted toward IDOR,
tenant isolation, missing authorization, SSRF, path traversal, command and query injection, XSS, MCP
tool abuse and RAG leakage. Each repository is pinned at the parent of the fix commit (`fix` in each
location), and each location is the code the fix removed or guarded, read in the fix and checked in
the pinned checkout. The repositories are `recall_only` in corpus.json: `benchmark.py fetch --all`
fetches them, but they are not scanned for precision, the gate or labelling.

Before any miss was studied, the 79 upstream repositories were shuffled with a fixed seed
(`vibeaudit-advisories-2026-12-02`) and cut in half: **tuned2** (47 locations) may be studied and
tuned on; **heldout2** (42 locations) is only measured. Splitting by repository keeps two advisories
in one codebase on the same side. The first run of vibeaudit on both halves is recorded in
recall_firstrun.json, which no tool writes; docs/BENCHMARK.md shows it next to the current numbers
and lists only tuned2 misses.

On 2026-12-07 heldout2 became a development set: its first run stays its held-out number, and its misses
are now listed in docs/BENCHMARK.md like tuned2's.

## Hidden advisory set: heldout3 (2026-12-07)

23 vulnerable locations from 23 GitHub security advisories published in 2026, one per repository, none of
which appears in any other set, in corpus.json or in advisories.json. They were chosen for application types
the earlier sets cover thinly: MCP servers (7), RAG and LLM apps (3), multi-tenant SaaS (8), payments and
commerce (2) and auth-heavy apps (3); 6 locations sit in monorepos (`"monorepo": true`) and each carries its
`"app_type"`. Each repository is pinned at the parent of the fix commit, and each location is the code the fix
removed or guarded, read in the fix diff and checked in the pinned checkout. Advisories whose fix spread over
many files with no single vulnerable location were left out before anything was scanned.

heldout3 is hidden: it is measured, its misses are not printed by any tool or document, and no rule may be
changed because of it. Its first run is recorded in recall_firstrun.json. When work is tuned on it, it becomes
a development set like heldout2, and a new hidden set replaces it.

## Sealed advisory set: heldout4 (2026-12-09)

heldout3 is nearly used up as a hidden set (vibeaudit finds 1 of its 23 locations, and every look at a result risks
tuning), so a fresh sealed set was built the same way. heldout4 holds 38 vulnerable locations from 38 GitHub security
advisories published between 2026-09-15 and 2026-12-08, one per repository, none of which appears in any other set, in
the precision corpus or in advisories.json. They are fixed advisories in Python, JavaScript/TypeScript, Go and PHP web
apps, AI and agent apps and MCP servers, by class: missing authentication or roles (10), IDOR (5), tenant isolation
(3), MCP authorization (3) and MCP tool limits (1), RAG ownership (1), path traversal (4, one in a RAG upload), SSRF (4),
query injection (5) and command injection (2). Tenant isolation and RAG ownership are thin: few recent advisories in
those classes had a single-location fix. Each repository is pinned at the parent of the fix commit (`commit` in
corpus.json, `fix` in recall.json), and each location is the code the fix removed or guarded: read in the fix diff,
and checked in the pinned checkout by matching the removed lines at those line numbers. Advisories whose fix spread
over many files with no single vulnerable location, or whose fix commit holds no source change, were dropped before
anything was scanned.

heldout4 is **sealed, and must never be used for tuning**:

- No rule may be written, changed or tuned because of it, and nobody studies its misses.
- `python tools/heldout.py heldout4` is the only tool that measures it: it fetches the pinned repositories, runs
  vibeaudit, Semgrep (community rules) and Bandit, and prints per-class counts and nothing else (no file, line or
  missed advisory). `tools/bench_report.py` and `tools/compare.py` leave it out (`SEALED_SPLITS`), so docs/BENCHMARK.md,
  the README and compare.json never show it.
- Its numbers are reported in the pull request or release that measures it, not committed.
- When work is tuned on it, it stops being sealed, joins the development sets, and a new sealed set replaces it.

## Tuning set, traversal, SSRF and injection half: tuned3 (2026-12-09)

[tuned3.json](tuned3.json) holds 20 reviewed GitHub advisories published in 2025 and 2026 (path traversal, SSRF, and
SQL and command injection) in Python, Go and PHP applications. None appears in
advisories.json, corpus.json, recall.json (tuned2, heldout2, heldout3) or heldout4, checked by advisory id and by
repository. They were chosen by a fixed filter before any scan: the fix touches at most 3 application source files,
and the changed hunk in the target file spans at most 40 lines and contains a sink of the class. Each case pins the
vulnerable commit (the fix's parent) and the fix itself, and scores both: the vulnerable commit must have a finding of
the class's rules within 3 lines of the fixed lines, and the fixed commit must have none within 3 lines of the lines
the fix changed. `python tools/advisories.py tuned3` runs it. It is a tuning set: its misses may be studied. The authorization half of tuned3 (19 locations) lives in recall.json
with `split: tuned3`.

## Pre-fix commits and training apps (0.8.0)

Real vulnerabilities are rare in the original corpus, so 13 repositories were added in 0.8.0:

- **Pre-fix commits (7):** a project pinned to the parent of the commit that fixed a published GitHub
  advisory: adx-mcp-server, alerta, flexible-graphrag, nodejs-whisper, vibe-trading, waline and wsgidav
  (`"kind": "pre-fix"`, with the advisory id in corpus.json). This is the strongest evidence: the bug is
  real and was there at that commit.
- **Training apps (6):** deliberately vulnerable apps (NodeGoat, DVNA, pygoat, dvpwa, Damn Vulnerable
  GraphQL Application, damn-vulnerable-llm-agent), `"kind": "training"`. They are full of true positives by
  design, so RESULTS.md also reports precision without them (and without the older known-vulnerable app).
- The held-out four were chosen before any of the new repositories was scanned: every third one in
  alphabetical order.

[RESULTS.md](RESULTS.md) shows both precisions for every rule (current numbers). For history, the first held-out measurement (0.7.1 rules):
146 findings, 131 true and 15 false, 89.7%, against 88.8% on the tuned split.

## How findings are labelled

Every finding was read in the code around it (and in the helpers, settings and config files it depends on)
before it got a verdict. A finding without a label is "needs review": it never counts as a true positive,
and the CI gate counts it as a false positive until someone labels it.

- **tp**: the rule's claim holds at that line, and a reviewer should look at it. A deliberate trade-off that
  the rule describes correctly (a dev image running as root, a default password in docker-compose) is a tp.
- **fp**: the claim is wrong in context. Examples: the auth check is in an imported helper; the value is
  staff-authored CMS HTML; the "secret" is a public client key; the query loop is in a one-off migration;
  CORS is open but no credentials are sent, so no one can act as the logged-in user.
- Rule-specific readings: DATA007 (env var missing from the example file) is a tp when a missing value
  crashes the app or silently switches a feature off, and an fp when the code has a default or the setting
  is optional by design. FE001 is a tp for `innerHTML` on a detached element (an `<img onerror>` still
  runs).
- Rules whose results depend on the network (DEP001, DEP003, DEP004) are excluded from the corpus scan;
  the online test suite covers them.

## Reproduce

```bash
python tools/benchmark.py fetch                 # clone every pinned commit into the cache (retried)
python tools/benchmark.py run --json out.json   # scan, compare with the labels, print the table
python tools/benchmark.py check                 # the CI gate
python tools/benchmark.py review NAME           # list unlabelled findings of one repository
python tools/benchmark.py baseline              # after labelling: record baseline, results.json, RESULTS.md
```

Seeded recall runs over `tests/fixtures` and `benchmark/seeded`; fake credentials are generated at run time,
so nothing credential-shaped is committed.

## Phase 0 results (0.6.0, historical)

Kept as a record of the first run; current numbers are in [RESULTS.md](RESULTS.md).

The first full run on 0.5.2 found 818 findings: 460 true and 358 false, 56% precision. Fixing the causes
of the false positives brought it to 524 findings, 461 true and 63 false (88%), with no true positive lost
(one new true positive appeared). Every fix has a regression test in `tests/test_benchmark_fixes.py` that
fails on 0.5.2.

Rules that were under 90% and what was done:

| Rule | Before | After | Decision |
| --- | --- | --- | --- |
| QA003 Exception silently swallowed | 2/62 (3%) | 2/6 (33%) | Fixed: specific exceptions (KeyError, OSError) and a comment above `pass` are deliberate; vendored bundles skipped. **Preview**: broad `except` in library cleanup code is often deliberate. |
| DATA001 Query inside a loop | 1/38 (3%) | 1/5 (20%) | Fixed: Django `tests.py`, library `examples/`, migrations, management commands and seed scripts. **Preview**: bounded loops and offline jobs look like N+1. |
| BE012 Insecure CORS | 1/35 (3%) | 1/1 (100%) | Fixed: an open origin is reported only together with credentials. |
| FE001 XSS through a raw HTML sink | 20/61 (33%) | 20/30 (67%) | Fixed: template `\|safe` only on user- or model-looking values, plain-text email templates, literal strings, vendored bundles. **Preview**: the source of the HTML is often not visible in the file. |
| DATA007 Env var missing from .env.example | 6/34 (18%) | 6/12 (50%) | Fixed: `"X" in os.environ` guards, `if x:` and default-assigning checks, ternaries, strings in prompts. **Preview**: optional-by-design settings look the same as required ones. |
| BE001 SQL injection | 1/19 (5%) | 1/1 (100%) | Fixed: `Promise.all(callback)` matched as a query; constant identifiers in migrations. |
| BE008 Open redirect | 1/14 (7%) | 1/2 (50%) | Fixed: `url_for()`, `reverse()`, `redirect(model)`, own origin plus fixed path. Not enough data left. |
| BE003 Dynamic code execution | 0/12 (0%) | 0/4 | Fixed: minified and vendored bundles, a module's own `eval()` function. Not enough data: the 4 left are library code that runs code by design. |
| AUTH005 Table without RLS | 2/12 (17%) | 2/2 (100%) | Fixed: RLS enabled by a setup script that runs the SQL. |
| SEC004 Hard-coded signing secret | 4/13 (31%) | 4/4 (100%) | Fixed: `examples/`, an error message naming `cookieParser("secret")`, base settings that production.py replaces. |
| AUTH006 Permissive policy | 12/19 (63%) | 12/13 (92%) | Fixed: policies `TO service_role`. |
| AUTH010 Login without rate limit | 8/13 (62%) | 8/8 (100%) | Fixed: token-based resets, routes that take no credential, superuser-only routes. |
| AUTH003 IDOR | 0/6 (0%) | 0/2 | Fixed: `req.auth?.user?.id`, `current_user().id`, admin-only routes. Not enough data. |
| DATA006 Timestamp without time zone | 14/19 (74%) | 14/14 (100%) | Fixed by excluding library `examples/`. |
| BE018 No server-side validation | 6/11 (55%) | 6/9 (67%) | Fixed: `npm:zod` imports. **Preview**: hand-written validation is not recognised. |
| UI006 Destructive action without confirmation | 5/7 (71%) | 5/7 (71%) | **Preview**: a confirmation in a parent component, or a local-state removal, is not seen. |
| SEC003 High-entropy secret | 9/12 (75%) | 9/11 (82%) | Fixed: `pub_`/`pk_` public keys, base settings keys. **Preview**: other public client keys and demo tokens. |
| DATA010 Writes without a transaction | 8/9 (89%) | 8/9 (89%) | **Preview**: writes in separate webhook branches and helpers are counted together. |
| UI001, UI002, UI010 | 18/21, 35/40, 0/2 | 18/18, 35/36, 0/0 | Fixed: images and lorem ipsum inside HTML and Django template comments; backdrop overlays that close a dialog. |
| QA001, FE004, FE005, CFG006, BE011, BE015, QA005, QA007, DATA003 | various | all at or near 100%, or no false positive left | Fixed: Django `tests.py` counts as tests; Web Worker message channels; WebAuthn ids; dev and test settings files; `random.SystemRandom()`; `__setitem__` raising NotImplementedError; PEP 508 direct references and `djmoney`; `ALTER COLUMN ... USING`. |

Rules with fewer than 5 labelled findings are shown as "not enough data" in RESULTS.md together with their
seeded recall; their false positives were fixed where the cause was clear (see above). Every rule except
AI001 (needs a model), the three network rules and SEC006 (needs a git-tracked file) has at least one
seeded case, and seeded recall is 100% for all of them.
