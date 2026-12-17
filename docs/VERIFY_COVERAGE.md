# `vibeaudit verify` coverage

Generated from `src/vibeaudit/verify.py` (CHECKS and PROBES) by `python tools/gen_verify_coverage.py`; a test fails when it drifts.

A rule listed here gets a runtime probe; every other rule gets `not_tested`. A probe ends in `dynamically_confirmed`, `dynamically_refuted` (only for the conditions it lists as tested), or `inconclusive` with the exact missing prerequisite (test users, `--allow-writes`, a route, a local target, a decisive answer).

32 rules have a probe.

| Rule | Title | Probe | Conditions tested |
| --- | --- | --- | --- |
| AUTH001 | State-changing endpoint without authentication | `auth` | anonymous, regular user (baseline), admin (baseline) |
| AUTH002 | Admin endpoint without a role check | `role` | anonymous, regular user, admin |
| AUTH003 | Possible insecure direct object reference (IDOR) | `idor` | owner, non-owner, other tenant |
| AUTH008 | Auth check stub always succeeds | `auth` | anonymous, regular user (baseline), admin (baseline) |
| AUTH010 | Login endpoint without rate limiting | `rate` | burst, sustained |
| AUTH016 | Query not scoped to the current tenant | `idor` | owner, non-owner, other tenant |
| AUTH017 | Admin or feature-flag endpoint without a role check | `auth` | anonymous, regular user (baseline), admin (baseline) |
| AUTH018 | Next.js middleware matcher skips API routes | `auth` | anonymous, regular user (baseline), admin (baseline) |
| AUTH027 | Record reached by a request id with no owner condition | `idor` | owner, non-owner, other tenant |
| AUTH028 | Record loaded by id without the caller's tenant scope | `idor` | owner, non-owner, other tenant |
| AUTH029 | Route or router without the auth check its siblings have | `auth` | anonymous, regular user (baseline), admin (baseline) |
| AUTH030 | Record reached by id without the owner scope its sibling handlers use | `idor` | owner, non-owner, other tenant |
| AUTH031 | Ownership checked on one record, another record changed | `idor` | owner, non-owner, other tenant |
| AUTH032 | Delete handler without the role check its sibling actions have | `role` | anonymous, regular user, admin |
| BE005 | Server-side request forgery (SSRF) | `ssrf` | private address, private host name, redirect |
| BE006 | Path traversal | `traversal` | absolute path, relative ../ path |
| BE008 | Open redirect | `redirect` | foreign URL |
| BE012 | Insecure CORS policy | `cors` | foreign origin |
| CSHARP001 | ASP.NET Core endpoints with no authorization | `auth` | anonymous, regular user (baseline), admin (baseline) |
| CTL005 | Auth middleware defined but never used | `auth` | anonymous, regular user (baseline), admin (baseline) |
| JAVA001 | Spring controllers with no security configuration | `auth` | anonymous, regular user (baseline), admin (baseline) |
| JAVA003 | Security chain permits every request | `auth` | anonymous, regular user (baseline), admin (baseline) |
| LLM004 | LLM endpoint without rate limiting | `rate` | burst, sustained |
| MCP003 | Remote MCP tool performs a privileged action with no authorization | `auth` | anonymous, regular user (baseline), admin (baseline) |
| MCP004 | MCP tool loads state by a model-supplied id with no owner check | `idor` | owner, non-owner, other tenant |
| MCP005 | SSRF through an MCP tool's URL argument | `ssrf` | private address, private host name, redirect |
| MCP007 | MCP server on all interfaces with auth off by default | `auth` | anonymous, regular user (baseline), admin (baseline) |
| REL007 | Route without the rate limit its sibling routes have | `rate` | burst, sustained |
| TRUST001 | Sensitive route without the auth check other routes have | `auth` | anonymous, regular user (baseline), admin (baseline) |
| VOICE003 | Voice enrollment or replacement without auth | `auth` | anonymous, regular user (baseline), admin (baseline) |
| VOICE006 | Cross-user voice data exposure | `idor` | owner, non-owner, other tenant |
| VOICE007 | Unauthenticated voice inference endpoint | `auth` | anonymous, regular user (baseline), admin (baseline) |

## Probes

- `auth`: the route without credentials; a signed-in answer to compare with.
- `cors`: a request (or preflight) with a foreign Origin.
- `idor`: record ids 1-3 read by their owner, then by a non-owner in the same tenant and a user of another tenant.
- `rate`: failing requests in one burst, then paced sustained requests; a 429 or rate-limit header refutes.
- `redirect`: a redirect parameter pointing at vibeaudit-canary.invalid, which never resolves.
- `role`: the admin route as each context; refuted only when a regular user is refused and an admin is accepted.
- `ssrf`: URLs of a local canary server only: a loopback address, a local host name, and a canary redirect (local targets only).
- `traversal`: a canary file vibeaudit writes on this machine, by absolute and ../ path (local targets only).

Requests go to the target's host only. SSRF and path traversal aim at local canaries only, so they run only when the target is on this machine.
