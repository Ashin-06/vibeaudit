# What vibeaudit does not check

vibeaudit reads the code and configuration in a repository and reports patterns that are known to go wrong.
That is useful, and it is also narrow. This page lists what is out of its reach, so a passing scan is read for
what it is. How individual analyses fall short (data flow depth, framework coverage) is in
[USAGE.md](USAGE.md#limits-and-what-is-not-covered); the risks of scanning untrusted code are in
[THREAT_MODEL.md](THREAT_MODEL.md).

## A pass is not a certification

A score of 100, an A grade or an exit code of 0 means vibeaudit's rules found nothing at or above the chosen
severity in the files it scanned. It does not mean the application is secure, compliant or ready for
production. The compliance reports (`compliance:soc2`, `compliance:hipaa` and the others) map findings to
controls as an aid for an auditor; they are not an audit and do not certify anything.

## Not checked

- **Runtime and deployed configuration.** Environment variables, secrets managers, feature flags, load
  balancer and CDN settings, TLS, cloud IAM, network policies and anything set outside the repository at
  deploy time. Infrastructure-as-code in the repository is read; the live infrastructure is not.
  `vibeaudit probe` and `verify` test a running app you start, but only the requests they send.
- **SaaS and third-party service misconfiguration.** Supabase, Firebase, Stripe, Auth0, Clerk, Vercel,
  GitHub organisation settings and other dashboards. Policies and rules that live in the repository are
  checked; what was clicked in a console is not. `probe --supabase` checks what the public anon key can read.
- **Business logic that depends on product intent.** Whether a discount may stack, who may see a draft,
  whether a refund needs approval, what a free plan may do. vibeaudit can flag a route that lacks a guard its
  siblings have (`vibeaudit routes`), but it cannot know a rule nobody wrote down.
- **Obfuscated, minified, generated or compiled code.** Bundled JavaScript, minified files, generated clients,
  WebAssembly, binaries and vendored archives are skipped or read only on the surface. Findings in generated
  code are often the generator's to fix.
- **Secrets outside the repository.** Keys in CI variables, developer machines, chat logs, other repositories,
  container registries or cloud storage. Git history is scanned only with `--history`, and only recent commits.
- **New vulnerability classes.** Each rule targets a known pattern. A flaw no rule describes is not reported,
  and dependency vulnerabilities are only as current as OSV (none with `--offline` and no imported index).
- **People and process risks.** Phishing, stolen laptops, weak passwords on admin accounts, missing code
  review, over-broad access for staff, insider threats, incident response and backups.
- **Behaviour at run time.** Race conditions, prompt injection and jailbreaks that succeed against the live
  model, authorization against real data, performance and availability under load.

## What to do about it

Treat vibeaudit as one layer: keep code review, run the app's own tests and `vibeaudit probe` against a
running copy, review cloud and SaaS settings separately, and have a person who knows the product decide what
its access rules should be.
