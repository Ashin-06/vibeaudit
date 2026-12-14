# The threat feed

vibeaudit's threat data lives in [`src/vibeaudit/data/threat_data.json`](../src/vibeaudit/data/threat_data.json):

| List | Used by | Entry |
| --- | --- | --- |
| `slopsquatted` | DEP001 | `ecosystem` (`PyPI` or `npm`), `name`, `note` (what it is and the real package), `source` |
| `model_sunsets` | LLM012 | `id`, `date` (retirement, `YYYY-MM-DD`), `replacement` (optional), `source` |
| `prompt_injection` | LLM025 | `id` (`PI` and a number), `pattern` (a Python regular expression), `description`, `source` |
| `disabled_rules` | every rule (kill switch) | `id` (a rule id), `reason`, `source` |

The file ships with every release, so all three checks work offline. Between releases, a scheduled workflow
([`.github/workflows/feed.yml`](../.github/workflows/feed.yml)) signs the file as it is on `main` every day and
publishes it to the canary channel of the `threat-feed` branch; after 3 clean days the same signed bytes move to
the stable channel. `vibeaudit update` downloads the stable one (or canary, with `--channel canary`), and scans
add its entries to the shipped ones. Channels, automatic rollback, the kill switch, `--freeze` and `--rollback`
are in [SELF_UPDATE.md](SELF_UPDATE.md).

## How a feed is checked

The signed file is `{"payload": "<JSON text>", "signature": "<base64>"}`. The payload holds the format, a
version (the signing time in seconds, which never decreases), the creation and expiry times (30 days after
signing) and the data. The signature is RSA PKCS#1 v1.5 with SHA-256 over the payload, made with a 3072-bit
key; `vibeaudit.feed` ships verification logic only (using the standard library against
`src/vibeaudit/data/feed_key.json`), while key generation and signing helpers live in maintainer-only scripts
(`tools/_feed_signer.py`, `tools/gen_feed_key.py`, `tools/sign_feed.py`) and are cross-checked against
OpenSSL in tests.

- `vibeaudit update` installs a downloaded feed only if the signature verifies, the contents are valid, it has
  not expired and it is not older than the installed one. Otherwise it keeps the current copy and says why.
- A scan uses the installed feed only if it still verifies and has not expired. Otherwise it prints a warning
  and uses the shipped data. With no installed feed it uses the shipped data silently.
- `vibeaudit update --export` puts the installed feed into the bundle and `--import` checks its signature
  before it writes anything, so an air-gapped machine trusts the feed the same way. The feed expires 30 days
  after signing, so an air-gapped machine needs a new bundle each month to keep it in use. After that it falls
  back to the shipped data, with a warning.

## Submitting an entry

Open a pull request that changes `src/vibeaudit/data/threat_data.json`. Every entry needs a `source`: a public
page that shows the claim.

- **Slopsquatted name**: a package name that models invent and that someone has registered. The source should
  show both: a write-up or report that models suggest the name, and the registration. Give the real package in
  `note`. Names that only look like typos of popular packages are already handled by DEP002.
- **Model sunset**: the provider's own deprecation page or announcement, with the retirement date it gives.
  Update the entry when the provider moves the date.
- **Prompt-injection pattern**: text that has been seen in agent instruction files (CLAUDE.md, AGENTS.md,
  .cursorrules, Copilot instructions and so on), from a published write-up. Keep the pattern narrow: it must
  not match ordinary instructions. The test suite compiles every pattern and checks that none matches
  vibeaudit's own documentation.

A maintainer checks the source before merging. Once the change is on `main`, the next daily feed carries it,
and the next release ships it.

## One-time setup (maintainer)

The repository secret holds the private key. The public key is committed. To set it up:

1. On your own machine, from the repository root, generate the key pair. The private key file must be outside
   the repository:

   ```bash
   python tools/gen_feed_key.py ~/vibeaudit-feed-key.json
   ```

   This writes the public key to `src/vibeaudit/data/feed_key.json`.
2. In the repository settings, under Environments, create an environment named `feed`. Under deployment
   branches, allow only `main`.
3. Add the private key as the environment secret `VIBEAUDIT_FEED_KEY`:

   ```bash
   gh secret set VIBEAUDIT_FEED_KEY --env feed < ~/vibeaudit-feed-key.json
   ```

   Then delete the file, or keep it somewhere offline if you want a backup.
4. Commit `src/vibeaudit/data/feed_key.json` in a pull request and merge it.
5. Put the daily `schedule` back in `.github/workflows/feed.yml` (it is commented out until this setup is
   done), then run the "Threat feed" workflow once by hand (Actions, Threat feed, Run workflow) and check that the
   `threat-feed` branch has a `threat_feed.json`.

Until the secret exists, a manual run logs "feed signing key not configured", publishes nothing and
succeeds. Once it exists, a key that does not match the committed public key, or any other error, fails the
run. Releases made before step 4 have no public key. Their `vibeaudit update` says so and they use their shipped
data.

To rotate the key, run the script again with `--force`, replace the secret, and commit the new public key.
Installed copies with the old key reject the new feeds, with a warning, and use their shipped data until they
upgrade. If the private key leaks, rotate it at once and cut a release.
