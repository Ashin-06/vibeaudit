# How vibeaudit updates itself

vibeaudit grows between releases in three tiers. What changes decides the tier, and the tier decides how much
of it can happen without a person.

| Tier | What | How it ships |
| --- | --- | --- |
| 1. Automatic | Data only: threat-feed entries, the kill switch, model lists, advisories | Signed, canary first, stable after clean days, rolled back automatically |
| 2. Drafted | Rule changes | A weekly workflow drafts them as a pull request; a person reviews and merges |
| 3. Never automatic | Code that decides what a finding is worth or what the client trusts | Normal pull requests only |

## Tier 3: never automatic

No workflow writes, proposes or ships these, and a proposal pull request that touches them fails CI
(`tools/check_proposal_paths.py`):

- **Scoring**: `src/vibeaudit/report.py`, the score models, severities and gates.
- **The scanner core**: `src/vibeaudit/scanner.py` and the analyzers (`*scan.py`, `parse.py`, `files.py` and so on).
- **The update mechanism**: `updater.py`, `feed.py`, `bundle.py`, `store.py`, `tools/feed_channel.py`,
  `tools/feed_branch.sh` and the feed workflows.
- **Signing and keys**: `tools/sign_feed.py`, `tools/_feed_signer.py`, `tools/gen_feed_key.py`,
  `src/vibeaudit/data/feed_key.json` and the `VIBEAUDIT_FEED_KEY` secret.
- **Learning code**: `feedback.py`, `regress.py`, `tools/propose_rules.py` and the benchmark and gate tools.
- **Workflows**: everything under `.github/`.

## Tier 1: data, automatically

### Channels

The signed feed ([THREAT_FEED.md](THREAT_FEED.md)) lives on the `threat-feed` branch in two channels:

| File | Written by |
| --- | --- |
| `canary/threat_feed.json` | [`feed.yml`](../.github/workflows/feed.yml), daily: signs `threat_data.json` as it is on `main` |
| `stable/threat_feed.json` | [`feed-promote.yml`](../.github/workflows/feed-promote.yml), daily: copies canary here after 3 clean days |
| `threat_feed.json` | the same as stable, for clients from before the channels |
| `channels.json` | which bundle each channel holds, since when, the last 20 promotions and any hold |

`feed.yml` is the only workflow with the signing key. Promotion holds no key and signs nothing: it copies
canary's bytes unchanged, after checking that they verify against the public key in the package, have not
expired and are the bundle `channels.json` records. Canary data must have been there for 3 days with no hold.
A newly signed bundle whose data equals stable's is a refresh of the expiry date and moves at once. Re-signing
the same data does not reset its age.

### Automatic rollback

[`feed-rollback.yml`](../.github/workflows/feed-rollback.yml) runs after each nightly real-world run and weekly
benchmark on `main` and reads its results (`tools/feed_channel.py health`):

- **Precision drop** (benchmark): a rule with at least 5 labelled findings whose precision is more than 0.05
  below `benchmark/baseline.json`.
- **Error spike** (nightly): internal analyzer errors, time-outs, a `must_not_flag` false positive or a
  high-and-critical count over its cap. A repository that could not be fetched does not count.

On either one it:

1. Sets a **hold** in `channels.json`. Nothing new is published or promoted while it is set.
2. Picks the last known-good data. That is stable's commit, or the one before if stable changed in the last
   48 hours.
3. Dispatches `feed.yml` with `rollback_ref`. `feed.yml` checks that the commit is on `main`, re-signs that
   commit's `threat_data.json` with a new, higher version, and publishes it to canary and stable together.
   Clients accept it as a normal update, because its version is newer.

A person clears the hold once the cause is understood: Actions, Threat feed promotion, Run workflow, with
`clear_hold`.

### Kill switch

`disabled_rules` in `threat_data.json` turns rules off in every scan that uses the feed. That is the
fastest fix for a rule that misfires in the field:

```json
"disabled_rules": [
  {"id": "BE003", "reason": "false positives on X, fixed in 0.14", "source": "https://github.com/Ashin-06/vibeaudit/issues/123"}
]
```

The entry goes through the same pull request, signing and canary-then-stable path as any other data. Reports
list the disabled rules in `meta.threat_feed.disabled_rules` and in a note.

### The client

- `vibeaudit update` installs a feed only if its signature verifies against the shipped public key, its
  contents are valid, it has not expired and it is not older than the installed one. Otherwise nothing is
  written. A feed is JSON data. The client never downloads or runs code from it.
- `vibeaudit update --channel canary` (or `stable`) picks the channel from then on. Moving from canary back to
  stable accepts stable's older feed once.
- `vibeaudit scan --update`, or `VIBEAUDIT_AUTO_UPDATE=1`, is the opt-in update at scan start. It refreshes the
  signed feed at most once a day and never with `--offline` or when frozen. If it fails, the scan carries on
  with what is installed.
- `vibeaudit update --freeze` pins the installed bundle and `--unfreeze` releases it.
- `vibeaudit update --rollback` puts the previously installed feed back after checking its signature and expiry
  again, then freezes, so the next update does not bring back the feed you rolled back.
- Every report records the data it used in `meta.threat_feed`: `source` (`feed` or `shipped`), `channel`,
  `version`, `sha256` (of the signed bundle, or of the shipped `threat_data.json`), `frozen` and
  `disabled_rules`.

The package lists and the retired-model list that `vibeaudit update` also refreshes are checked for format
but are not signed. A scan with `--update` does not fetch them. Only the signed feed changes there.

## Tier 2: rule proposals, drafted

[`propose-rules.yml`](../.github/workflows/propose-rules.yml) runs weekly and feeds
[`tools/propose_rules.py`](../tools/propose_rules.py) with:

- misses from the latest nightly real-world run (`missed RULE at FILE:LINE`) and the weekly benchmark (labelled
  true positives no longer reported);
- issues labelled `false-positive` or `missed-finding`, and `.vibeaudit/feedback.json` files collected in
  `benchmark/feedback/`, where a rule with 3 or more false-positive dismissals becomes a candidate;
- new GitHub and OSV advisories for AI, agent, MCP and voice packages.

The script uses no model, no API key and no network. The workflow downloads the inputs. Each new candidate
gets the following, built from fixed templates, so the same inputs always give the same files:

- `proposals/<ID>/rule.py`: a plugin stub that reports nothing.
- `tests/fixtures/proposals/<ID>/vulnerable.*` and `fixed.*`.
- An entry in `proposals/manifest.json`.

The workflow opens one draft pull request labelled `proposal` and starts CI on it. It never merges anything.

A reviewer tries a stub with `vibeaudit scan tests/fixtures/proposals/<ID> --plugin proposals/<ID>/rule.py`. They
then either write the real check in a normal pull request, where every gate applies (precision, clean-corpus
false positives, the advisory pair, ReDoS and the tests), or close the proposal. The `proposal paths` job in CI
fails any proposal branch that changes something other than `proposals/`, `tests/fixtures/`,
`benchmark/seeded/`, `benchmark/labels/`, `benchmark/feedback/` or the data files. It also fails on any change
to `feed_key.json` or `report.schema.json`.
