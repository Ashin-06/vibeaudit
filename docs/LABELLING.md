# Labelling findings independently

vibeaudit's precision numbers come from findings that the maintainers read in the code and labelled true or false.
To check those labels, we ask independent reviewers to label a blind sample, and we publish the agreement.

## What you get

`benchmark/second-label/sample.json`: about 150 findings drawn at random (fixed seed) from the labelled corpus,
stratified by rule category so every category is represented. Each item has the repository URL and pinned commit,
the file and line, the rule and its explanation. The maintainers' verdicts are not in it, and neither is any code:
the corpus is third-party code.

Check out the corpus with `python tools/benchmark.py fetch` (about 1.3 GB, outside this repository), then run
`python tools/labelling_kit.py show` to print each item with the code around it.

## How to label

For each item, answer `tp` (true positive) or `fp` (false positive). Open the file at the pinned commit when the
context is not enough. A finding is a true positive when:

- the code really has the problem the rule describes, at that location (a real risk or defect, not just a match);
- it would be worth telling the project's maintainers, even if the impact is small;
- a finding in test, example, seed or generated code is a false positive unless that code ships to production.

It is a false positive when the problem is not there (a sanitizer, a check elsewhere, a constant value, a
framework that handles it), or when the code never runs in production.

Do not look at the maintainers' labels (benchmark/labels/) until you have finished.

## Send your answers

Either save a JSON object mapping each id to your verdict, for example `{"S001": "tp", "S002": "fp"}`, or run
`python tools/labelling_kit.py export sheet.csv` for a spreadsheet with an empty `verdict` column and fill that in.
Open a pull request adding the file as `benchmark/second-label/answers-<your-name>.json` (or `.csv`), or attach it
to an issue.

## Agreement and disagreements

- `python tools/labelling_kit.py kappa answers.json` compares one reviewer with the maintainers' labels.
- `python tools/labelling_kit.py kappa answers-a.json answers-b.csv` compares two reviewers with each other, with
  no part played by the maintainers' labels. This is the number that says whether the rubric can be applied
  consistently by people who did not write the tool.

Each run prints the number of findings compared, raw agreement and Cohen's kappa (agreement corrected for
chance), and writes `<first answers file>.disagreements.json`: every finding where the two sides differ, with its
repository, commit, file, line and rule. Kappa above 0.6 is usually read as substantial agreement, above 0.8 as
almost perfect.

Every set of answers we receive is published with its kappa and its disagreements file. Each disagreement is
then discussed in the pull request: where the reviewers are right, the label in benchmark/labels is corrected and
the precision numbers move; where the rubric was ambiguous, the rubric is clarified. Nothing is dropped because it
lowers a number.

## Recruiting reviewers (for the maintainer)

The labels so far are the maintainers' own; independent labels need people outside the project. A process that
keeps them independent:

1. **Who**: two to three people who read web application code for a living (application security engineers,
   penetration testers, experienced backend developers) and who have not worked on vibeaudit. Ask for a short
   statement of any conflict of interest (for example, working on a competing tool) and publish it with the answers.
2. **Where to ask**: OWASP chapter mailing lists and Slack, university security groups, bug-bounty communities, and
   the issue tracker with a `help wanted: labelling` label. Paying a fixed fee per sample (not per verdict, and not
   tied to the result) is fine and should be disclosed.
3. **What they get**: a link to this page, the commit of this repository to check out, and nothing else. They must
   not see benchmark/labels, the maintainers' reasons or anyone else's answers until they submit.
4. **Size and time**: the 150-item sample takes about four to six hours with the code open. Two reviewers on the
   same sample give reviewer-to-reviewer kappa; each against the maintainers gives a check of the published labels.
5. **Publish**: answers, kappa (both kinds), the disagreements files and the resulting label corrections, in one
   pull request, whatever the numbers are. Until then the documentation says that precision rests on the
   maintainers' labels alone.

The advisory recall sets (benchmark/recall.json) can be checked the same way: a reviewer reads each advisory's fix
commit and confirms or corrects the location. Those checks go in an issue per set.

## Legacy stable-rule validation programme

Grandfathered stable rules without 5 labelled held-out findings at 90% or more (`evidence == "legacy-evidence"`) are tracked in `benchmark/validation_queue.json`, generated by `python tools/validation_programme.py queue --write benchmark/validation_queue.json`:

- **P0**: secrets and credentials (`SEC*`) plus authentication and authorization (`AUTH*`).
- **P1**: injection, SSRF, path traversal, agent/MCP (`BE*`, `FE*`, `LLM*`, `MCP*`) and supply-chain (`DEP*`).
- **P2**: reliability, data hygiene, configuration, UI and quality rules (`DATA*`, `REL*`, `CFG*`, `API*`, `UI*`, `QA*`, `AI*`).

To sample blind findings for legacy rules and certify dual-reviewer results with strict independence (`reviewer_a != reviewer_b`, neither equal to the rule tuner, Cohen's kappa >= 0.70, 95% Wilson CI, per-rule precision, published disagreements, and separate `tuned` vs `heldout` metrics):

```bash
python tools/labelling_kit.py sample-legacy --priority P0 --out benchmark/second-label/legacy-p0
python tools/validation_programme.py certify \
  --reviewer-a answers-a.json --reviewer-b answers-b.json \
  --reviewer-a-id ext-rev-1 --reviewer-b-id ext-rev-2 --tuner-id maintainer \
  --sample benchmark/second-label/legacy-p0/sample.json \
  --out benchmark/second-label/legacy-p0/certification.json
```
