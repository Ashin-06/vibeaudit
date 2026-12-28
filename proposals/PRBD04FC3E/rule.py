"""Proposal PRBD04FC3E (advisory, a new rule): GHSA-3363-2ph6-35wh in pipecat-ai: Pipecat: Path Traversal in Pipecat Runner `/files` Endpoint — Arbitrary File Read via `%2F`-Encoded Separator

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-22"], "id": "GHSA-3363-2ph6-35wh", "input": "advisory", "packages": ["PyPI/pipecat-ai"], "url": "https://osv.dev/vulnerability/GHSA-3363-2ph6-35wh"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRBD04FC3E --plugin proposals/PRBD04FC3E/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRBD04FC3E', 'GHSA-3363-2ph6-35wh in pipecat-ai: Pipecat: Path Traversal in Pipecat Runner `/f', category="custom", severity="medium", cwe='CWE-22')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's path sink, and nothing for the fixed one.
    return []
