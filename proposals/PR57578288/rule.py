"""Proposal PR57578288 (advisory, a new rule): GHSA-3xr8-qfvj-9p9j in litellm: Arbitrary file deletion in litellm

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-20", "CWE-862"], "id": "GHSA-3xr8-qfvj-9p9j", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-3xr8-qfvj-9p9j"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR57578288 --plugin proposals/PR57578288/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR57578288', 'GHSA-3xr8-qfvj-9p9j in litellm: Arbitrary file deletion in litellm', category="custom", severity="medium", cwe='CWE-20')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's missing-auth sink, and nothing for the fixed one.
    return []
