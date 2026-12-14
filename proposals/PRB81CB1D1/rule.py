"""Proposal PRB81CB1D1 (advisory, a new rule): GHSA-4xpc-pv4p-pm3w in litellm: LiteLLM: Authentication Bypass via Host Header Injection

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-290"], "id": "GHSA-4xpc-pv4p-pm3w", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-4xpc-pv4p-pm3w"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRB81CB1D1 --plugin proposals/PRB81CB1D1/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRB81CB1D1', 'GHSA-4xpc-pv4p-pm3w in litellm: LiteLLM: Authentication Bypass via Host Header I', category="custom", severity="medium", cwe='CWE-290')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
