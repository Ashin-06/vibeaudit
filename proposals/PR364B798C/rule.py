"""Proposal PR364B798C (advisory, a new rule): GHSA-2xxc-73fv-36f7 in llama-index: llama-index vulnerable to arbitrary code execution

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-74", "CWE-94"], "id": "GHSA-2xxc-73fv-36f7", "input": "advisory", "packages": ["PyPI/llama-index"], "url": "https://osv.dev/vulnerability/GHSA-2xxc-73fv-36f7"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR364B798C --plugin proposals/PR364B798C/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR364B798C', 'GHSA-2xxc-73fv-36f7 in llama-index: llama-index vulnerable to arbitrary code exe', category="custom", severity="medium", cwe='CWE-74')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's code sink, and nothing for the fixed one.
    return []
