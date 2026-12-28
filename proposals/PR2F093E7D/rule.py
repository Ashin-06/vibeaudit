"""Proposal PR2F093E7D (advisory, a new rule): GHSA-53gh-p8jc-7rg8 in litellm: LiteLLM Vulnerable to Remote Code Execution (RCE)

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-77", "CWE-94"], "id": "GHSA-53gh-p8jc-7rg8", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-53gh-p8jc-7rg8"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR2F093E7D --plugin proposals/PR2F093E7D/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR2F093E7D', 'GHSA-53gh-p8jc-7rg8 in litellm: LiteLLM Vulnerable to Remote Code Execution (RCE', category="custom", severity="medium", cwe='CWE-77')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's command sink, and nothing for the fixed one.
    return []
