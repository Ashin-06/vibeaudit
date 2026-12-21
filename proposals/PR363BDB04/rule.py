"""Proposal PR363BDB04 (advisory, a new rule): GHSA-4g5m-c9r5-49xf in litellm: LiteLLM: Local file read via request-supplied OIDC file references

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-73"], "id": "GHSA-4g5m-c9r5-49xf", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-4g5m-c9r5-49xf"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR363BDB04 --plugin proposals/PR363BDB04/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR363BDB04', 'GHSA-4g5m-c9r5-49xf in litellm: LiteLLM: Local file read via request-supplied OI', category="custom", severity="medium", cwe='CWE-73')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's path sink, and nothing for the fixed one.
    return []
