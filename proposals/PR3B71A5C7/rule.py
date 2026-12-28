"""Proposal PR3B71A5C7 (advisory, a new rule): GHSA-237m-2qxv-ww7c in litellm:  LiteLLM: semantic cache can return cross-tenant responses

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-863"], "id": "GHSA-237m-2qxv-ww7c", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-237m-2qxv-ww7c"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR3B71A5C7 --plugin proposals/PR3B71A5C7/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR3B71A5C7', 'GHSA-237m-2qxv-ww7c in litellm:  LiteLLM: semantic cache can return cross-tenant', category="custom", severity="medium", cwe='CWE-863')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
