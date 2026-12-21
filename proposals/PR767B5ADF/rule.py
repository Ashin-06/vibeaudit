"""Proposal PR767B5ADF (advisory, a new rule): GHSA-46cm-pfwv-cgf8 in litellm: LiteLLM has Server-Side Template Injection vulnerability in /completions endpoint

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-76"], "id": "GHSA-46cm-pfwv-cgf8", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-46cm-pfwv-cgf8"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR767B5ADF --plugin proposals/PR767B5ADF/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR767B5ADF', 'GHSA-46cm-pfwv-cgf8 in litellm: LiteLLM has Server-Side Template Injection vulne', category="custom", severity="medium", cwe='CWE-76')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
