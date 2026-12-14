"""Proposal PREAB9708D (advisory, a new rule): GHSA-3cv6-jpf6-8222 in litellm: LiteLLM: Authenticated SSRF and provider-credential exfiltration via unvalidated request-body routing parameters

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-918"], "id": "GHSA-3cv6-jpf6-8222", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-3cv6-jpf6-8222"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PREAB9708D --plugin proposals/PREAB9708D/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PREAB9708D', 'GHSA-3cv6-jpf6-8222 in litellm: LiteLLM: Authenticated SSRF and provider-credent', category="custom", severity="medium", cwe='CWE-918')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's ssrf sink, and nothing for the fixed one.
    return []
