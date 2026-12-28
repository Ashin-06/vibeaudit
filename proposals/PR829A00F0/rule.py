"""Proposal PR829A00F0 (advisory, a new rule): GHSA-3644-q5cj-c5c7 in langchain: LangSmith SDK: Public prompt pull deserializes untrusted manifests without trust boundary warning

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-502"], "id": "GHSA-3644-q5cj-c5c7", "input": "advisory", "packages": ["PyPI/langchain", "PyPI/langchain-classic"], "url": "https://osv.dev/vulnerability/GHSA-3644-q5cj-c5c7"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR829A00F0 --plugin proposals/PR829A00F0/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR829A00F0', 'GHSA-3644-q5cj-c5c7 in langchain: LangSmith SDK: Public prompt pull deserializes', category="custom", severity="medium", cwe='CWE-502')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's deserialization sink, and nothing for the fixed one.
    return []
