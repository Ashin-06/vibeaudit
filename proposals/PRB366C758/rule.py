"""Proposal PRB366C758 (advisory, a new rule): GHSA-3hjh-jh2h-vrg6 in langchain: Denial of service in langchain-community

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-400", "CWE-674"], "id": "GHSA-3hjh-jh2h-vrg6", "input": "advisory", "packages": ["PyPI/langchain", "PyPI/langchain-community"], "url": "https://osv.dev/vulnerability/GHSA-3hjh-jh2h-vrg6"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRB366C758 --plugin proposals/PRB366C758/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRB366C758', 'GHSA-3hjh-jh2h-vrg6 in langchain: Denial of service in langchain-community', category="custom", severity="medium", cwe='CWE-400')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
