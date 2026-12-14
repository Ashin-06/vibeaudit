"""Proposal PR29CAE634 (advisory, a new rule): GHSA-45pg-36p6-83v9 in langchain: Langchain SQL Injection vulnerability

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-74", "CWE-89"], "id": "GHSA-45pg-36p6-83v9", "input": "advisory", "packages": ["PyPI/langchain", "PyPI/langchain-community"], "url": "https://osv.dev/vulnerability/GHSA-45pg-36p6-83v9"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR29CAE634 --plugin proposals/PR29CAE634/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR29CAE634', 'GHSA-45pg-36p6-83v9 in langchain: Langchain SQL Injection vulnerability', category="custom", severity="medium", cwe='CWE-74')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's sqli sink, and nothing for the fixed one.
    return []
