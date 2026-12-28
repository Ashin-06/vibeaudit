"""Proposal PRB189C142 (advisory, a new rule): GHSA-2qmj-7962-cjq8 in langchain: langchain arbitrary code execution vulnerability

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-94"], "id": "GHSA-2qmj-7962-cjq8", "input": "advisory", "packages": ["PyPI/langchain"], "url": "https://osv.dev/vulnerability/GHSA-2qmj-7962-cjq8"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRB189C142 --plugin proposals/PRB189C142/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRB189C142', 'GHSA-2qmj-7962-cjq8 in langchain: langchain arbitrary code execution vulnerabili', category="custom", severity="medium", cwe='CWE-94')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's code sink, and nothing for the fixed one.
    return []
