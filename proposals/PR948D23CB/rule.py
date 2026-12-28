"""Proposal PR948D23CB (advisory, a new rule): GHSA-4jcj-7x88-m979 in litellm: LiteLLM: MCP Proxy Has Improper Authentication

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-287", "CWE-303"], "id": "GHSA-4jcj-7x88-m979", "input": "advisory", "packages": ["PyPI/litellm"], "url": "https://osv.dev/vulnerability/GHSA-4jcj-7x88-m979"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR948D23CB --plugin proposals/PR948D23CB/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR948D23CB', 'GHSA-4jcj-7x88-m979 in litellm: LiteLLM: MCP Proxy Has Improper Authentication', category="custom", severity="medium", cwe='CWE-287')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
