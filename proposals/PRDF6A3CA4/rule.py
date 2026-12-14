"""Proposal PRDF6A3CA4 (advisory, a new rule): GHSA-345p-7cg4-v4c7 in @modelcontextprotocol/sdk: @modelcontextprotocol/sdk has cross-client data leak via shared server/transport instance reuse

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-362"], "id": "GHSA-345p-7cg4-v4c7", "input": "advisory", "packages": ["npm/@modelcontextprotocol/sdk"], "url": "https://osv.dev/vulnerability/GHSA-345p-7cg4-v4c7"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRDF6A3CA4 --plugin proposals/PRDF6A3CA4/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRDF6A3CA4', 'GHSA-345p-7cg4-v4c7 in @modelcontextprotocol/sdk: @modelcontextprotocol/sdk has ', category="custom", severity="medium", cwe='CWE-362')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
