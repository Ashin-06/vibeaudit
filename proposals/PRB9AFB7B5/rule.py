"""Proposal PRB9AFB7B5 (advisory, a new rule): GHSA-46jr-4wx8-v453 in @modelcontextprotocol/sdk: MCP TypeScript SDK: One HTTP request within the default size limit could exhaust server memory during validation

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-770"], "id": "GHSA-46jr-4wx8-v453", "input": "advisory", "packages": ["npm/@modelcontextprotocol/sdk", "npm/@modelcontextprotocol/server"], "url": "https://osv.dev/vulnerability/GHSA-46jr-4wx8-v453"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRB9AFB7B5 --plugin proposals/PRB9AFB7B5/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRB9AFB7B5', 'GHSA-46jr-4wx8-v453 in @modelcontextprotocol/sdk: MCP TypeScript SDK: One HTTP r', category="custom", severity="medium", cwe='CWE-770')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
