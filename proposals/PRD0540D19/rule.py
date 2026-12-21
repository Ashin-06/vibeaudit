"""Proposal PRD0540D19 (advisory, a new rule): GHSA-22jm-h49p-29qw in @modelcontextprotocol/sdk: MCP TypeScript SDK: Experimental tasks were not tied to the session that created them

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-639", "CWE-862"], "id": "GHSA-22jm-h49p-29qw", "input": "advisory", "packages": ["npm/@modelcontextprotocol/sdk"], "url": "https://osv.dev/vulnerability/GHSA-22jm-h49p-29qw"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRD0540D19 --plugin proposals/PRD0540D19/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRD0540D19', 'GHSA-22jm-h49p-29qw in @modelcontextprotocol/sdk: MCP TypeScript SDK: Experiment', category="custom", severity="medium", cwe='CWE-639')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's missing-auth sink, and nothing for the fixed one.
    return []
