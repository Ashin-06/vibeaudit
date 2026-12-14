"""Proposal PRBF23110F (advisory, a new rule): GHSA-3qhf-m339-9g5v in mcp: MCP Python SDK vulnerability in the FastMCP Server causes validation error, leading to DoS

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-248"], "id": "GHSA-3qhf-m339-9g5v", "input": "advisory", "packages": ["PyPI/mcp"], "url": "https://osv.dev/vulnerability/GHSA-3qhf-m339-9g5v"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRBF23110F --plugin proposals/PRBF23110F/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRBF23110F', 'GHSA-3qhf-m339-9g5v in mcp: MCP Python SDK vulnerability in the FastMCP Server c', category="custom", severity="medium", cwe='CWE-248')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
