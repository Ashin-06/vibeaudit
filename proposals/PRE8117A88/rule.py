"""Proposal PRE8117A88 (advisory, a new rule): GHSA-4pxc-9x5p-39fc in @circleci/mcp-server-circleci: CircleCI MCP Server: Path Traversal / Arbitrary File Write

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-22"], "id": "GHSA-4pxc-9x5p-39fc", "input": "advisory", "packages": ["npm/@circleci/mcp-server-circleci"], "url": "https://github.com/advisories/GHSA-4pxc-9x5p-39fc"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PRE8117A88 --plugin proposals/PRE8117A88/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PRE8117A88', 'GHSA-4pxc-9x5p-39fc in @circleci/mcp-server-circleci: CircleCI MCP Server: Path ', category="custom", severity="medium", cwe='CWE-22')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's path sink, and nothing for the fixed one.
    return []
