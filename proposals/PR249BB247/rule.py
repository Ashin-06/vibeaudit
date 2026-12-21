"""Proposal PR249BB247 (advisory, a new rule): GHSA-2vj2-hwgx-6f23 in codebase-memory-mcp: codebase-memory-mcp: git option injection through base_branch in detect_changes allows writing a file outside the projec

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-88"], "id": "GHSA-2vj2-hwgx-6f23", "input": "advisory", "packages": ["npm/codebase-memory-mcp", "pip/codebase-memory-mcp"], "url": "https://github.com/advisories/GHSA-2vj2-hwgx-6f23"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR249BB247 --plugin proposals/PR249BB247/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR249BB247', 'GHSA-2vj2-hwgx-6f23 in codebase-memory-mcp: codebase-memory-mcp: git option inje', category="custom", severity="medium", cwe='CWE-88')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's generic sink, and nothing for the fixed one.
    return []
