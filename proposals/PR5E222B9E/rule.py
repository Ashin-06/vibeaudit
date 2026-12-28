"""Proposal PR5E222B9E (advisory, a new rule): GHSA-2jxw-4hm4-6w87 in llama-index: SQL injection in llama-index

Drafted by tools/propose_rules.py from: {"cwes": ["CWE-89"], "id": "GHSA-2jxw-4hm4-6w87", "input": "advisory", "packages": ["PyPI/llama-index"], "url": "https://osv.dev/vulnerability/GHSA-2jxw-4hm4-6w87"}
vibeaudit never loads this file. To work on it:

    vibeaudit scan tests/fixtures/proposals/PR5E222B9E --plugin proposals/PR5E222B9E/rule.py

It should report vulnerable.py and stay quiet on fixed.py. Then move the check into the scanner (or fix
the rule) in a normal pull request, with the existing gates.
"""
from vibeaudit import rule


@rule('PR5E222B9E', 'GHSA-2jxw-4hm4-6w87 in llama-index: SQL injection in llama-index', category="custom", severity="medium", cwe='CWE-89')
def check(ctx):
    # TODO: yield (file, line, message) for the vulnerable fixture's sqli sink, and nothing for the fixed one.
    return []
