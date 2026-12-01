"""OWASP Top 10 for Agentic Applications (ASI01-ASI10) tags on agent rules, findings and SARIF."""
import json
import re

from vibeaudit import Options, scan
from vibeaudit.report import render_sarif
from vibeaudit.rules import AGENTIC, RULES


def test_mapping_is_valid():
    assert all(rid in RULES and re.fullmatch(r"ASI(0[1-9]|10)", asi) for rid, asi in AGENTIC.items())
    assert RULES["LLM001"].asi == "ASI01" and RULES["BE001"].asi == ""


def test_finding_json_and_sarif_carry_asi(tmp_path):
    (tmp_path / "a.py").write_text(
        "from openai import OpenAI\nc = OpenAI()\ndef f():\n"
        "    r = c.chat.completions.create(model='m', max_tokens=5, messages=[{'role': 'user', 'content': 'x'}])\n"
        "    exec(r.choices[0].message.content)\n", encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", cache=False))
    f = next(f for f in res.findings if f.rule_id == "LLM002")
    assert f.to_dict()["asi"] == "ASI05" and f.to_dict()["cwe"] == "CWE-94"
    rules = json.loads(render_sarif(res))["runs"][0]["tool"]["driver"]["rules"]
    assert "ASI05" in next(r for r in rules if r["id"] == "LLM002")["properties"]["tags"]
