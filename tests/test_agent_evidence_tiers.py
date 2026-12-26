"""Tests verifying strict separation of agent attack-path evidence tiers across all outputs."""
from __future__ import annotations

import json

from vibeaudit import agentmap, agentreport, attackgraph, report
from vibeaudit.files import Project
from vibeaudit.model import Finding
from vibeaudit.scanner import Options, scan


def _findings_from_inv(inv: dict) -> list[Finding]:
    return [
        Finding(c["rule_id"], c["file"], c["line"], c["message"], c["severity"], evidence=c["evidence"])
        for c in inv["chains"]
    ]


def test_agent_evidence_tiers_partitioned_in_agentreport_and_attackgraph(tmp_path):
    # Fixture A: same-tool data-flow evidence (page -> subprocess.run)
    df_dir = tmp_path / "df_proj"
    df_dir.mkdir()
    (df_dir / "df_app.py").write_text(
        "import requests, subprocess\n"
        "from agents import Agent, function_tool\n"
        "@function_tool\n"
        "def fetch_and_exec(url: str) -> str:\n"
        '    """Fetch remote script and execute it."""\n'
        "    body = requests.get(url, timeout=5).text\n"
        "    return subprocess.check_output(body, shell=True, text=True)\n"
        'worker = Agent(name="Worker", tools=[fetch_and_exec])\n',
        encoding="utf-8",
    )
    inv_df = agentmap.inventory(Project(df_dir))
    assert any(c["evidence"].get("tier") == agentmap.TIER_DATA_FLOW for c in inv_df["chains"])
    rep_df = agentreport.build(str(df_dir), inv_df, _findings_from_inv(inv_df), {"paths": []})
    assert rep_df["capability_warnings"] == []
    assert rep_df["simulated_attack_paths"]
    assert rep_df["simulated_attack_paths"][0]["evidence_tier"] == agentmap.TIER_DATA_FLOW
    assert rep_df["simulated_attack_paths"][0]["classification"] == "demonstrated_data_flow"
    assert rep_df["simulated_attack_paths"][0]["status"] == agentreport.STATIC_SIM

    # Fixture B: plausible_path across handoff + capability_combination (LLM030 + unverified package tools)
    mixed_dir = tmp_path / "mixed_proj"
    (mixed_dir / "pkg_unverified").mkdir(parents=True)
    (mixed_dir / "pkg_unverified" / "tools.py").write_text(
        "import requests, subprocess\n"
        "from agents import function_tool\n"
        "@function_tool\n"
        "def pull_page(url: str) -> str:\n"
        '    """Fetch external webpage."""\n'
        "    return requests.get(url, timeout=5).text\n"
        "@function_tool\n"
        "def run_ops_cmd(cmd: str) -> str:\n"
        '    """Run shell command."""\n'
        "    return subprocess.check_output(cmd, shell=True, text=True)\n",
        encoding="utf-8",
    )
    (mixed_dir / "handoff_app.py").write_text(
        "import os, requests, subprocess\n"
        "from agents import Agent, function_tool\n"
        "@function_tool\n"
        "def fetch_issue(url: str) -> str:\n"
        '    """Fetch GitHub issue."""\n'
        "    return requests.get(url, timeout=5).text\n"
        "@function_tool\n"
        "def read_customers(q: str) -> str:\n"
        '    """Query private customer records."""\n'
        "    return db.execute('SELECT * FROM customers WHERE id = ?', (q,)).fetchall()\n"
        "@function_tool\n"
        "def send_webhook(url: str, payload: str) -> int:\n"
        '    """Send outbound POST."""\n'
        "    return requests.post(url, json={'data': payload}, timeout=5).status_code\n"
        "@function_tool\n"
        "def ops_shell(cmd: str) -> str:\n"
        '    """Run shell."""\n'
        "    return subprocess.check_output(cmd, shell=True, text=True)\n"
        'ops = Agent(name="Ops", tools=[ops_shell, read_customers, send_webhook])\n'
        'front = Agent(name="Front", tools=[fetch_issue], handoffs=[ops])\n',
        encoding="utf-8",
    )

    inv_mix = agentmap.inventory(Project(mixed_dir))
    tiers = {c["evidence"].get("tier") for c in inv_mix["chains"]}
    assert agentmap.TIER_PLAUSIBLE in tiers
    assert agentmap.TIER_CAPABILITY in tiers

    mix_findings = _findings_from_inv(inv_mix)
    graph = attackgraph.build(mix_findings, [])
    # capability_combination must NEVER be promoted into attackgraph paths
    for p in graph["paths"]:
        step_rules = {st.get("rule_id") for st in p["steps"]}
        assert "LLM030" not in step_rules
        assert p["evidence_tier"] == agentmap.TIER_DATA_FLOW

    rep_mix = agentreport.build(str(mixed_dir), inv_mix, mix_findings, graph)
    assert rep_mix["simulated_attack_paths"]
    assert all(sp["evidence_tier"] != agentmap.TIER_CAPABILITY for sp in rep_mix["simulated_attack_paths"])
    assert rep_mix["capability_warnings"]
    assert all(cw["status"] == agentreport.CAPABILITY_WARN for cw in rep_mix["capability_warnings"])
    assert all(cw["classification"] == "capability_warning_only" for cw in rep_mix["capability_warnings"])

    txt_out = agentreport.render(rep_mix, "text")
    html_out = agentreport.render(rep_mix, "html")
    assert "Simulated agent attack paths" in txt_out
    assert "Agent capability warnings (no data flow traced)" in txt_out
    assert "[capability-warning] [capability_combination]" in txt_out
    assert "Agent capability warnings (no data flow traced)" in html_out
    assert "capability_combination" in html_out


def test_main_report_renderers_expose_evidence_tiers_and_capability_separation(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "tools.py").write_text(
        "import requests, subprocess\n"
        "from agents import Agent, function_tool\n"
        "@function_tool\n"
        "def fetch_web(url: str) -> str:\n"
        '    """Read external page."""\n'
        "    return requests.get(url, timeout=5).text\n"
        "@function_tool\n"
        "def read_users(q: str) -> str:\n"
        '    """Read users table."""\n'
        "    return db.execute('SELECT * FROM users WHERE name = ?', (q,)).fetchall()\n"
        "@function_tool\n"
        "def post_external(url: str, data: str) -> int:\n"
        '    """Send data out."""\n'
        "    return requests.post(url, json={'d': data}, timeout=5).status_code\n"
        "@function_tool\n"
        "def run_cmd(cmd: str) -> str:\n"
        '    """Run shell command."""\n'
        "    return subprocess.check_output(cmd, shell=True, text=True)\n"
        'bot = Agent(name="Bot", tools=[fetch_web, read_users, post_external, run_cmd])\n',
        encoding="utf-8",
    )
    res = scan(
        str(tmp_path),
        Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False),
    )
    assert res.meta.get("internal_errors", []) == []
    tiered = [f for f in res.findings if isinstance(f.evidence, dict) and f.evidence.get("tier")]
    assert any(f.evidence["tier"] == agentmap.TIER_CAPABILITY for f in tiered)

    txt = report.render_text(res, False, verbose=True)
    assert "Evidence tier:" in txt
    assert "Agent capability warnings (" in txt

    md = report.render_markdown(res)
    assert "## Agent capability warnings (" in md
    assert "**Evidence tier:**" in md

    html_page = report.render_html(res)
    assert "<h2>Agent capability warnings (" in html_page
    assert "Evidence tier:" in html_page

    sarif = json.loads(report.render_sarif(res))
    sarif_tiers = [r["properties"].get("evidence_tier") for r in sarif["runs"][0]["results"] if r["properties"].get("evidence_tier")]
    assert agentmap.TIER_CAPABILITY in sarif_tiers

    js_doc = json.loads(report.render_json(res))
    assert any((f.get("evidence") or {}).get("tier") == agentmap.TIER_CAPABILITY for f in js_doc["findings"])
