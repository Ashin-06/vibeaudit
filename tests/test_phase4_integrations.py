"""Phase 4 integration tests for VS Code LSP trace diagnostics/hover and GitHub PR review summaries."""
from __future__ import annotations

import io
from pathlib import Path

from vibeaudit import lsp, review
from vibeaudit.model import Finding


def _server_without_watcher(root: Path) -> lsp.Server:
    srv = lsp.Server(io.BytesIO())
    srv.root = root.resolve()
    return srv


def test_lsp_diagnostic_attaches_related_information_for_flow_trace(tmp_path):
    (tmp_path / "src.py").write_text("user_cmd = request.args['cmd']\n", encoding="utf-8")
    (tmp_path / "sink.py").write_text("def run(c):\n    return subprocess.run(c, shell=True)\n", encoding="utf-8")

    srv = _server_without_watcher(tmp_path)
    srv.docs["src.py"] = "user_cmd = request.args['cmd']\n"
    srv.docs["sink.py"] = "def run(c):\n    return subprocess.run(c, shell=True)\n"

    traced = Finding(
        rule_id="BE002",
        file="sink.py",
        line=2,
        message="Command injection via request parameter",
        severity="critical",
        title="Command injection",
        evidence={
            "source": {"kind": "request", "expr": "request.args['cmd']", "file": "src.py", "line": 1},
            "steps": [{"file": "sink.py", "line": 1, "note": "def run(c)"}],
            "sink": {"kind": "shell", "call": "subprocess.run", "file": "sink.py", "line": 2},
        },
    )
    traced.compute_fingerprint()
    diag = srv.diagnostic("sink.py", traced)
    related = diag.get("relatedInformation")
    assert isinstance(related, list) and len(related) == 3
    assert related[0]["location"]["uri"] == (tmp_path / "src.py").resolve().as_uri()
    assert related[0]["location"]["range"]["start"]["line"] == 0
    assert related[0]["message"].startswith("source:")
    assert related[-1]["location"]["uri"] == (tmp_path / "sink.py").resolve().as_uri()
    assert related[-1]["message"].startswith("sink:")

    plain = Finding(rule_id="REL001", file="sink.py", line=2, message="Missing timeout", severity="medium", title="No timeout")
    plain.compute_fingerprint()
    plain_diag = srv.diagnostic("sink.py", plain)
    assert "relatedInformation" not in plain_diag


def test_lsp_hover_includes_confidence_taxonomy_and_flow_without_watcher(tmp_path):
    code = "user = request.args.get('u')\nos.system(user)\n"
    target = tmp_path / "app.py"
    target.write_text(code, encoding="utf-8")

    srv = _server_without_watcher(tmp_path)
    srv.docs["app.py"] = code
    f = Finding(
        rule_id="BE002",
        file="app.py",
        line=2,
        message="Shell command built from request input",
        severity="critical",
        title="Command injection",
        fix="Pass an argument list with shell=False",
        cwe="CWE-78",
        owasp="A03:2021",
        asi="ASI05",
        confidence="high",
    )
    f.compute_fingerprint()
    srv.findings["app.py"] = [f]

    res = srv.hover({"textDocument": {"uri": target.resolve().as_uri()}, "position": {"line": 1, "character": 0}})
    assert res is not None
    md = res["contents"]["value"]
    assert "BE002" in md
    assert "confidence: high" in md
    assert "CWE-78" in md
    assert "A03:2021" in md
    assert "ASI05" in md
    assert "*Fix:*" in md


def test_lsp_hover_works_with_initialized_watcher(tmp_path):
    (tmp_path / "app.py").write_text("import requests\nr = requests.get('https://x')\n", encoding="utf-8")
    out = io.BytesIO()
    srv = lsp.Server(out)
    srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"rootUri": tmp_path.resolve().as_uri()}})
    srv.scan()
    uri = (tmp_path / "app.py").resolve().as_uri()
    res = srv.hover({"textDocument": {"uri": uri}, "position": {"line": 1, "character": 2}})
    assert res is not None
    value = res["contents"]["value"]
    assert "REL001" in value and "confidence:" in value


def test_review_build_renders_attack_paths_and_drift_safely(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    f = Finding("BE002", "a.py", 1, "msg", "critical", title="Cmd")
    f.compute_fingerprint()

    paths = [
        {
            "id": "agentic-prompt-to-action",
            "severity": "critical",
            "title": "Prompt @everyone <!-- hidden --> reaches shell",
            "steps": ["rag.py:3 (source: prompt)", "agent.py:12 (tool @team)", "a.py:1 (BE002)"],
        },
        {
            "id": "dict-steps",
            "severity": "high",
            "summary": "Secondary escalation",
            "steps": [{"file": "auth.py", "label": "auth.py:4 (bypass)"}, {"stage": "sink", "file": "a.py"}],
        },
    ]
    drift = {"base": "main", "settings": [{"setting": "disabled", "added": ["BE002"]}], "suppressions": []}
    payload = review.build(tmp_path, [f], {"a.py": {1}}, drift=drift, attack_paths=paths)
    body = payload["body"]
    assert "### Configuration & Suppression Drift" in body
    assert "### Correlated Attack Paths" in body
    assert "**critical**" in body and "**high**" in body
    assert "@everyone" not in body and "@<!-- -->everyone" in body
    assert "@team" not in body and "@<!-- -->team" in body
    assert "&lt;!-- hidden" in body
    assert "`rag.py:3 (source: prompt)` -> `agent.py:12 (tool @<!-- -->team)` -> `a.py:1 (BE002)`" in body

    clean_payload = review.build(tmp_path, [f], {"a.py": {1}}, drift=None, attack_paths=None)
    assert "### Correlated Attack Paths" not in clean_payload["body"]
