"""Reachability of vulnerable dependencies (DEP004/DEP009): labels, never suppression."""
from vibeaudit import deps
from vibeaudit.scanner import Options, scan


def _scan(tmp_path, monkeypatch, vulns):
    monkeypatch.setattr(deps, "registry_info", lambda d: ("ok", None, ""))
    monkeypatch.setattr(deps, "osv_lookup", lambda ds: {k: v for k, v in vulns.items() if any(
        (d.ecosystem, d.name, d.version or "") == k for d in ds)})
    res = scan(str(tmp_path), Options(offline=False, external="none", min_severity="low"))
    return {f.message.split()[0]: f for f in res.findings if f.rule_id in ("DEP004", "DEP009")}


def test_module_and_symbol_level_labels(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\nrequests==2.0.0\nurllib3==1.0\npyjwt==1.0\n")
    (tmp_path / "app.py").write_text("import yaml\nfrom jwt import decode\nprint(yaml.safe_load('a'), decode)\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import requests\n")
    sev = {"database_specific": {"severity": "HIGH"}}
    found = _scan(tmp_path, monkeypatch, {
        ("PyPI", "pyyaml", "5.3"): [{"id": "A", **sev}],
        ("PyPI", "requests", "2.0.0"): [{"id": "B", **sev}],
        ("PyPI", "urllib3", "1.0"): [{"id": "C", **sev}],
        ("PyPI", "pyjwt", "1.0"): [{"id": "D", **sev, "affected": [
            {"package": {"name": "pyjwt"}, "ecosystem_specific": {"affected_functions": ["jwt.api_jws.encode"]}}]}],
    })
    assert found["pyyaml"].dependency_reachability == "reachable"
    assert found["requests"].dependency_reachability == "unreachable"  # only a test imports it
    assert found["urllib3"].dependency_reachability == "unreachable"
    jwt = found["pyjwt"]  # imported, but the affected function is never referenced
    assert jwt.dependency_reachability == "unreachable" and "`encode`" in jwt.message
    assert found["pyyaml"].priority == "P1" and found["requests"].priority == "P2"  # demoted, still reported
    assert jwt.to_dict()["dependency_reachability"] == "unreachable"


def test_symbol_hit_and_unread_ecosystem(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.22\n\nrequire golang.org/x/net v0.1.0\n")
    (tmp_path / "main.go").write_text('package main\nimport "golang.org/x/net/html"\nfunc main() { html.Parse(nil) }\n')
    found = _scan(tmp_path, monkeypatch, {("Go", "golang.org/x/net", "v0.1.0"): [{"id": "GO-1", "affected": [
        {"package": {"name": "golang.org/x/net"},
         "ecosystem_specific": {"imports": [{"path": "golang.org/x/net/html", "symbols": ["Parse"]}]}}]}]})
    f = next(iter(found.values()))
    assert f.dependency_reachability == "reachable" and "`Parse`" in f.message
    idx = deps.ImportIndex(None)  # type: ignore[arg-type]
    assert idx.reachability(deps.Dep("x", "Maven", "pom.xml", 1, "1"), [{}])[0] == "unknown"
