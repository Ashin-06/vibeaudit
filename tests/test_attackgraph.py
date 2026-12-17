"""Attack graph: findings are linked only by data-flow evidence; same-route findings without a flow are code
associations; a path is "verified" only when every finding step has a verify dynamically_confirmed result."""
import itertools

from vibeaudit import attackgraph
from vibeaudit.model import Finding, Route, make_evidence

BODY = "\n".join(f"    line {i}" for i in range(20))
ROUTE = Route("app.py", 10, "/search", ["GET"], BODY, "flask", "py", has_auth=False)
EDGE_KEYS = {"from", "to", "from_location", "to_location", "evidence_type", "confidence", "verification", "why"}


def _f(rule, line, evidence=None, sev="high", status=None):
    f = Finding(rule, "app.py", line, f"{rule} at {line}", sev, title=rule, snippet=f"code {rule} {line}", evidence=evidence)
    f.compute_fingerprint()
    if status:
        f.verification = {"status": status, "reason": "test"}
    return f


def _trio():
    sqli = _f("BE001", 14, make_evidence("user", "BE001", "app.py", 14, "cursor.execute", source_line=12,
                                         source_expr="request.args['q']"))
    ssrf = _f("BE005", 18, make_evidence("user", "BE005", "app.py", 18, "requests.get", source_line=16,
                                         source_expr="request.args['url']"))
    rate = _f("AUTH010", 11)
    return rate, sqli, ssrf


def test_unrelated_rate_limit_injection_and_outbound_on_one_route_are_not_chained():
    rate, sqli, ssrf = _trio()
    g = attackgraph.build([rate, sqli, ssrf], [ROUTE])
    for p in g["paths"]:
        assert len([s for s in p["steps"] if s.get("fingerprint")]) == 1, p["title"]
        assert p["tier"] == "potential_attack_path" and p["title"].startswith("Candidate:")
        assert "AUTH010" not in p["title"]
    assert sorted(p["steps"][-1]["rule_id"] for p in g["paths"]) == ["BE001", "BE005"]
    finding_edges = [e for e in g["edges"] if e["from"].startswith("finding:")]
    assert finding_edges == []  # no finding is linked to another
    assert [s["rule_id"] for a in g["associations"] for s in a["findings"]] == ["AUTH010"]
    assert g["associations"][0]["tier"] == "code_association"
    for e in g["edges"]:
        assert set(e) == EDGE_KEYS and e["from_location"]["file"] and e["to_location"]["file"]
    assoc = [e for e in g["edges"] if e["evidence_type"] == "same_route_association"]
    assert len(assoc) == 1 and assoc[0]["confidence"] == "low"


def test_model_output_and_interprocedural_evidence_chain_findings():
    prompt = _f("LLM001", 13, make_evidence("user", "llm", "app.py", 13, "client.chat", source_line=12))
    shell = _f("LLM019", 15, make_evidence("llm", "LLM019", "app.py", 15, "os.system", source_file="app.py", source_line=13))
    helper = _f("BE002", 40, make_evidence("llm", "BE002", "util.py", 40, "subprocess.run", source_line=3,
                                           flow=(("app.py", 15, "call"),)))
    helper.file = "util.py"
    g = attackgraph.build([prompt, shell, helper], [ROUTE])
    kinds = {(e["from"].split(":")[0], e["evidence_type"]) for e in g["edges"]}
    assert ("finding", "model_output") in kinds and ("finding", "call_arg_return") in kinds
    top = g["paths"][0]
    assert [s.get("rule_id") for s in top["steps"] if s.get("fingerprint")] == ["LLM001", "LLM019", "BE002"]
    assert top["tier"] == "potential_attack_path" and top["label"] == "candidate attack path"
    assert top["ranking"]["trust_boundaries"] > 0 and g["associations"] == []


def test_no_unverified_path_is_ever_labelled_verified():
    statuses = [None, "not_tested", "inconclusive", "dynamically_refuted", "dynamically_confirmed"]
    for a, b in itertools.product(statuses, repeat=2):
        prompt = _f("LLM001", 13, make_evidence("user", "llm", "app.py", 13, "client.chat", source_line=12), status=a)
        shell = _f("LLM019", 15, make_evidence("llm", "LLM019", "app.py", 15, "os.system", source_line=13), status=b)
        shell.confirmed = "a `vibeaudit probe` result is not a verify result"
        for p in attackgraph.build([prompt, shell], [ROUTE])["paths"]:
            chain = [s["verification"] for s in p["steps"] if s.get("fingerprint")]
            verified = all(s == "dynamically_confirmed" for s in chain)
            assert (p["tier"] == "verified_attack_path") == verified, (a, b, p["tier"])
            assert p["title"].startswith("Verified:" if verified else "Candidate:")
            assert p["label"] == ("verified attack path" if verified else "candidate attack path")
            if "dynamically_refuted" in chain:
                assert p["score"] == 0


def test_rank_follows_evidence_and_confirmation_not_category_count():
    rate, sqli, ssrf = _trio()
    confirmed = _f("BE006", 17, make_evidence("user", "path", "app.py", 17, "open", source_line=16),
                   status="dynamically_confirmed")
    g = attackgraph.build([rate, sqli, ssrf, confirmed], [ROUTE])
    assert g["paths"][0]["steps"][-1]["rule_id"] == "BE006" and g["paths"][0]["tier"] == "verified_attack_path"
    assert set(g["paths"][0]["ranking"]) == {"evidence", "reachability", "trust_boundaries", "attacker_control",
                                             "auth_bypass", "runtime_confirmation", "severity"}
    signed_in = Route("app.py", 10, "/search", ["GET"], BODY, "flask", "py", has_auth=True)
    open_score = attackgraph.build([sqli], [ROUTE])["paths"][0]["score"]
    assert attackgraph.build([sqli], [signed_in])["paths"][0]["score"] < open_score


def test_unrelated_functions_sharing_local_variable_name_do_not_form_shared_edge():
    r1 = Route("app.py", 1, "/a", ["POST"], "    line\n" * 6, "flask", "py", has_auth=False)
    r2 = Route("app.py", 15, "/b", ["POST"], "    line\n" * 6, "flask", "py", has_auth=False)
    f1 = _f("BE001", 4, make_evidence("request", "BE001", "app.py", 4, "save(payload)", source_line=2,
                                      source_expr="request.json['payload']"))
    f2 = _f("BE002", 18, make_evidence("request", "BE002", "app.py", 18, "subprocess.run(payload)", source_line=16,
                                       source_expr="payload"))
    g = attackgraph.build([f1, f2], [r1, r2])
    assert not [e for e in g["edges"] if e["evidence_type"] == "shared_state"]

    # Explicit shared-store identifier still connects when written before read
    f3 = _f("BE001", 4, make_evidence("request", "BE001", "app.py", 4, "redis_cache.set(x)", source_line=2,
                                      source_expr="request.json['x']"))
    f4 = _f("BE003", 18, make_evidence("model_output", "BE003", "app.py", 18, "render(redis_cache.get())", source_line=16,
                                       source_expr="redis_cache.get('x')"))
    g2 = attackgraph.build([f3, f4], [r1, r2])
    assert any(e["evidence_type"] == "shared_state" for e in g2["edges"])
