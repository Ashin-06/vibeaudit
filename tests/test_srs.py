"""docs/SRS.md and docs/READINESS.md cite tests and CI jobs as evidence: each one must exist."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRS = (ROOT / "docs" / "SRS.md").read_text(encoding="utf-8")
ROWS = re.findall(r"^\| (N?FR-\d+) \| ([^|]+) \| (.+) \|$", SRS, re.M)


def missing_evidence(text):
    """The cited `file.py::test` and `workflow.yml#job` names that do not exist."""
    out = []
    for file, test in re.findall(r"`([\w/]+\.py)::(\w+)`", text):
        path = ROOT / "tests" / file
        if not path.is_file() or not re.search(rf"^def {test}\(", path.read_text(encoding="utf-8"), re.M):
            out.append(f"{file}::{test}")
    for file, job in re.findall(r"`([\w-]+\.yml)#([\w-]+)`", text):
        path = ROOT / ".github" / "workflows" / file
        jobs = path.read_text(encoding="utf-8").partition("\njobs:\n")[2] if path.is_file() else ""
        if not re.search(rf"^  {job}:", jobs, re.M):
            out.append(f"{file}#{job}")
    return out


@pytest.mark.parametrize("doc", ["SRS.md", "READINESS.md"])
def test_cited_tests_and_jobs_exist(doc):
    text = (ROOT / "docs" / doc).read_text(encoding="utf-8")
    assert "::" in text and ".yml#" in text
    assert missing_evidence(text) == []


def test_a_removed_test_or_job_is_noticed():
    assert missing_evidence("`test_srs.py::test_gone`, `gone.py::test_x`, `ci.yml#gone`, `gone.yml#test`, `ci.yml#test`") == [
        "test_srs.py::test_gone", "gone.py::test_x", "ci.yml#gone", "gone.yml#test"]


def test_every_requirement_is_traced_once():
    defined = re.findall(r"^- \*\*(N?FR-\d+)\*\* ", SRS, re.M)
    traced = [rid for rid, _status, _evidence in ROWS]
    assert len(defined) > 50 and defined == sorted(set(defined), key=defined.index)
    assert traced == defined, set(traced) ^ set(defined)


def test_status_matches_the_evidence():
    for rid, status, evidence in ROWS:
        cited = re.search(r"`[\w/-]+\.(?:py::|yml#)", evidence)
        assert status in ("verified", "partly", "not yet verified"), rid
        assert bool(cited) == (status != "not yet verified"), rid
        if status == "partly":
            assert ";" in evidence, f"{rid}: say what is missing"
