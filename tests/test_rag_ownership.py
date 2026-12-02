"""LLM033: a vector search filter in a signed-in route that is not bound to the signed-in user (value from the request,
a project helper that never uses the user, or owner metadata stored at ingest but never checked). Vulnerable, safe
and near-miss."""
import pytest

from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan


def found(tmp_path, files, rule="LLM033"):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low"))
    assert res.meta.get("internal_errors", []) == []
    return [f for f in res.findings if f.rule_id == rule]


ROUTE = """from fastapi import FastAPI, Depends
app = FastAPI()

@app.post("/ask")
def ask(q: str, tenant: str, user=Depends(get_current_user)):
    %s
    return docs
"""
INGEST = """def ingest(chunks, user):
    vectorstore.add_texts(chunks, metadatas=[{"user_id": user.id}] * len(chunks))
"""
HELPERS = """def owner_filter(user):
    return {"user_id": user.id}


def source_filter(user):
    return {"source": "kb"}
"""


@pytest.mark.parametrize("snippet,extra,hit", [
    # the owner id comes from the request
    ('docs = vectorstore.similarity_search(q, filter={"tenant_id": tenant})', {}, True),
    # bound to the signed-in user
    ('docs = vectorstore.similarity_search(q, filter={"user_id": user.id})', {}, False),
    # a project helper that filters on the user, and one whose name promises it but whose body does not
    ("docs = vectorstore.similarity_search(q, filter=owner_filter(user))", {"filters.py": HELPERS}, False),
    ("docs = vectorstore.similarity_search(q, filter=source_filter(user))", {"filters.py": HELPERS}, True),
    # owner metadata stored at ingest, but the search filters on something else
    ('docs = vectorstore.similarity_search(q, filter={"source": "kb"})', {"ingest.py": INGEST}, True),
    # near miss: the same filter with no owner metadata anywhere is a shared knowledge base, not a leak
    ('docs = vectorstore.similarity_search(q, filter={"source": "kb"})', {}, False),
    # near miss: a library helper cannot be judged
    ("docs = vectorstore.similarity_search(q, filter=build_owner_filter(user))", {"ingest.py": INGEST}, False),
])
def test_python_filter_binding(tmp_path, snippet, extra, hit):
    assert bool(found(tmp_path, {"app.py": ROUTE % snippet, **extra})) is hit


EXPRESS = """const express = require('express');
const app = express();
app.post('/api/ask', requireAuth, async (req, res) => {
  %s
  res.json(docs);
});
app.listen(3000);
"""


@pytest.mark.parametrize("snippet,hit", [
    ("const { orgId } = req.body;\n  const docs = await store.similaritySearch(req.body.q, 4, { org_id: orgId });", True),
    ("const docs = await store.similaritySearch(req.body.q, 4, { org_id: req.query.org });", True),
    ("const docs = await store.similaritySearch(req.body.q, 4, { org_id: req.user.orgId });", False),
])
def test_js_filter_value_from_request(tmp_path, snippet, hit):
    assert bool(found(tmp_path, {"server.js": EXPRESS % snippet})) is hit


def test_no_filter_is_still_llm010_not_llm033(tmp_path):
    route = ROUTE.replace("tenant: str, ", "") % "docs = vectorstore.similarity_search(q)"
    files = {"app.py": route, "ingest.py": INGEST}
    assert found(tmp_path, files, "LLM010") and not found(tmp_path, files)


def test_rule_is_preview():
    assert RULES["LLM033"].preview and RULES["LLM033"].preview_reason and RULES["LLM033"].asi == "ASI06"
