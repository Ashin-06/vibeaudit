"""Object-level authorization (AUTH003 by request id, AUTH019 client-supplied role) and RAG isolation (LLM010
engines, LLM031 upload without owner, LLM032 retrieved text in the system prompt): vulnerable, safe and near-miss."""
import pytest

from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan


def found(tmp_path, files, rule):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low"))
    assert res.meta.get("internal_errors", []) == []
    return [f for f in res.findings if f.rule_id == rule]


def test_new_rules_are_preview():
    assert all(RULES[r].preview and RULES[r].preview_reason for r in ("AUTH019", "LLM031", "LLM032"))


EXPRESS = """const express = require('express');
const app = express();
app.get('/api/documents/:id', requireAuth, async (req, res) => {
  %s
  res.json(doc);
});
app.listen(3000);
"""
FLASK = """from flask import Flask, request
app = Flask(__name__)

@app.route("/invoices/<int:invoice_id>")
@login_required
def show(invoice_id):
    %s
    return inv.to_dict()
"""


@pytest.mark.parametrize("files,hit", [
    ({"server.js": EXPRESS % "const doc = await prisma.document.findUnique({ where: { id: req.params.id } });"}, True),
    ({"server.js": EXPRESS % "const doc = await Document.findById(req.params.id);"}, True),
    ({"app.py": FLASK % "inv = db.session.get(Invoice, invoice_id)"}, True),
    ({"app.py": FLASK % "inv = Invoice.query.filter_by(id=invoice_id).first_or_404()"}, True),  # Flask-SQLAlchemy
    ({"app.py": FLASK % "inv = db.session.query(Invoice).filter_by(id=invoice_id).first()"}, True),
    # safe: the caller's id is part of the lookup
    ({"server.js": EXPRESS % "const doc = await prisma.document.findFirst({ where: { id: req.params.id, ownerId: req.user.id } });"}, False),
    ({"app.py": FLASK % "inv = db.session.query(Invoice).filter_by(id=invoice_id, user_id=current_user.id).first()"}, False),
    # near miss: a public model (not a private record) looked up by id
    ({"server.js": EXPRESS % "const doc = await prisma.category.findUnique({ where: { id: req.params.id } });"}, False),
    # near miss: the id is the server's session, and a user profile is public in most apps
    ({"server.js": EXPRESS % "const doc = await Document.findById(req.session.pendingDocId);"}, False),
    ({"server.js": EXPRESS % "const doc = await User.findById(req.params.id);"}, False),
    # near miss: the id does not come from the request
    ({"server.js": EXPRESS % "const doc = await prisma.document.findUnique({ where: { id: settings.homeDoc } });"}, False),
])
def test_object_by_request_id(tmp_path, files, hit):
    got = [f for f in found(tmp_path, files, "AUTH003") if "loads a" in f.message]
    assert bool(got) is hit, got


ROLE = """const express = require('express');
const app = express();
app.delete('/api/users/:id', async (req, res) => {
  %s
  res.sendStatus(204);
});
"""


@pytest.mark.parametrize("snippet,hit", [
    ("if (req.body.role !== 'admin') return res.sendStatus(403);", True),
    ("const role = req.headers['x-user-role']; if (role === 'admin') await purge();", True),
    ("const { name, isAdmin } = req.body; if (!isAdmin) return res.sendStatus(403);", True),
    ("if (req.user.role !== 'admin') return res.sendStatus(403);", False),  # server-side session
    # near miss: the requested role is checked against the caller's own role
    ("if (req.body.role === 'admin' && req.user.role !== 'admin') return res.sendStatus(403);", False),
    ("await User.create({ name: req.body.name, role: req.body.role });", False),  # assignment, not a check
])
def test_client_supplied_role(tmp_path, snippet, hit):
    assert bool(found(tmp_path, {"server.js": ROLE % snippet}, "AUTH019")) is hit


def test_client_supplied_role_python(tmp_path):
    code = ('from flask import Flask, request\napp = Flask(__name__)\n\n@app.post("/admin/purge")\ndef purge():\n'
            '    if request.headers.get("X-Role") != "admin":\n        return "no", 403\n    return "ok"\n')
    assert found(tmp_path, {"app.py": code}, "AUTH019")


RAG_ROUTE = """from fastapi import FastAPI, Depends, UploadFile
app = FastAPI()

@app.post("/ask")
def ask(q: str, user=Depends(get_current_user)):
    %s
    return engine.query(q)
"""


@pytest.mark.parametrize("snippet,hit", [
    ("engine = index.as_query_engine()", True),
    ("engine = index.as_query_engine(filters=MetadataFilters(filters=[ExactMatchFilter(key='user_id', value=user.id)]))", False),
    ("hits = client.query_points(collection_name='docs', query=vec)", True),
    ("hits = client.query_points(collection_name='docs', query=vec, query_filter=owner_filter(user))", False),
])
def test_vector_engines_need_a_tenant_filter(tmp_path, snippet, hit):
    assert bool(found(tmp_path, {"app.py": RAG_ROUTE % snippet}, "LLM010")) is hit


UPLOAD = """from fastapi import FastAPI, Depends, UploadFile
app = FastAPI()

@app.post("/upload")
async def upload(file: UploadFile, user=Depends(get_current_user)):
    docs = splitter.split_text((await file.read()).decode())
    %s
    return {"ok": True}
"""


@pytest.mark.parametrize("snippet,hit", [
    ("vectorstore.add_texts(docs)", True),
    ("vectorstore.add_texts(docs, metadatas=[{'user_id': user.id}] * len(docs))", False),
    ("store.write(docs)", False),  # near miss: not a vector store write
])
def test_upload_ingestion_needs_an_owner(tmp_path, snippet, hit):
    assert bool(found(tmp_path, {"app.py": UPLOAD % snippet}, "LLM031")) is hit


SYSTEM = """from openai import OpenAI
client = OpenAI()

def answer(question):
    docs = retriever.invoke(question)
    context = "\\n".join(d.page_content for d in docs)
    return client.chat.completions.create(model="gpt-4o", max_tokens=500, messages=[
        %s
    ])
"""


@pytest.mark.parametrize("messages,hit", [
    ('{"role": "system", "content": f"Answer from these documents:\\n{context}"},\n        {"role": "user", "content": question},', True),
    ('{"role": "system", "content": "Answer from the documents the user message provides."},\n'
     '        {"role": "user", "content": f"<documents>{context}</documents>\\n{question}"},', False),
])
def test_retrieved_text_in_system_prompt(tmp_path, messages, hit):
    assert bool(found(tmp_path, {"rag.py": SYSTEM % messages}, "LLM032")) is hit


def test_system_prompt_without_retrieval_is_not_rag(tmp_path):
    code = SYSTEM.replace("retriever.invoke(question)", "load(question)") % (
        '{"role": "system", "content": f"Use this context: {context}"},')
    assert not found(tmp_path, {"chat.py": code}, "LLM032")
