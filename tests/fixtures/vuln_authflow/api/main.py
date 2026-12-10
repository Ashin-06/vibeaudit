from fastapi import Depends, FastAPI

from .deps import get_current_user, get_db, get_workspace
from .models import Document, Note

app = FastAPI()


@app.get("/notes")
def list_notes(user=Depends(get_current_user), db=Depends(get_db)):
    return db.query(Note).filter(Note.user_id == user.id).all()


@app.get("/notes/{note_id}")
def read_note(note_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    return db.query(Note).filter(Note.id == note_id).first()  # expect: AUTH027


@app.delete("/notes/{note_id}")
def delete_note(note_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    remove_note(db, note_id)
    return {"ok": True}


def remove_note(db, note_id):
    db.query(Note).filter(Note.id == note_id).delete()  # expect: AUTH027


@app.get("/w/{slug}/documents/{doc_id}")
def read_document(slug: str, doc_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    workspace = get_workspace(db, slug, user)
    return load_document(workspace, doc_id, db)


def load_document(workspace, doc_id, db):
    return db.query(Document).filter(Document.id == doc_id).first()  # expect: AUTH028
