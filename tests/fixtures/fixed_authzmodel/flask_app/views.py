from flask import Flask, abort, g
from flask_login import current_user, login_required

app = Flask(__name__)


@app.route("/documents/<int:doc_id>")
@login_required
def show_document(doc_id):
    return Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()


@app.route("/documents/<int:doc_id>", methods=["DELETE"])
@login_required
def delete_document(doc_id):
    doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()
    db.session.delete(doc)
    db.session.commit()
    return "", 204
