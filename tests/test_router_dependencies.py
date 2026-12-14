"""FastAPI router-level dependencies: `APIRouter(dependencies=...)` and `include_router(r, dependencies=...)` protect
the routes of that router only, not every route in the file or the project."""
from vibeaudit.scanner import Options, scan

AUTH_RULES = ("AUTH001", "AUTH002", "TRUST001")

ITEMS = '''from fastapi import APIRouter, Depends
from app.auth import verify_token
from app.db import db

router = APIRouter(prefix="/items", dependencies=[Depends(verify_token)])
public = APIRouter(prefix="/open")


@router.post("/")
def create_item(item: dict):
    db.items.insert_one(item)
    return item


@public.delete("/{item_id}")
def delete_item(item_id: str):
    db.items.delete_one({"_id": item_id})
    return {"ok": True}
'''

USERS = '''from fastapi import APIRouter
from app.db import db

router = APIRouter(prefix="/users")


@router.delete("/{user_id}")
def delete_user(user_id: str):
    db.users.delete_one({"_id": user_id})
    return {"ok": True}
'''

MAIN = '''from fastapi import FastAPI, Depends
from app.auth import require_principal
from app import items, users

app = FastAPI()
app.include_router(items.router)
app.include_router(items.public)
app.include_router(users.router, dependencies=[Depends(require_principal)])
'''


def flagged(tmp_path, main=MAIN):
    for rel, text in {"app/items.py": ITEMS, "app/users.py": USERS, "app/main.py": main, "app/__init__.py": ""}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", include_preview=True, min_severity="info", cache=False))
    return {(f.file, f.line) for f in res.findings if f.rule_id in AUTH_RULES}


def test_router_dependencies_protect_only_their_router(tmp_path):
    got = flagged(tmp_path)
    assert ("app/items.py", 9) not in got and ("app/items.py", 10) not in got  # APIRouter(dependencies=...)
    assert not any(f == "app/users.py" for f, _ in got)  # include_router(..., dependencies=...)
    assert any(f == "app/items.py" and line >= 15 for f, line in got), got  # the open router in the same file


def test_include_router_without_dependencies_leaves_routes_open(tmp_path):
    got = flagged(tmp_path, MAIN.replace(", dependencies=[Depends(require_principal)]", ""))
    assert any(f == "app/users.py" for f, _ in got), got
