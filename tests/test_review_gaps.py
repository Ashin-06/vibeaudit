"""Review-gap rules REL007, REL008, DATA017, API003, CFG021, AUTH020, QA015: a FastAPI agent app that scored 100
before them, each issue fixed one at a time, and safe near-misses."""
from vibeaudit.rules import RULES
from vibeaudit.scanner import Options, scan

NEW = ("REL007", "REL008", "DATA017", "API003", "CFG021", "AUTH020", "QA015")


def found(tmp_path, files, rules=NEW):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="info"))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if f.rule_id in rules)


def test_rules_are_preview():
    for r in NEW:
        assert RULES[r].preview and RULES[r].preview_reason
    assert RULES["API003"].severity == RULES["QA015"].severity == "low"  # findings are reported at info


CHATS = '''from fastapi import APIRouter, Depends
from app.limits import limit_ai_calls
from app.auth import get_current_user
from app.models import Chat
router = APIRouter()


@router.post("/chats/{chat_id}/messages")
def send(chat_id: int, body: dict, user=Depends(get_current_user), _=Depends(limit_ai_calls)):
    return agent.invoke(body)


@router.post("/chats/{chat_id}/regenerate")
def regenerate(chat_id: int, user=Depends(get_current_user)):
    return agent.invoke({})


@router.post("/chats")
def create_chat(user=Depends(get_current_user), _=Depends(limit_ai_calls)):
    return db.add(Chat(user_id=user.id))


@router.post("/chats/import")
def import_chats(user=Depends(get_current_user)):
    return db.add(Chat(user_id=user.id))
'''

LIMITS = '''import time
from collections import defaultdict
calls = defaultdict(list)


def limit_ai_calls(user):
    calls[user.id].append(time.time())
'''


def test_rate_limit_missing_on_siblings(tmp_path):
    assert found(tmp_path, {"app/chats.py": CHATS}, ("REL007",)) == [
        ("app/chats.py", 14, "REL007"), ("app/chats.py", 24, "REL007")]


def test_rate_limit_on_router_or_globally_is_clean(tmp_path):
    router = CHATS.replace("APIRouter()", "APIRouter(dependencies=[Depends(limit_ai_calls)])")
    assert found(tmp_path / "a", {"app/chats.py": router}, ("REL007",)) == []
    glob = {"app/chats.py": CHATS, "app/main.py": "limiter = Limiter(key_func=k, default_limits=['10/minute'])\n"}
    assert found(tmp_path / "b", glob, ("REL007",)) == []


def test_process_local_limiter_multi_worker(tmp_path):
    files = {"app/limits.py": LIMITS, "Dockerfile": 'CMD ["uvicorn", "app.main:app", "--workers", "4"]\n'}
    assert found(tmp_path, files, ("REL008",)) == [("app/limits.py", 3, "REL008")]


def test_process_local_limiter_next_to_redis_limiter(tmp_path):
    files = {"app/limits.py": LIMITS,
             "app/pay_limits.py": 'limiter = Limiter(key_func=k, storage_uri="redis://cache:6379")\n'}
    assert found(tmp_path, files, ("REL008",)) == [("app/limits.py", 3, "REL008")]


def test_process_local_limiter_single_worker_is_clean(tmp_path):
    files = {"app/limits.py": LIMITS, "Dockerfile": 'CMD ["uvicorn", "app.main:app", "--workers", "1"]\n'}
    assert found(tmp_path, files, ("REL008",)) == []


MODELS = '''class Chat(Base):
    __tablename__ = "chats"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    deleted_at = Column(DateTime, nullable=True)
'''

GET_CHAT = '''from fastapi import FastAPI, Depends, HTTPException
app = FastAPI()


@app.get("/chats/{chat_id}")
def get_chat(chat_id: int, user=Depends(get_current_user)):
    chat = db.get(Chat, chat_id)
    if chat is None or chat.user_id != user.id:
        raise HTTPException(404)
    return chat
'''


def test_soft_delete_bypass(tmp_path):
    files = {"app/models.py": MODELS, "app/main.py": GET_CHAT}
    assert found(tmp_path, files, ("DATA017",)) == [("app/main.py", 6, "DATA017")]


def test_soft_delete_checked_or_model_without_flag_is_clean(tmp_path):
    checked = GET_CHAT.replace("chat is None or", "chat is None or chat.deleted_at or")
    assert found(tmp_path / "a", {"app/models.py": MODELS, "app/main.py": checked}, ("DATA017",)) == []
    plain = MODELS.replace("    deleted_at = Column(DateTime, nullable=True)\n", "")
    assert found(tmp_path / "b", {"app/models.py": plain, "app/main.py": GET_CHAT}, ("DATA017",)) == []


def test_duplicate_api_surface(tmp_path):
    a = 'from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.post("/api/cart/items")\ndef add(item: dict):\n    db.add(item)\n'
    b = 'from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.post("/api/v2/cart")\ndef add2(item: dict):\n    db.add(item)\n'
    assert found(tmp_path, {"app/shop.py": a, "app/v2.py": b}, ("API003",)) == [("app/v2.py", 6, "API003")]


def test_one_resource_split_across_files_is_not_duplicate(tmp_path):
    a = 'from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.post("/api/cart/items")\ndef add(item: dict):\n    db.add(item)\n'
    b = 'from fastapi import FastAPI\napp = FastAPI()\n\n\n@app.delete("/api/cart/items/{i}")\ndef rm(i: int):\n    db.delete(i)\n'
    assert found(tmp_path, {"app/a.py": a, "app/b.py": b}, ("API003",)) == []


def test_insecure_cookie(tmp_path):
    files = {".env.production": "COOKIE_SECURE=false\n",
             "app/auth.py": 'def login(resp):\n    resp.set_cookie("session", tok, httponly=True, secure=False)\n',
             "app/settings.py": "class Settings(BaseSettings):\n    cookie_secure: bool = False\n"}
    assert found(tmp_path, files, ("CFG021",)) == [
        (".env.production", 1, "CFG021"), ("app/auth.py", 2, "CFG021"), ("app/settings.py", 2, "CFG021")]


def test_cookie_with_env_switch_or_dev_env_is_clean(tmp_path):
    files = {".env.development": "COOKIE_SECURE=false\n",
             "app/auth.py": 'def login(resp):\n    resp.set_cookie("session", tok, secure=settings.env != "dev")\n'}
    assert found(tmp_path, files, ("CFG021",)) == []


CONFIRM = '''from fastapi import FastAPI, Depends
app = FastAPI()


@app.post("/payments/confirm")
def confirm(body: dict, user=Depends(get_current_user)):
    order = db.get(Order, body["order_id"])
    order.status = "paid"
    db.commit()
'''


def test_payment_marked_paid_on_client_word(tmp_path):
    assert found(tmp_path, {"app/pay.py": CONFIRM}, ("AUTH020",)) == [("app/pay.py", 6, "AUTH020")]


def test_payment_verified_at_provider_is_clean(tmp_path):
    safe = CONFIRM.replace('    order.status', '    client.utility.verify_payment_signature(body)\n    order.status')
    assert found(tmp_path, {"app/pay.py": safe}, ("AUTH020",)) == []


CI = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest --ignore=tests/integration\n"
TESTS = {"tests/test_unit.py": "def test_a():\n    assert 1\n",
         "tests/integration/test_db.py": "def test_db():\n    assert 1\n"}


def test_integration_tests_ignored_by_ci(tmp_path):
    files = {".github/workflows/ci.yml": CI, **TESTS}
    assert found(tmp_path, files, ("QA015",)) == [(".github/workflows/ci.yml", 6, "QA015")]


def test_integration_tests_run_by_ci_is_clean(tmp_path):
    files = {".github/workflows/ci.yml": CI.replace(" --ignore=tests/integration", ""), **TESTS}
    assert found(tmp_path, files, ("QA015",)) == []
