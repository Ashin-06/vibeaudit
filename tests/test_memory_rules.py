"""Persistent agent memory rules LLM034-LLM036: vulnerable, safe and near-miss cases, and a two-user cross-session app."""
import pytest

from vibeaudit.rules import AGENTIC, RULES
from vibeaudit.scanner import Options, scan

NEW = ("LLM034", "LLM035", "LLM036")


def found(tmp_path, files, rules=NEW):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low"))
    assert res.meta.get("internal_errors", []) == []
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if f.rule_id in rules)


def test_rules_are_preview_tagged_and_mapped():
    for r in NEW:
        assert RULES[r].preview and RULES[r].preview_reason and RULES[r].cwe and RULES[r].owasp
        assert AGENTIC[r] == "ASI06" == RULES[r].asi


# Two users, one LangGraph store: user A's /remember writes into the namespace user B's /recall reads.
TWO_USER = '''from fastapi import FastAPI, Depends
from langgraph.store.memory import InMemoryStore
app = FastAPI()
store = InMemoryStore()


@app.post("/remember")
def remember(note: str, user=Depends(get_current_user)):
    store.put(("memories",), "latest", {"text": note})
    return {"ok": True}


@app.get("/recall")
def recall(user=Depends(get_current_user)):
    return store.search(("memories",))
'''


def test_two_user_cross_session_shared_namespace(tmp_path):
    assert found(tmp_path, {"app.py": TWO_USER}) == [("app.py", 9, "LLM034"), ("app.py", 15, "LLM034")]


def test_two_user_cross_session_scoped_is_clean(tmp_path):
    safe = TWO_USER.replace('("memories",)', '("memories", user.id)')
    assert found(tmp_path, {"app.py": safe}) == []


MEM0 = '''from flask import Flask, request
from flask_login import login_required, current_user
from mem0 import Memory
app = Flask(__name__)
memory = Memory()


@app.post("/chat")
@login_required
def chat():
    %s
    return "ok"
'''


@pytest.mark.parametrize("line,hit", [
    ('hits = memory.search(request.json["q"])', "LLM034"),                                         # no user_id at all
    ('hits = memory.search(request.json["q"], user_id="default")', "LLM034"),                      # fixed id
    ('memory.add(request.json["msg"], user_id=request.json["uid"])', "LLM034"),                     # write, id from body
    ('hits = memory.search("q", user_id=request.args["uid"])', "LLM036"),                           # read, id from query
    ('hits = memory.search(request.json["q"], user_id=current_user.id)', None),                    # bound to the session
    ('hits = memory.search(request.json["q"], filters={"user_id": current_user.id})', None),       # filter form
])
def test_mem0_keys(tmp_path, line, hit):
    got = found(tmp_path, {"app.py": MEM0 % line})
    assert [r for _, _, r in got] == ([hit] if hit else [])


def test_llm036_helper_name_is_not_trusted(tmp_path):
    files = {"app.py": MEM0 % 'hits = memory.search("q", user_id=user_scope(request))',
             "scope.py": "def user_scope(req):\n    return req.args.get('account')\n"}
    assert [r for _, _, r in found(tmp_path, files)] == ["LLM036"]
    files["scope.py"] = "from flask_login import current_user\n\ndef user_scope(req):\n    return current_user.id\n"
    assert found(tmp_path, files) == []


def test_llm036_history_session_from_request(tmp_path):
    src = '''from fastapi import FastAPI, Depends
from langchain_community.chat_message_histories import RedisChatMessageHistory
app = FastAPI()


@app.get("/history")
def history(session_id: str, user=Depends(get_current_user)):
    h = RedisChatMessageHistory(session_id=session_id, url=REDIS)
    return h.messages
'''
    assert found(tmp_path, {"app.py": src}) == [("app.py", 8, "LLM036")]
    bound = src.replace("session_id=session_id", 'session_id=f"{user.id}:{session_id}"')
    assert found(tmp_path, {"app.py": bound}) == []


def test_near_miss_single_user_script_and_unknown_namespace(tmp_path):
    # no routes and no langgraph.json: a local single-user script may keep one memory
    script = "from langgraph.store.memory import InMemoryStore\nstore = InMemoryStore()\nstore.put(('memories',), 'k', {})\n"
    assert found(tmp_path / "s", {"cli.py": script}) == []
    # a LangGraph node with a namespace from config: not judged (the key's origin is unknown)
    node = ("from langgraph.store.base import BaseStore\n\n"
            "def node(state, config, *, store: BaseStore):\n"
            "    uid = config['configurable']['user_id']\n"
            "    return store.search(('memories', uid))\n")
    assert found(tmp_path / "a", {"graph.py": node, "langgraph.json": "{}"}) == []
    shared = node.replace("('memories', uid)", "('memories',)")
    assert found(tmp_path / "b", {"graph.py": shared, "langgraph.json": "{}"}) == [("graph.py", 5, "LLM034")]


AGENT = '''import requests
from langgraph.store.base import BaseStore


def research(state, *, store: BaseStore):
    page = requests.get(state["url"]).text
    summary = llm.invoke(page).content
    %s
'''


PUT = 'store.put(("notes", state["uid"]), "last", {"text": %s})'


@pytest.mark.parametrize("line,hit", [
    (PUT % "summary", True),                                                     # model output steered by the page
    (PUT % "page", True),                                                        # raw fetched page
    (PUT % 'summary, "source": state["url"]', True),                             # a bare source field is metadata
    (PUT % 'summary, "provenance": "web"', True),                                # dummy provenance
    (PUT % 'summary, "trusted": True', True),                                    # a trust claim, not a marker
    (PUT % 'summary, "trust": "untrusted"', False),                              # marked untrusted for recall
    (PUT % 'summary, "verified": verify_signature(summary)', False),             # trust from a verification call
    ("approve(order)\n    " + PUT % "summary", True),                                # unrelated approval call
    ("if approve(page):\n        " + PUT % "summary", True),                      # approval of a different value
    ("if approve(summary):\n        " + PUT % "summary", False),                  # review of the stored value
    ("approve(summary)\n    summary = summary + page\n    " + PUT % "summary", True),  # reassigned after the review
    ("clean = sanitize(summary)\n    " + PUT % "clean", False),                   # a sanitiser's result
    (PUT % 'state["topic"]', False),                                             # not the fetched content
])
def test_llm035_untrusted_write(tmp_path, line, hit):
    got = found(tmp_path, {"agent.py": AGENT % line}, ("LLM035",))
    assert bool(got) is hit


def test_llm035_model_output_alone_is_not_flagged(tmp_path):
    src = ("from mem0 import Memory\nmemory = Memory()\n\n"
           "def turn(msg, uid):\n    answer = llm.invoke(msg).content\n"
           "    memory.add([{'role': 'assistant', 'content': answer}], user_id=uid)\n")
    assert found(tmp_path, {"bot.py": src}, ("LLM035",)) == []


CHAIN = """import requests
from langgraph.store.base import BaseStore


def wrap(x):
    return {"body": x}


def constant(x):
    return "fixed"


class Agent:
    def run(self, state, *, store: BaseStore):
        raw = requests.get(state["url"]).text
        parts = []
        parts.append(raw)
        doc = {}
        doc["parts"] = parts
        self.note = wrap(doc)
        record = %s
        store.put(("notes", state["uid"]), "k", record)
"""


def test_llm035_five_step_chain_through_list_dict_attribute_and_helper(tmp_path):
    # raw -> parts.append -> doc["parts"] -> wrap() (returns its argument) -> self.note -> record
    assert found(tmp_path / "a", {"agent.py": CHAIN % "{'v': self.note}"}, ("LLM035",)) != []
    # a helper whose return value ignores its argument breaks the chain
    assert found(tmp_path / "b", {"agent.py": CHAIN % "constant(self.note)"}, ("LLM035",)) == []


def test_llm035_helper_that_fetches_is_a_source(tmp_path):
    src = """import requests
from mem0 import Memory
memory = Memory()


def load(u):
    return requests.get(u).text


def turn(u, uid):
    text = load(u)
    memory.add(text, user_id=uid)
"""
    assert found(tmp_path, {"bot.py": src}, ("LLM035",)) != []
