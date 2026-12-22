"""Turn findings into permanent security regression tests (`vibeaudit regress`, MCP `regression_test`).

Each covered finding becomes one framework-native test that sends the attack request and asserts it is refused:
pytest with the framework's test client for Flask, FastAPI and Django, and `node:test` + fetch against the running
app for Express and Next.js. App-specific setup that cannot be read from the code (logging in, ids of another
user's records, Django settings) is a clearly marked TODO with a default that still runs.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .exploit import PARAM_SEG, SQL_ERRORS, _route_for
from .model import Finding, Route
from .store import read_bounded_bytes

COVERED = ("AUTH001", "AUTH002", "AUTH003", "BE001", "BE002", "BE005", "BE006", "FE001")
SQL_PAYLOAD = "vibeaudit'\")"
CMD_MARKER = "vibeauditcmdcanary"
CMD_PAYLOAD = "x; echo vibeaudit''cmd''canary"  # the shell joins the quotes; a mere echo of the input does not
# boolean pair: with a fixed query both are just odd search text and get the same answer; spliced into SQL, one is
# always true and the other always false, so the answers differ
SQL_TRUE = "vibeaudit' OR 1=1 -- "
SQL_FALSE = "vibeaudit' AND 1=2 -- "
TRAVERSAL = "TRAVERSAL"  # filled at run time: a path climbing to a canary file the test creates (any OS)
SSRF_URL = "SSRF"  # filled at run time: the URL of a canary server the test starts
XSS = "<script>vibeaudit_xss()</script>"
PY_FILE = "test_vibeaudit_regress.py"
JS_FILE = "vibeaudit_regress.test.mjs"
_INPUT_NAME = re.compile(
    r"""(?:args|form|values|query_params|GET|POST|query|body|params|searchParams)\s*(?:\.\s*get\s*\(\s*|\[\s*)['"](\w{1,40})['"]"""
    r"""|\breq(?:uest)?\s*\.\s*(?:query|body)\s*\.\s*(\w{1,40})""")
_SKIP_DIRS = {"node_modules", "venv", ".venv", "env", "site-packages", "__pycache__", "dist", "build"}


def _inputs(route: Route) -> List[str]:
    names = [a or b for a, b in _INPUT_NAME.findall(route.body)]
    m = re.search(r"def\s+\w+\s*\(([^)]*)\)", route.body) if route.lang == "py" else None
    if m and not names:  # FastAPI: plain handler arguments that are not path parameters are query parameters
        names = [a.group(1) for a in re.finditer(r"(?:^|,)\s*(\w+)\s*(?::\s*(?:str|int|float|Optional\[str\])\b[^,=]*)?(?:=\s*[^,]*)?(?=,|$)",
                                                  m.group(1)) if a.group(1) not in route.params and "Depends" not in a.group(0)
                 and a.group(1) not in ("self", "request", "db", "session")]
    return list(dict.fromkeys(n for n in names if n)) or ["q"]


def spec(finding: Finding, routes: List[Route]) -> Optional[dict]:
    """The attack request and the check that proves it is refused, or None when no meaningful test exists."""
    rid = finding.rule_id.upper()
    route = _route_for(finding, routes)
    if rid not in COVERED or route is None or not route.path:
        return None
    method = next((m.upper() for m in route.methods if m.upper() not in ("ALL", "*", "USE")), "GET")
    payload = {"BE001": SQL_PAYLOAD, "BE002": CMD_PAYLOAD, "BE005": SSRF_URL, "BE006": TRAVERSAL, "FE001": XSS}.get(rid)
    check = {"AUTH001": "refused", "AUTH002": "forbidden", "AUTH003": "no_access", "BE001": "sql_inert",
             "BE002": "no_marker", "BE005": "no_canary_hit", "BE006": "no_canary_file", "FE001": "no_marker"}[rid]
    marker = {"BE002": CMD_MARKER, "FE001": XSS}.get(rid, "")
    seg = "OTHER_USER_RECORD_ID" if rid == "AUTH003" else ("1" if payload is None else "PAYLOAD")
    path = PARAM_SEG.sub("\0" + seg + "\0", route.path)  # placeholders, filled in by each renderer
    query: Dict[str, str] = {}
    body: Optional[Dict[str, str]] = None
    if payload is not None:
        names = _inputs(route)
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            body = {n: payload for n in names}
        elif "\0PAYLOAD\0" not in path:
            query = {n: payload for n in names}
    elif method in ("POST", "PUT", "PATCH"):
        body = {}
    return {"rule": rid, "fingerprint": finding.fingerprint, "file": finding.file, "line": finding.line,
            "title": finding.title, "method": method, "path": path, "query": query, "body": body,
            "payload": payload or "", "check": check, "marker": marker, "framework": route.framework,
            "lang": route.lang, "login": "non_admin" if rid == "AUTH002" else ("user_a" if rid == "AUTH003" else "")}


def _name(s: dict) -> str:
    base = re.sub(r"\W+", "_", f"{s['rule']}_{Path(s['file']).stem}_{s['line']}").strip("_").lower()
    return f"test_{base}_{s['fingerprint'][:8]}"


# ---------------------------------------------------------------- Python (pytest + test client)
def _py_kind(root: Path, s: dict) -> str:
    text = _read(root / s["file"])
    if s["framework"] == "drf" or re.search(r"^\s*(?:from|import)\s+(?:django|rest_framework)\b", text, re.M):
        return "django"
    if re.search(r"^\s*(?:from|import)\s+fastapi\b", text, re.M):
        return "fastapi"
    return "flask"


def _read(p: Path) -> str:
    try:
        return read_bounded_bytes(p, 2 * 1024 * 1024).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _py_files(root: Path, first: str) -> List[Path]:
    out = [root / first]
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        out += [Path(dirpath) / f for f in files if f.endswith(".py")]
    return out


def _module(root: Path, p: Path) -> str:
    rel = p.relative_to(root).with_suffix("").as_posix()
    return rel[:-len("/__init__")].replace("/", ".") if rel.endswith("/__init__") else rel.replace("/", ".")


def _nearest(root: Path, near: str, found: List[Tuple[Path, str]]) -> Tuple[str, str]:
    """The candidate closest to the finding's file (most shared directories). Two equally close: ("", "") so the test
    says INCOMPLETE instead of silently testing another app of a monorepo."""
    if not found:
        return "", ""
    parts = Path(near).parts[:-1]

    def shared(p: Path) -> int:
        q = p.relative_to(root).parts[:-1]
        n = 0
        while n < min(len(q), len(parts)) and q[n] == parts[n]:
            n += 1
        return n
    best = max(shared(p) for p, _ in found)
    top = list(dict.fromkeys((p, a) for p, a in found if shared(p) == best))
    if len(top) > 1:
        return "", ""
    return _module(root, top[0][0]), top[0][1]


def _py_app(root: Path, s: dict, kind: str) -> Tuple[str, str]:
    """(module, attribute) of the app object serving the finding; ("", "") when it cannot be told."""
    if kind == "django":
        return _nearest(root, s["file"], [(p, "") for p in _py_files(root, s["file"])[1:] if p.name == "settings.py"])
    pat = re.compile(r"^(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:\w+\.)?(?:Flask|FastAPI)\s*\(", re.M)
    if kind == "flask":
        pat = re.compile(r"^(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:\w+\.)?Flask\s*\(|^def\s+(create_app)\s*\(", re.M)
    first = root / s["file"]
    m = pat.search(_read(first))
    if m:  # the app is defined where the route is
        return _module(root, first), next(g for g in m.groups() if g)
    found = []
    for p in _py_files(root, s["file"])[1:]:
        m = pat.search(_read(p))
        if m:
            found.append((p, next(g for g in m.groups() if g)))
    return _nearest(root, s["file"], found)


PY_HEADER = '''"""Security regression tests generated by `vibeaudit regress` from findings of a scan.

Each test sends the attack request for one finding and checks the security property itself, so a fixed
vulnerability cannot silently return. A test whose setup is missing does not pass: it is skipped as INCOMPLETE and
says what to fill in (lines marked TODO). Run each test once against the vulnerable code (it must fail) and once
against the fix (it must pass) before relying on it.
"""
import importlib
import json
import re
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = (Path(__file__).resolve().parent / {root!r}).resolve()
SQL_ERRORS = re.compile({sql!r})
# TODO: the id of a record owned by a different user than the one login_as() signs in (create it in setup).
OTHER_USER_RECORD_ID = None
_APPS = {{}}


def login_as(client, kind, role):
    """TODO: sign `client` in as role "user_a" (an ordinary user) or "non_admin", then delete the skip below. Until
    then the authorization tests are INCOMPLETE: an anonymous request is refused whether or not the hole is fixed."""
    pytest.skip("INCOMPLETE: implement login_as() so the request is made by a signed-in user")


def _other_record():
    if OTHER_USER_RECORD_ID is None:
        pytest.skip("INCOMPLETE: set OTHER_USER_RECORD_ID to a record another user owns")
    return OTHER_USER_RECORD_ID


class _Canary:
    """A local HTTP server that records every request: an SSRF payload points at it, and any hit is the proof."""

    def __init__(self):
        hits = self.hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
            do_POST = do_HEAD = do_GET  # noqa: N815

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{{self.server.server_address[1]}}/vibeaudit-ssrf"


def _secret_file():
    """A file with a unique token outside the app, and a relative path that climbs to it from anywhere on its drive."""
    token = "vibeaudit-canary-" + uuid.uuid4().hex
    path = Path(tempfile.mkdtemp()) / "secret.txt"
    path.write_text(token, encoding="utf-8")
    return token, "../" * 24 + path.relative_to(path.anchor).as_posix()


def _same(a, b):
    norm = lambda r: (r.status_code, re.sub(r"[0-9]+", "0", _text(r)))  # noqa: E731
    return norm(a) == norm(b)


def _client(kind, module, attr):
    if not module:
        pytest.skip("TODO: set the app module for this test (vibeaudit could not find the app object)")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if kind == "django":
        import os
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", module)
        import django
        django.setup()
        from django.test import Client
        return Client()  # needs a test database: run under pytest-django (TODO: mark with @pytest.mark.django_db)
    if (module, attr) not in _APPS:
        app = getattr(importlib.import_module(module), attr)
        _APPS[(module, attr)] = app() if attr == "create_app" else app
    app = _APPS[(module, attr)]
    if kind == "fastapi":
        from fastapi.testclient import TestClient
        return TestClient(app, raise_server_exceptions=False, follow_redirects=False)
    return app.test_client()


def _send(kind, client, method, path, body=None):
    if kind == "fastapi":
        return client.request(method, path, json=body)
    if kind == "django":
        return client.generic(method, path, json.dumps(body) if body is not None else "", content_type="application/json")
    return client.open(path, method=method, json=body)


def _text(r):
    if hasattr(r, "get_data"):
        return r.get_data(as_text=True)
    return r.text if hasattr(r, "text") else r.content.decode("utf-8", "replace")


def _refused(r):
    loc = (r.headers.get("Location") or "").lower()
    return r.status_code in (401, 403) or (r.status_code in (301, 302, 303, 307, 308) and "login" in loc)
'''

PY_CHECK = {
    "refused": "assert _refused(r), f\"expected 401/403 or a login redirect, got {r.status_code}\"",
    "forbidden": "assert r.status_code != 401, \"got 401: login_as() did not sign in, so the role check was not tested\"\n"
                 "    assert r.status_code in (403, 404), f\"a signed-in non-admin was let in: {r.status_code}\"",
    "no_access": "assert r.status_code != 401, \"got 401: login_as() did not sign in, so ownership was not tested\"\n"
                 "    assert r.status_code in (403, 404), f\"another user's record was served: {r.status_code}\"",
    "sql_inert": "assert r.status_code < 500 and not SQL_ERRORS.search(_text(r)), \"SQL error: input reached the query\"\n"
                 "    assert _same(r_true, r_false), \"OR 1=1 and AND 1=2 got different answers: input changes the query\"",
    "no_canary_hit": "assert not canary.hits, f\"the app fetched a URL the request chose: {canary.hits}\"",
    "no_canary_file": "assert token not in _text(r), \"a file outside the app was served\"",
    "no_marker": "assert {marker!r} not in _text(r), \"attack payload took effect\"",
}


_PY_SEG = {"OTHER_USER_RECORD_ID": "{OTHER}", "PAYLOAD": '{quote(PAYLOAD, safe="")}'}


def _py_path(s: dict) -> str:
    def lit(t: str) -> str:
        return t.replace("{", "{{").replace("}", "}}").replace("\\", "/").replace("'", "%27")

    parts = s["path"].split("\0")
    if len(parts) == 1 and not s["query"]:
        return repr(s["path"])
    path = "".join(lit(p) if i % 2 == 0 else _PY_SEG.get(p, lit(p)) for i, p in enumerate(parts))
    return "f'" + path + ("?{urlencode(QUERY)}" if s["query"] else "") + "'"


def python_test(root: Path, s: dict) -> str:
    kind = _py_kind(root, s)
    module, attr = _py_app(root, s, kind)
    todo = "" if module else "  # TODO: app module and object (not found)"
    lines = [f"def {_name(s)}():",
             f'    """vibeaudit {s["rule"]} {s["title"]} at {s["file"]}:{s["line"]} (fingerprint {s["fingerprint"]})."""',
             f"    client = _client({kind!r}, {module!r}, {attr!r}){todo}"]
    if s["login"]:
        lines.append(f"    login_as(client, {kind!r}, {s['login']!r})")
    if s["rule"] == "AUTH003":
        lines.append("    OTHER = _other_record()")
    body = "" if s["body"] is None else (", body={" + ", ".join(f"{k!r}: PAYLOAD" for k in s["body"]) + "}")

    def send(payload: str, var: str = "r") -> None:
        lines.append(f"    PAYLOAD = {payload}")
        if s["query"]:
            lines.append(f"    QUERY = {{k: PAYLOAD for k in {list(s['query'])!r}}}")
        lines.append(f"    {var} = _send({kind!r}, client, {s['method']!r}, {_py_path(s)}{body})")
    if s["check"] == "no_canary_hit":
        lines.append("    canary = _Canary()")
        send("canary.url")
        lines.append("    canary.server.shutdown()")
    elif s["check"] == "no_canary_file":
        lines.append("    token, traversal = _secret_file()")
        send("traversal")
    elif s["check"] == "sql_inert":
        send(repr(s["payload"]))
        send(repr(SQL_TRUE), "r_true")
        send(repr(SQL_FALSE), "r_false")
    elif s["payload"]:
        send(repr(s["payload"]))
    else:
        lines.append(f"    r = _send({kind!r}, client, {s['method']!r}, {_py_path(s)}{body})")
    lines.append("    " + PY_CHECK[s["check"]].replace("{marker!r}", repr(s["marker"])))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- JavaScript (node:test + fetch)
JS_HEADER = '''// Security regression tests generated by `vibeaudit regress` from findings of a scan.
// Each test sends the attack request for one finding to the running app and checks the security property itself.
// Start the app on this machine, then: VIBEAUDIT_BASE_URL=http://127.0.0.1:3000 node --test
// A test whose setup is missing is skipped as INCOMPLETE (lines marked TODO); it never passes untested. Run each
// test against the vulnerable code (it must fail) and against the fix (it must pass) before relying on it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, parse } from "node:path";
import { randomUUID } from "node:crypto";

const BASE = process.env.VIBEAUDIT_BASE_URL || "http://127.0.0.1:3000";
const SQL_ERRORS = new RegExp(%s, "i");
// TODO: the id of a record owned by a different user than the one loginAs() signs in.
const OTHER_USER_RECORD_ID = null;

// TODO: return headers (cookie or Authorization) of a session for role "user_a" (an ordinary user) or "non_admin".
// Until then authorization tests are INCOMPLETE: an anonymous request is refused whether or not the hole is fixed.
async function loginAs(role) {
  return null;
}

async function canary() {
  const hits = [];
  const server = createServer((req, res) => { hits.push(req.url); res.end(); });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  return { hits, server, url: `http://127.0.0.1:${server.address().port}/vibeaudit-ssrf` };
}

function secretFile() {
  const token = `vibeaudit-canary-${randomUUID()}`;
  const file = join(mkdtempSync(join(tmpdir(), "vibeaudit-")), "secret.txt");
  writeFileSync(file, token);
  return { token, traversal: "../".repeat(24) + file.slice(parse(file).root.length).split(String.fromCharCode(92)).join("/") };
}

const norm = r => `${r.status} ${r.text.replace(/[0-9]+/g, "0")}`;

async function send(method, path, body, headers = {}) {
  const init = { method, headers: { ...headers }, redirect: "manual" };
  if (body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const r = await fetch(BASE + path, init);
  return { status: r.status, location: r.headers.get("location") || "", text: await r.text() };
}
'''

JS_CHECK = {
    "refused": "assert.ok([401, 403].includes(r.status) || (r.status >= 300 && r.status < 400 && /login/i.test(r.location)), "
               "`expected 401/403 or a login redirect, got ${r.status}`);",
    "forbidden": "assert.notEqual(r.status, 401, \"got 401: loginAs() did not sign in, so the role check was not tested\");\n"
                 "  assert.ok([403, 404].includes(r.status), `a signed-in non-admin was let in: ${r.status}`);",
    "no_access": "assert.notEqual(r.status, 401, \"got 401: loginAs() did not sign in, so ownership was not tested\");\n"
                 "  assert.ok([403, 404].includes(r.status), `another user's record was served: ${r.status}`);",
    "sql_inert": "assert.ok(r.status < 500 && !SQL_ERRORS.test(r.text), \"SQL error: input reached the query\");\n"
                 "  assert.equal(norm(rTrue), norm(rFalse), \"OR 1=1 and AND 1=2 got different answers: input changes the query\");",
    "no_canary_hit": "assert.deepEqual(c.hits, [], \"the app fetched a URL the request chose\");",
    "no_canary_file": "assert.ok(!r.text.includes(f.token), \"a file outside the app was served\");",
    "no_marker": "assert.ok(!r.text.includes({marker}), \"attack payload took effect\");",
}


def _js_path(s: dict) -> str:
    parts = s["path"].split("\0")
    out = []
    for i, p in enumerate(parts):
        if i % 2 == 0:
            out.append(p.replace("\\", "\\\\").replace("`", "\\`").replace("${", "\\${"))
        else:
            out.append("${OTHER_USER_RECORD_ID}" if p == "OTHER_USER_RECORD_ID" else
                       "${encodeURIComponent(PAYLOAD)}" if p == "PAYLOAD" else p)
    q = ("?${new URLSearchParams(Object.fromEntries(" + json.dumps(list(s["query"])) + ".map(k => [k, PAYLOAD])))}"
         if s["query"] else "")
    return "`" + "".join(out) + q + "`"


def js_test(s: dict) -> str:
    title = f"vibeaudit {s['rule']} {s['title']} at {s['file']}:{s['line']} (fingerprint {s['fingerprint']})"
    lines = [f"test({json.dumps(title)}, async (t) => {{"]
    headers = "{}"
    if s["login"]:
        lines.append(f"  const headers = await loginAs({json.dumps(s['login'])});")
        lines.append("  if (!headers) return t.skip(\"INCOMPLETE: implement loginAs() so the request is made by a signed-in user\");")
        headers = "headers"
    if s["rule"] == "AUTH003":
        lines.append("  if (OTHER_USER_RECORD_ID === null) return t.skip(\"INCOMPLETE: set OTHER_USER_RECORD_ID\");")
    body = "undefined" if s["body"] is None else "{" + ", ".join(f"{json.dumps(k)}: PAYLOAD" for k in s["body"]) + "}"

    def send(payload: str, var: str = "r") -> None:
        lines.append(f"  const {var} = await (async (PAYLOAD) => send({json.dumps(s['method'])}, {_js_path(s)}, "
                     f"{body}, {headers}))({payload});")
    if s["check"] == "no_canary_hit":
        lines.append("  const c = await canary();")
        send("c.url")
        lines.append("  c.server.close();")
    elif s["check"] == "no_canary_file":
        lines.append("  const f = secretFile();")
        send("f.traversal")
    elif s["check"] == "sql_inert":
        send(json.dumps(s["payload"]))
        send(json.dumps(SQL_TRUE), "rTrue")
        send(json.dumps(SQL_FALSE), "rFalse")
    elif s["payload"]:
        send(json.dumps(s["payload"]))
    else:
        lines.append(f"  const r = await send({json.dumps(s['method'])}, {_js_path(s)}, {body}, {headers});")
    lines.append("  " + JS_CHECK[s["check"]].replace("{marker}", json.dumps(s["marker"])))
    lines.append("});")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- entry points
def build(root: str, findings: List[Finding], routes: List[Route], out_dir: Optional[str] = None) -> Dict[str, str]:
    """{file name: test source} for every covered finding; `out_dir` is where the files will live (default ROOT/tests)."""
    rootp = Path(root).resolve()
    where = Path(out_dir).resolve() if out_dir else rootp / "tests"
    specs = [s for s in (spec(f, routes) for f in findings) if s]
    py = [s for s in specs if s["lang"] == "py"]
    js = [s for s in specs if s["lang"] == "js"]
    files: Dict[str, str] = {}
    if py:
        rel = os.path.relpath(rootp, where).replace(os.sep, "/")
        head = PY_HEADER.format(root=rel, sql=SQL_ERRORS.pattern)
        if any(s["query"] for s in py):
            head = head.replace("import pytest\n", "import pytest\nfrom urllib.parse import urlencode\n")
        if any(s["payload"] and "\0PAYLOAD\0" in s["path"] for s in py):
            head = head.replace("import pytest\n", "import pytest\nfrom urllib.parse import quote\n")
        files[PY_FILE] = "\n\n".join([head] + [python_test(rootp, s) for s in py])
    if js:
        files[JS_FILE] = "\n".join([JS_HEADER % json.dumps(SQL_ERRORS.pattern.replace("(?i)", ""))] + [js_test(s) for s in js])
    return {k: v.encode("ascii", "replace").decode("ascii") for k, v in files.items()}
