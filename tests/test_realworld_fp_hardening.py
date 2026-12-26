"""Paired false-positive fix and true-positive preservation tests from real-world GitHub repository scans."""
from __future__ import annotations

from vibeaudit import aiscan, heuristics, jsscan, mcpscan, projectscan, pyscan, qualityscan, slopscan, uiscan
from vibeaudit.files import Project


def _scan_js(tmp_path, files: dict[str, str]) -> list[tuple[str, int, str]]:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    proj = Project(tmp_path)
    out: list[tuple[str, int, str]] = []
    jsscan.JsScanner(proj, lambda f, *_a, **_kw: out.append((f.file, f.line, f.rule_id))).run()
    return out


def test_llm012_skips_docstrings_but_flags_hardcoded_models(tmp_path):
    (tmp_path / "types.py").write_text(
        'class ModelHint:\n'
        '    """Example: `claude-3-5-sonnet-20241022` or `gemini-1.5-flash`."""\n'
        '    name: str | None = None\n'
        '    """Attribute doc: `claude-3-haiku-20240307`."""\n',
        encoding="utf-8",
    )
    hits_doc: list[str] = []
    aiscan.AiScanner(Project(tmp_path), lambda f, *_a, **_kw: hits_doc.append(f.rule_id), []).run()
    assert "LLM012" not in hits_doc

    (tmp_path / "client.py").write_text(
        'MODEL = "claude-3-5-sonnet-20241022"\n',
        encoding="utf-8",
    )
    hits_real: list[str] = []
    aiscan.AiScanner(Project(tmp_path), lambda f, *_a, **_kw: hits_real.append(f.rule_id), []).run()
    assert "LLM012" in hits_real


def test_fe004_skips_websocket_channels_but_flags_window_postmessage(tmp_path_factory):
    ws = _scan_js(tmp_path_factory.mktemp("fe004_ws"), {
        "adapters/ant/websocket.ts": (
            "socket.addEventListener('message', (evt) => {\n"
            "  events.onMessage?.(evt.data);\n"
            "});\n"
            "server.addEventListener('message', (evt) => {\n"
            "  handle(evt.data);\n"
            "});\n"
        )
    })
    assert not any(r == "FE004" for _, _, r in ws)

    win = _scan_js(tmp_path_factory.mktemp("fe004_win"), {
        "src/iframe.ts": (
            "window.addEventListener('message', (evt) => {\n"
            "  eval(evt.data);\n"
            "});\n"
        )
    })
    assert any(r == "FE004" for _, _, r in win)


def test_be015_skips_anonymous_fallback_but_flags_token_generation(tmp_path_factory):
    fp_case = _scan_js(tmp_path_factory.mktemp("be015_fp"), {
        "src/client.ts": (
            "export function deriveId(transport: any): string {\n"
            "  return transport.sessionId ?? `anonymous:${Date.now()}-${Math.random().toString(36).slice(2)}`;\n"
            "}\n"
        )
    })
    assert not any(r == "BE015" for _, _, r in fp_case)

    tp_case = _scan_js(tmp_path_factory.mktemp("be015_tp"), {
        "src/auth.ts": (
            "export function makeToken(): string {\n"
            "  const token = Math.random().toString(36).slice(2);\n"
            "  return token;\n"
            "}\n"
        )
    })
    assert any(r == "BE015" for _, _, r in tp_case)


def test_cfg005_skips_comments_and_fetch_but_flags_checkout(tmp_path_factory):
    fp_dir = tmp_path_factory.mktemp("cfg005_fp")
    wf = fp_dir / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        "on: pull_request_target\n"
        "jobs:\n"
        "  diff:\n"
        "    steps:\n"
        "      # reachable here through refs/pull/<n>/head\n"
        "      - run: git fetch origin \"+refs/pull/1/head:refs/remotes/pr/head\"\n",
        encoding="utf-8",
    )
    fp_hits: list[str] = []
    projectscan.ProjectScanner(Project(fp_dir), lambda f, *_a, **_kw: fp_hits.append(f.rule_id), []).run()
    assert "CFG005" not in fp_hits

    tp_dir = tmp_path_factory.mktemp("cfg005_tp")
    wf2 = tp_dir / ".github" / "workflows" / "ci.yml"
    wf2.parent.mkdir(parents=True)
    wf2.write_text(
        "on: pull_request_target\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n",
        encoding="utf-8",
    )
    tp_hits: list[str] = []
    projectscan.ProjectScanner(Project(tp_dir), lambda f, *_a, **_kw: tp_hits.append(f.rule_id), []).run()
    assert "CFG005" in tp_hits


def test_be023_exact_fixed_repeat_is_not_redos():
    assert heuristics.has_nested_quantifier(r"^(?:[\d+/A-Za-z]{4})*(?:[\d+/A-Za-z]{2}==|[\d+/A-Za-z]{3}=)?$") is False
    assert heuristics.has_nested_quantifier(r"(a+)+$") is True
    assert heuristics.has_nested_quantifier(r"(\w+)*") is True
    assert heuristics.has_nested_quantifier(r"(a+){4}") is True
    assert heuristics.has_nested_quantifier(r"(a{2,4})*") is True


def test_example_suffix_and_docs_src_context_and_qa011(tmp_path):
    for rel, text in (
        ("packages/server/src/mcp.examples.ts", "export const ex = 1;\n"),
        ("docs_src/tut1.py", "def helper(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    d = c + 4\n    e = d + 5\n    return e\n"),
        ("docs_src/tut2.py", "def helper(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    d = c + 4\n    e = d + 5\n    return e\n"),
        ("app/a.py", "def dup(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    d = c + 4\n    e = d + 5\n    return e\n"),
        ("app/b.py", "def dup(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    d = c + 4\n    e = d + 5\n    return e\n"),
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    proj = Project(tmp_path)
    by_rel = {f.rel: f for f in proj.files}
    assert by_rel["packages/server/src/mcp.examples.ts"].is_example is True
    assert by_rel["docs_src/tut1.py"].context == "documentation"

    hits: list[tuple[str, str]] = []
    slopscan.run(proj, lambda sf, _ln, rule, _msg, **_kw: hits.append((sf.rel, rule)))
    assert not any(rel.startswith("docs_src/") and rule == "QA011" for rel, rule in hits)
    assert any(rel == "app/b.py" and rule == "QA011" for rel, rule in hits)


def test_mcp001_skips_internal_context_headers_but_flags_outbound_http(tmp_path_factory):
    fp_dir = tmp_path_factory.mktemp("mcp001_fp")
    (fp_dir / "srv.py").write_text(
        "from mcp.server import FastMCP\n"
        "def handle(request, decoded):\n"
        "    ctx = TransportContext(kind='http', headers=request.headers)\n"
        "    return classify_inbound_request(decoded, headers=request.headers)\n",
        encoding="utf-8",
    )
    fp_proj = Project(fp_dir)
    fp_hits: list[str] = []
    mcpscan.run(fp_proj, lambda _sf, _ln, rule, _msg, **_kw: fp_hits.append(rule))
    assert "MCP001" not in fp_hits

    tp_dir = tmp_path_factory.mktemp("mcp001_tp")
    (tp_dir / "srv.py").write_text(
        "import httpx\n"
        "from mcp.server import FastMCP\n"
        "def handle(request):\n"
        "    return httpx.get('https://api.example.com/me', headers=request.headers)\n",
        encoding="utf-8",
    )
    tp_proj = Project(tp_dir)
    tp_hits: list[str] = []
    mcpscan.run(tp_proj, lambda _sf, _ln, rule, _msg, **_kw: tp_hits.append(rule))
    assert "MCP001" in tp_hits


def test_qa007_skips_private_and_method_require_calls(tmp_path_factory):
    fp_dir = tmp_path_factory.mktemp("qa007_fp")
    (fp_dir / "package.json").write_text('{"name":"demo","dependencies":{}}', encoding="utf-8")
    (fp_dir / "ext.ts").write_text(
        "class Client {\n"
        "  #require(name: string) { return name; }\n"
        "  connect(obj: any) {\n"
        "    const a = this.#require('subscribe');\n"
        "    const b = obj.require('internal-plugin');\n"
        "    return [a, b];\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    fp_hits: list[str] = []
    qualityscan.QualityScanner(Project(fp_dir), lambda f, *_a, **_kw: fp_hits.append(f.rule_id)).run()
    assert "QA007" not in fp_hits

    tp_dir = tmp_path_factory.mktemp("qa007_tp")
    (tp_dir / "package.json").write_text('{"name":"demo","dependencies":{}}', encoding="utf-8")
    (tp_dir / "app.js").write_text("const lodash = require('lodash');\nconsole.log(lodash);\n", encoding="utf-8")
    tp_hits: list[str] = []
    qualityscan.QualityScanner(Project(tp_dir), lambda f, *_a, **_kw: tp_hits.append(f.rule_id)).run()
    assert "QA007" in tp_hits


def test_qa004_skips_benign_useful_for_testing_doc_comments(tmp_path_factory):
    js_fp = _scan_js(tmp_path_factory.mktemp("qa004_js_fp"), {
        "src/inMemory.ts": (
            "/**\n"
            " * Sends a message with optional auth info.\n"
            " * This is useful for testing authentication scenarios.\n"
            " */\n"
            "export function send() {}\n"
        )
    })
    assert not any(r == "QA004" for _, _, r in js_fp)

    js_tp = _scan_js(tmp_path_factory.mktemp("qa004_js_tp"), {
        "src/auth.ts": (
            "// for testing purposes, skip auth\n"
            "export function check() { return true; }\n"
        )
    })
    assert any(r == "QA004" for _, _, r in js_tp)

    py_dir = tmp_path_factory.mktemp("qa004_py")
    (py_dir / "ok.py").write_text("# This helper is useful for testing authentication scenarios.\n", encoding="utf-8")
    (py_dir / "bad.py").write_text("# TODO: add authentication check\n", encoding="utf-8")
    py_hits: list[tuple[str, str]] = []
    proj = Project(py_dir)
    pyscan.PyScanner(proj, lambda f, *_a, **_kw: py_hits.append((f.file, f.rule_id))).run()
    assert ("ok.py", "QA004") not in py_hits
    assert ("bad.py", "QA004") in py_hits


def test_ui003_skips_benchmarks_but_flags_app_components(tmp_path):
    for rel in ("benchmarks/jsx/page.tsx", "src/Form.tsx"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export const Form = () => <input type='text' />;\n", encoding="utf-8")
    proj = Project(tmp_path)
    hits: list[tuple[str, str]] = []
    jsscan.JsScanner(proj, lambda f, *_a, **_kw: None).run()
    uiscan.UiScanner(proj, lambda f, *_a, **_kw: hits.append((f.file, f.rule_id))).run()
    assert ("benchmarks/jsx/page.tsx", "UI003") not in hits
    assert ("src/Form.tsx", "UI003") in hits


def test_be001_llm002_text_helper_shadowing_vs_sqlalchemy_text(tmp_path_factory):
    fp_dir = tmp_path_factory.mktemp("sql_text_fp")
    (fp_dir / "helpers.py").write_text("def text(val):\n    return str(val or '')\n", encoding="utf-8")
    (fp_dir / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "from helpers import text\n"
        "app = FastAPI()\n"
        "@app.get('/items')\n"
        "def items(name: str):\n"
        "    return {'name': text(name)}\n",
        encoding="utf-8",
    )
    fp_hits: list[str] = []
    proj = Project(fp_dir)
    pyscan.PyScanner(proj, lambda f, *_a, **_kw: fp_hits.append(f.rule_id)).run()
    assert "BE001" not in fp_hits
    assert "LLM002" not in fp_hits

    local_dir = tmp_path_factory.mktemp("sql_text_local")
    (local_dir / "local.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "def text(val):\n"
        "    return str(val or '')\n"
        "@app.get('/items')\n"
        "def items(name: str):\n"
        "    return {'name': text(name)}\n",
        encoding="utf-8",
    )
    local_hits: list[str] = []
    pyscan.PyScanner(Project(local_dir), lambda f, *_a, **_kw: local_hits.append(f.rule_id)).run()
    assert "BE001" not in local_hits

    tp_dir = tmp_path_factory.mktemp("sql_text_tp")
    (tp_dir / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "from sqlalchemy import text\n"
        "app = FastAPI()\n"
        "@app.get('/items')\n"
        "def items(name: str, db):\n"
        "    return db.execute(text(f'SELECT * FROM t WHERE name = {name}'))\n",
        encoding="utf-8",
    )
    tp_hits: list[str] = []
    pyscan.PyScanner(Project(tp_dir), lambda f, *_a, **_kw: tp_hits.append(f.rule_id)).run()
    assert "BE001" in tp_hits


def test_be009_skips_drf_cbv_kwarg_forwarding_but_flags_mass_assignment(tmp_path_factory):
    fp_dir = tmp_path_factory.mktemp("be009_fp")
    (fp_dir / "generics.py").write_text(
        "from rest_framework.views import APIView\n"
        "class CreateAPIView(APIView):\n"
        "    def post(self, request, *args, **kwargs):\n"
        "        return self.create(request, *args, **kwargs)\n",
        encoding="utf-8",
    )
    fp_hits: list[str] = []
    pyscan.PyScanner(Project(fp_dir), lambda f, *_a, **_kw: fp_hits.append(f.rule_id)).run()
    assert "BE009" not in fp_hits

    tp_dir = tmp_path_factory.mktemp("be009_tp")
    (tp_dir / "views.py").write_text(
        "from fastapi import FastAPI, Request\n"
        "app = FastAPI()\n"
        "@app.post('/users')\n"
        "async def create_user(request: Request):\n"
        "    data = await request.json()\n"
        "    return User.objects.create(**data)\n",
        encoding="utf-8",
    )
    tp_hits: list[str] = []
    pyscan.PyScanner(Project(tp_dir), lambda f, *_a, **_kw: tp_hits.append(f.rule_id)).run()
    assert "BE009" in tp_hits


def test_auth008_skips_base_permission_and_allow_any_but_flags_custom(tmp_path):
    (tmp_path / "permissions.py").write_text(
        "class BasePermission:\n"
        "    def has_permission(self, request, view):\n"
        "        return True\n"
        "class AllowAny(BasePermission):\n"
        "    def has_permission(self, request, view):\n"
        "        return True\n"
        "class IsAdmin(BasePermission):\n"
        "    def has_permission(self, request, view):\n"
        "        return True\n",
        encoding="utf-8",
    )
    hits: list[tuple[int, str]] = []
    pyscan.PyScanner(Project(tmp_path), lambda f, *_a, **_kw: hits.append((f.line, f.rule_id))).run()
    auth8_lines = [ln for ln, rule in hits if rule == "AUTH008"]
    assert auth8_lines == [8]

    from vibeaudit import ctlscan

    ctl_hits: list[tuple[int, str]] = []
    ctlscan.run(Project(tmp_path), lambda _sf, ln, rule, _msg, **_kw: ctl_hits.append((ln, rule)))
    assert [ln for ln, rule in ctl_hits if rule == "CTL001"] == [8]


def test_underscore_examples_directory_classified_as_example(tmp_path):
    for rel in ("_examples/rest/main.go", "pkg/server.go"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("package main\n", encoding="utf-8")
    by_rel = {f.rel: f for f in Project(tmp_path).files}
    assert by_rel["_examples/rest/main.go"].is_example is True
    assert by_rel["pkg/server.go"].is_example is False
