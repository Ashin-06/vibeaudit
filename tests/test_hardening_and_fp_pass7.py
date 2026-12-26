"""Paired TP/no-FP tests for Pass 7 hardening and precision upgrades."""
from __future__ import annotations

from pathlib import Path

from vibeaudit import cli
from vibeaudit.scanner import Options, scan


def _scan_rules(root: Path, *rule_ids: str) -> list[tuple[str, int, str]]:
    res = scan(
        str(root),
        Options(offline=True, external="none", feedback=False, cache=False, min_severity="low", include_preview=True),
    )
    want = set(rule_ids)
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if not want or f.rule_id in want)


def test_cli_safe_unlink_confined(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("# keep\n", encoding="utf-8")
    inside = root / "test_generated.py"
    inside.write_text("# temp\n", encoding="utf-8")

    cli._safe_unlink_confined(root, "../outside.py")
    assert outside.exists()

    cli._safe_unlink_confined(root, str(outside))
    assert outside.exists()

    sym_target = root / "sym_test.py"
    sym_target.write_text("# keep if symlink\n", encoding="utf-8")
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == sym_target)
    cli._safe_unlink_confined(root, "sym_test.py")
    assert sym_target.exists()
    monkeypatch.undo()

    cli._safe_unlink_confined(root, "test_generated.py")
    assert not inside.exists()


def test_py_be006_continue_guard_parent_eq_vs_unguarded(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from pathlib import Path\n"
        "from fastapi import FastAPI, UploadFile\n"
        "app = FastAPI()\n"
        "UPLOAD_DIR = Path('/var/uploads').resolve()\n\n"
        "@app.post('/safe')\n"
        "async def safe_upload(files: list[UploadFile]):\n"
        "    upload_root = UPLOAD_DIR.resolve()\n"
        "    for file in files:\n"
        "        file_path = (upload_root / file.filename).resolve()\n"
        "        if file_path.parent != upload_root:\n"
        "            continue\n"
        "        with open(file_path, 'wb') as buf:\n"
        "            buf.write(b'ok')\n"
        "    return {'ok': True}\n\n"
        "@app.post('/unsafe-no-guard')\n"
        "async def unsafe_no_guard(files: list[UploadFile]):\n"
        "    upload_root = UPLOAD_DIR.resolve()\n"
        "    for file in files:\n"
        "        file_path = (upload_root / file.filename).resolve()\n"
        "        with open(file_path, 'wb') as buf:\n"
        "            buf.write(b'bad')\n"
        "    return {'ok': True}\n\n"
        "@app.post('/unsafe-no-resolve')\n"
        "async def unsafe_no_resolve(files: list[UploadFile]):\n"
        "    upload_root = Path('/var/uploads')\n"
        "    for file in files:\n"
        "        file_path = upload_root / file.filename\n"
        "        if file_path.parent != upload_root:\n"
        "            continue\n"
        "        with open(file_path, 'wb') as buf:\n"
        "            buf.write(b'bad')\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    hit_lines = {ln for _, ln, _ in hits}
    assert 13 not in hit_lines
    assert 22 in hit_lines
    assert 33 in hit_lines


def test_php_be006_uploaded_file_slug_guess_ext_vs_unsafe(tmp_path: Path) -> None:
    (tmp_path / "UploadController.php").write_text(
        "<?php\n"
        "class UploadController {\n"
        "    public function storeSafe(Request $request) {\n"
        "        $image = $this->file('img');\n"
        "        $ext = $image->guessExtension();\n"
        "        $slug = str_slug($request->input('name'));\n"
        "        $key = 'qr-' . $slug . '.' . $ext;\n"
        "        Storage::disk('public')->put($key, file_get_contents($image));\n"
        "    }\n"
        "    public function storeUnsafe(Request $request) {\n"
        "        $name = $request->input('file');\n"
        "        file_put_contents('/uploads/' . $name, 'x');\n"
        "        file_get_contents('/uploads/' . $request->file('img')->getClientOriginalName());\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    hit_lines = {ln for _, ln, _ in hits}
    assert 8 not in hit_lines
    assert 12 in hit_lines
    assert 13 in hit_lines


def test_php_be008_parse_url_same_origin_and_helper_vs_open_redirect(tmp_path: Path) -> None:
    (tmp_path / "NavController.php").write_text(
        "<?php\n"
        "class NavController {\n"
        "    public function safeParseUrl(Request $request) {\n"
        "        $returnUrl = $request->input('_return');\n"
        "        $basePath = 'https://app.example.test/home';\n"
        "        $intendedUrl = parse_url($returnUrl);\n"
        "        $baseUrl = parse_url($basePath);\n"
        "        $ok = ($intendedUrl['host'] ?? '') === ($baseUrl['host'] ?? '')\n"
        "            && ($intendedUrl['scheme'] ?? '') === ($baseUrl['scheme'] ?? '');\n"
        "        if (!$ok) {\n"
        "            return redirect($basePath);\n"
        "        }\n"
        "        return redirect($returnUrl);\n"
        "    }\n"
        "    public function unsafeHostOnly(Request $request) {\n"
        "        $returnUrl = $request->input('_return');\n"
        "        $intendedUrl = parse_url($returnUrl);\n"
        "        if (($intendedUrl['host'] ?? '') !== 'app.example.test') {\n"
        "            return redirect('/home');\n"
        "        }\n"
        "        return redirect($returnUrl);\n"
        "    }\n"
        "    public function safeCaller(Request $request) {\n"
        "        $back = Helper::sameOriginUrl($request->input('back'));\n"
        "        return $this->finishRedirect($back);\n"
        "    }\n"
        "    private function finishRedirect(string $backUrl) {\n"
        "        return redirect($backUrl);\n"
        "    }\n"
        "    public function unsafeRaw(Request $request) {\n"
        "        return redirect($request->input('next'));\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE008")
    hit_lines = {ln for _, ln, _ in hits}
    assert 13 not in hit_lines
    assert 28 not in hit_lines
    assert 21 in hit_lines
    assert 31 in hit_lines


def test_sec001_aws_key_id_in_docstring_vs_real_code(tmp_path: Path) -> None:
    fake_id = "AKIA" + "SOZLZI5FJDJ6XTSZ"
    (tmp_path / "docs_only.py").write_text(
        "def sample():\n"
        '    """Example output:\n'
        f"    'x-amz-credential': '{fake_id}/20220405/eu-central-1/s3/aws4_request'\n"
        '    """\n'
        "    return True\n",
        encoding="utf-8",
    )
    (tmp_path / "mid_comment.py").write_text(
        "def sample():\n"
        "    x = 1\n"
        '    """TODO: sample response\n'
        f"    'x-amz-credential': '{fake_id}/20220405/eu-central-1/s3/aws4_request'\n"
        '    """\n'
        "    return x\n",
        encoding="utf-8",
    )
    (tmp_path / "live_code.py").write_text(
        f'AWS_KEY = "{fake_id}"\n',
        encoding="utf-8",
    )
    (tmp_path / "paired_doc.py").write_text(
        "def sample():\n"
        f'    """{fake_id}"""\n'
        '    aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9AbCdEfGh"\n'
        "    return aws_secret_access_key\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "SEC001")
    hit_files = {(f, ln) for f, ln, _ in hits}
    assert all(f != "docs_only.py" for f, _ in hit_files)
    assert all(f != "mid_comment.py" for f, _ in hit_files)
    assert ("live_code.py", 1) in hit_files
    assert ("paired_doc.py", 2) in hit_files


def test_sec003_cf_beacon_and_conf_comments_vs_real(tmp_path: Path) -> None:
    tok = "031c5e68316544eb9f1a2118163c1cfd"
    (tmp_path / "analytics.html").write_text(
        '<script defer src="https://static.cloudflareinsights.com/beacon.min.js" '
        f"data-cf-beacon='{{\"token\": \"{tok}\"}}'></script>\n",
        encoding="utf-8",
    )
    (tmp_path / "real_tok.py").write_text(
        f'token = "{tok}"\n',
        encoding="utf-8",
    )
    (tmp_path / "httpd.conf").write_text(
        "# password: 'xxj31ZMTZzkVA'\n"
        "auth_token = 'rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a'\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "SEC003")
    hit_set = {(f, ln) for f, ln, _ in hits}
    assert all(f != "analytics.html" for f, _ in hit_set)
    assert ("real_tok.py", 1) in hit_set
    assert ("httpd.conf", 1) not in hit_set
    assert ("httpd.conf", 2) in hit_set


def test_fe007_html_anchor_vs_js_fetch(tmp_path: Path) -> None:
    (tmp_path / "info.html").write_text(
        '<div><a href="http://localhost:3005" target="_blank">Dashboard</a></div>\n',
        encoding="utf-8",
    )
    (tmp_path / "info_fetch.html").write_text(
        '<script>fetch("http://localhost:3005/api");</script>\n',
        encoding="utf-8",
    )
    (tmp_path / "components").mkdir()
    (tmp_path / "components" / "client.tsx").write_text(
        "'use client';\n"
        'export const load = () => fetch("http://localhost:3005/api");\n',
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE007")
    hit_files = {f for f, _, _ in hits}
    assert "info.html" not in hit_files
    assert "components/client.tsx" in hit_files
    assert "info_fetch.html" in hit_files


def test_data007_build_id_and_argparse_default_vs_required(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
    (tmp_path / "appVersion.ts").write_text(
        "export const runningBuild = import.meta.env.VITE_BUILD_ID;\n",
        encoding="utf-8",
    )
    (tmp_path / "cli_tool.py").write_text(
        "import argparse, os\n"
        "def parse_args():\n"
        "    parser = argparse.ArgumentParser()\n"
        '    parser.add_argument("--email", default=os.environ.get("SCALE_EMAIL"))\n'
        '    dsn = os.environ["REQUIRED_SERVICE_DSN"]\n'
        "    return parser, dsn\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "DATA007")
    hit_set = {(f, ln) for f, ln, _ in hits}
    assert all(f != "appVersion.ts" for f, _ in hit_set)
    assert ("cli_tool.py", 4) not in hit_set
    assert ("cli_tool.py", 5) in hit_set


def test_qa005_skips_samples_dir_vs_app_code(tmp_path: Path) -> None:
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / "provider.py").write_text(
        "class SampleProvider:\n"
        "    def resolve(self, path):\n"
        "        raise NotImplementedError\n",
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "service.py").write_text(
        "class LiveService:\n"
        "    def run(self):\n"
        "        raise NotImplementedError\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "QA005")
    hit_files = {f for f, _, _ in hits}
    assert "samples/provider.py" not in hit_files
    assert "app/service.py" in hit_files


def test_py_llm005_break_retains_post_loop_taint(tmp_path: Path) -> None:
    (tmp_path / "read_tool.py").write_text(
        "from pathlib import Path\n"
        "from langchain_core.tools import tool\n\n"
        "def _safe_path(p: str, root: Path) -> Path:\n"
        "    return (root / p).resolve()\n\n"
        "@tool\n"
        "def read_file(file_path: str, roots: list[Path]) -> str:\n"
        "    resolved = None\n"
        "    for root in roots:\n"
        "        candidate = _safe_path(file_path, root)\n"
        "        if candidate.exists():\n"
        "            resolved = candidate\n"
        "            break\n"
        "    if resolved is None:\n"
        "        return ''\n"
        "    return resolved.read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "LLM005")
    assert any(f == "read_tool.py" and ln == 17 for f, ln, _ in hits)
