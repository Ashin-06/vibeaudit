"""Paired TP/no-FP tests for Pass 8 precision fixes across BE006, BE008, DATA007, SEC003, and QA005."""
from __future__ import annotations

from pathlib import Path

from vibeaudit import heuristics as H
from vibeaudit.scanner import Options, scan


def _scan_rules(root: Path, *rule_ids: str) -> list[tuple[str, int, str]]:
    res = scan(
        str(root),
        Options(offline=True, external="none", feedback=False, cache=False, min_severity="low", include_preview=True),
    )
    want = set(rule_ids)
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if not want or f.rule_id in want)


def test_php_be006_sanitizer_propagation_and_guards_vs_real_traversal(tmp_path: Path) -> None:
    (tmp_path / "FilesController.php").write_text(
        "<?php\n"
        "class FilesController {\n"
        "    public function safeSig($filename) {\n"
        "        $filename = basename((string) $filename);\n"
        "        $file = '/private/signatures/' . $filename;\n"
        "        return file_get_contents($file);\n"
        "    }\n"
        "    public function safeSlug($object_type, $id) {\n"
        "        $qr_key = 'barcodes/qr-' . str_slug($object_type) . '-' . str_slug($id) . '.png';\n"
        "        Storage::disk('public')->put($qr_key, 'png');\n"
        "    }\n"
        "    public function safeAllowExt(Request $request) {\n"
        "        $allowedExtensions = ['png', 'jpg'];\n"
        "        $ext = strtolower($request->input('ext'));\n"
        "        if (in_array($ext, $allowedExtensions)) {\n"
        "            $name = 'avatar.' . $ext;\n"
        "            file_put_contents('/assets/' . $name, 'img');\n"
        "        }\n"
        "    }\n"
        "    public function safeUploadedInstance($file) {\n"
        "        if (! $file instanceof UploadedFile || ! $file->isValid()) {\n"
        "            throw new RuntimeException('invalid');\n"
        "        }\n"
        "        return file_get_contents($file);\n"
        "    }\n"
        "    public function safeRemove($doc) {\n"
        "        if (stripos($doc, '/uploads/') === false) {\n"
        "            throw new InvalidArgumentException('denied');\n"
        "        }\n"
        "        $realpath = realpath($doc);\n"
        "        unlink($realpath);\n"
        "    }\n"
        "    public function safeFindBy(Request $request) {\n"
        "        $linkType = LinkType::findByTypename($request->input('type'));\n"
        "        $path = base_path('blocks/' . $linkType->typename . '/handler.php');\n"
        "        if (file_exists($path)) {\n"
        "            include $path;\n"
        "        }\n"
        "    }\n"
        "    public function safeExport(ZipExportBuilder $builder, $book) {\n"
        "        $zip = $builder->buildForBook($book);\n"
        "        return $this->streamZip($zip);\n"
        "    }\n"
        "    private function streamZip(string $filePath) {\n"
        "        return fopen($filePath, 'r');\n"
        "    }\n"
        "    public function unsafeRead(Request $request) {\n"
        "        $name = $request->input('file');\n"
        "        $p = '/uploads/' . $name;\n"
        "        return file_get_contents($p);\n"
        "    }\n"
        "    public function unsafeRedirectFromDb(Request $request) {\n"
        "        $link = Link::find($request->input('id'));\n"
        "        $url = $link->link;\n"
        "        return redirect()->away($url);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits_be006 = {ln for _, ln, rid in _scan_rules(tmp_path, "BE006") if rid == "BE006"}
    for safe_line in (6, 10, 17, 24, 31, 36, 37, 45):
        assert safe_line not in hits_be006, f"unexpected BE006 on line {safe_line}"
    assert 50 in hits_be006
    hits_be008 = {ln for _, ln, rid in _scan_rules(tmp_path, "BE008") if rid == "BE008"}
    assert 55 in hits_be008


def test_py_be006_regex_path_guard_vs_permissive_or_unguarded(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import re\n"
        "from pathlib import Path\n"
        "from fastapi import FastAPI, HTTPException\n"
        "from fastapi.responses import FileResponse\n"
        "app = FastAPI()\n"
        "_ID_RE = re.compile(r'^shadow_[0-9a-f]{8}$')\n"
        "_ANY_RE = re.compile(r'^.*$')\n\n"
        "@app.get('/safe/{shadow_id}')\n"
        "def safe_report(shadow_id: str, fmt: str = 'html'):\n"
        "    if not _ID_RE.match(shadow_id):\n"
        "        raise HTTPException(status_code=400)\n"
        "    if fmt not in ('html', 'pdf'):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(Path('/reports') / f'{shadow_id}.{fmt}')\n\n"
        "@app.get('/unsafe-any/{shadow_id}')\n"
        "def unsafe_any(shadow_id: str):\n"
        "    if not _ANY_RE.match(shadow_id):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(Path('/reports') / f'{shadow_id}.html')\n\n"
        "@app.get('/unsafe-none/{shadow_id}')\n"
        "def unsafe_none(shadow_id: str):\n"
        "    return FileResponse(Path('/reports') / f'{shadow_id}.html')\n",
        encoding="utf-8",
    )
    hits = {ln for _, ln, _ in _scan_rules(tmp_path, "BE006")}
    assert 15 not in hits
    assert 21 in hits
    assert 25 in hits


def test_csharp_be006_service_lookup_and_be008_relative_guard(tmp_path: Path) -> None:
    (tmp_path / "Controllers").mkdir()
    (tmp_path / "Controllers" / "LibraryController.cs").write_text(
        "public class LibraryController : ControllerBase {\n"
        "    public async Task<IActionResult> Rescan(string rootId, CancellationToken ct) {\n"
        "        var checkedRoot = await placement.CheckRootAsync(rootId, ct);\n"
        "        var files = Directory.EnumerateFiles(checkedRoot.Path);\n"
        "        return Ok(files);\n"
        "    }\n"
        "    public IActionResult UnsafeFile([FromQuery] string path) {\n"
        "        return Ok(File.ReadAllText(path));\n"
        "    }\n"
        "    public IActionResult SafeRedirect([FromQuery] string next) {\n"
        "        if (Uri.TryCreate(next, UriKind.Relative, out var u) && !next.StartsWith(\"//\")) {\n"
        "            return Redirect(next);\n"
        "        }\n"
        "        return Redirect(\"/\");\n"
        "    }\n"
        "}\n"
        "public class OpenRedirectController : ControllerBase {\n"
        "    public IActionResult UnsafeRedirect([FromQuery] string next) {\n"
        "        return Redirect(next);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = {(ln, rid) for _, ln, rid in _scan_rules(tmp_path, "BE006", "BE008")}
    assert (4, "BE006") not in hits
    assert (8, "BE006") in hits
    assert (12, "BE008") not in hits
    assert (19, "BE008") in hits


def test_data007_nested_fallback_aws_and_optional_chaining(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
    (tmp_path / "settings.py").write_text(
        "import os\n"
        "KEY = os.environ.get('AWS_ACCESS_KEY_ID')\n"
        "REDIS_URL = os.environ.get('REDIS_TLS_URL', os.environ.get('REDIS_URL'))\n"
        "if REDIS_URL:\n"
        "    CACHE = REDIS_URL\n"
        "if (opt := os.getenv('OPT_FLAG')):\n"
        "    USE_OPT = opt\n"
        "REQ = os.environ['REQUIRED_STRIPE_SECRET']\n",
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        "const a = process.env.OPT_CHAIN?.trim();\n"
        "const b = process.env.OPT_AND && run();\n"
        "const c = process.env.REQUIRED_TOKEN;\n",
        encoding="utf-8",
    )
    hits = {(f, ln) for f, ln, _ in _scan_rules(tmp_path, "DATA007")}
    assert ("settings.py", 2) not in hits
    assert ("settings.py", 3) not in hits
    assert ("settings.py", 6) not in hits
    assert ("settings.py", 8) in hits
    assert ("client.ts", 1) in hits
    assert ("client.ts", 2) in hits
    assert ("client.ts", 3) in hits


def test_sec003_synthetic_sequences_base64_unsplash_prototype_and_sh_comments(tmp_path: Path) -> None:
    # Direct unit assertions on heuristics.looks_random
    assert not H.looks_random("demokey123456789")
    assert not H.looks_random("YWJjZGVmZ2hpamtsbW4=")
    assert not H.looks_random("sk-qwen-9f8e7d6c5b4a")
    assert not H.looks_random("sk-openai-1a2b3c4d5e6f")
    assert H.looks_random("sk_live_123456")
    assert H.looks_random("sk9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4")
    assert H.looks_random("rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a")
    assert H.looks_random("7pQm2vLx9nK4wR8sT1dF6hJ3cB5gY0zA")

    (tmp_path / "unsplash.ts").write_text(
        "import { createApi } from 'unsplash-js'\n"
        "const api = createApi({\n"
        "  accessKey: '1inrzYXNOHwdgpiNEW6DQOjZzIfSp0X-zaTRMcgwhZo'\n"
        "})\n",
        encoding="utf-8",
    )
    (tmp_path / "06_prototype").mkdir()
    (tmp_path / "06_prototype" / "config.html").write_text(
        "const apiKey = 'rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a';\n",
        encoding="utf-8",
    )
    (tmp_path / "entry.sh").write_text(
        "# api_key = 'rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a'\n"
        "api_key='demokey123456789'\n"
        "real_secret='rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a'\n",
        encoding="utf-8",
    )
    hits = {(f, ln) for f, ln, _ in _scan_rules(tmp_path, "SEC003")}
    assert all(f != "unsplash.ts" for f, _ in hits)
    assert all(f != "06_prototype/config.html" for f, _ in hits)
    assert ("entry.sh", 1) not in hits
    assert ("entry.sh", 2) not in hits
    assert ("entry.sh", 3) in hits


def test_js_be008_safe_next_url_clone_and_relative_vs_open_redirect(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "middleware.ts").write_text(
        "import { NextResponse } from 'next/server';\n"
        "export function safeNewUrl(req: any) {\n"
        "  const url = new URL('/login', req.url);\n"
        "  return NextResponse.redirect(url);\n"
        "}\n"
        "export function safeClone(req: any) {\n"
        "  const url = req.nextUrl.clone();\n"
        "  url.pathname = '/login';\n"
        "  return NextResponse.redirect(url);\n"
        "}\n"
        "export function unsafeOriginConcat(req: any) {\n"
        "  const origin = req.nextUrl.origin;\n"
        "  const next = req.nextUrl.searchParams.get('next');\n"
        "  return NextResponse.redirect(origin + next);\n"
        "}\n"
        "export function unsafeExpress(req: any, res: any) {\n"
        "  return res.redirect(req.query.url);\n"
        "}\n",
        encoding="utf-8",
    )
    hits = {ln for _, ln, _ in _scan_rules(tmp_path, "BE008")}
    assert 4 not in hits
    assert 9 not in hits
    assert 14 in hits
    assert 17 in hits


def test_qa005_skips_private_explained_not_implemented_vs_public(tmp_path: Path) -> None:
    (tmp_path / "engine.py").write_text(
        "class QueryEngine:\n"
        "    def _llm_generate(self, query: str) -> str:\n"
        '        raise NotImplementedError("LLM generation in progress")\n'
        "    def run(self):\n"
        "        raise NotImplementedError\n",
        encoding="utf-8",
    )
    hits = {ln for _, ln, _ in _scan_rules(tmp_path, "QA005")}
    assert 2 not in hits
    assert 4 in hits
