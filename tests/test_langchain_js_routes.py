"""Next.js routes that call LangChain JS clients or write to S3 are found in both parser modes."""
from __future__ import annotations

import pytest

from vibeaudit.scanner import Options, scan


@pytest.mark.parametrize("parser", ["regex", "tree-sitter"])
def test_langchain_and_s3_routes(tmp_path, monkeypatch, parser):
    if parser == "regex":
        monkeypatch.setenv("VIBEAUDIT_PARSER", "regex")
    else:
        pytest.importorskip("tree_sitter")
        monkeypatch.delenv("VIBEAUDIT_PARSER", raising=False)
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    chat = tmp_path / "app" / "api" / "chat"
    chat.mkdir(parents=True)
    (chat / "route.ts").write_text(
        "import { ChatOpenAI } from '@langchain/openai';\n"
        "export async function POST(req: Request) {\n"
        "  const model = new ChatOpenAI({ model: 'gpt-4o-mini' });\n"
        "  const prompt = (await req.json()).q;\n"
        "  return Response.json(await prompt.length);\n"
        "}\n")
    up = tmp_path / "app" / "api" / "upload"
    up.mkdir(parents=True)
    (up / "route.ts").write_text(
        "import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';\n"
        "export async function POST(req: Request) {\n"
        "  await new S3Client({}).send(new PutObjectCommand({ Bucket: 'b', Key: (await req.json()).key }));\n"
        "  return Response.json({ ok: true });\n"
        "}\n")
    res = scan(str(tmp_path), Options(offline=True, external="none"))
    got = {(f.rule_id, f.file) for f in res.findings}
    assert ("AUTH001", "app/api/chat/route.ts") in got
    assert ("LLM004", "app/api/chat/route.ts") in got
    assert ("AUTH001", "app/api/upload/route.ts") in got


def test_write_two_helper_calls_deep(tmp_path, monkeypatch):
    """route -> validateUploadedImage (lib) -> deleteRejectedUpload (same module) deletes an S3 object."""
    from vibeaudit import Options, scan
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "14.0.0"}}')
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "verify.ts").write_text(
        "export async function validateUploadedImage(key: string) {\n  await deleteRejectedUpload(key);\n}\n"
        "async function deleteRejectedUpload(key: string) {\n"
        "  await client.send(new DeleteObjectCommand({ Bucket: 'b', Key: key }));\n}\n")
    route = tmp_path / "app" / "api" / "upload" / "complete"
    route.mkdir(parents=True)
    (route / "route.ts").write_text(
        "import { validateUploadedImage } from '@/lib/verify';\n"
        "export async function POST(request: Request) {\n  const body = await request.json();\n"
        "  await validateUploadedImage(body.key);\n  return Response.json({});\n}\n")
    for parser in ("regex", "tree-sitter"):
        monkeypatch.setenv("VIBEAUDIT_PARSER", parser)
        res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False, include_preview=True))
        assert any(f.rule_id == "AUTH001" for f in res.findings), parser
