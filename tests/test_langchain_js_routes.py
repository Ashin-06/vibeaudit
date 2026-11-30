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
