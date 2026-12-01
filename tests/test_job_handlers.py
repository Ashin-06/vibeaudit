"""Queue job handlers (Celery, Dramatiq, BullMQ) are entry points: their payload is untrusted."""
from vibeaudit import Options, scan


def rules(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False, include_preview=True))
    return {(f.rule_id, f.file) for f in res.findings if f.severity in ("critical", "high")}


def test_celery_task_args_reach_a_shell(tmp_path):
    found = rules(tmp_path, {
        "tasks.py": "import subprocess\nfrom celery import shared_task\n\n@shared_task\n"
                    "def convert(path):\n    subprocess.run('convert ' + path, shell=True)\n",
        "ops.py": "import subprocess\nfrom invoke import task\n\n@task\n"
                  "def build(c, target):\n    subprocess.run('make ' + target, shell=True)\n",
    })
    assert ("BE002", "tasks.py") in found
    assert ("BE002", "ops.py") not in found


def test_bullmq_job_data_reaches_a_shell(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"bullmq": "5.0.0"}}', encoding="utf-8")
    found = rules(tmp_path, {"worker.js": (
        "const { Worker } = require('bullmq');\nconst { exec } = require('child_process');\n"
        "new Worker('convert', async (job) => {\n  exec('convert ' + job.data.path);\n});\n")})
    assert ("BE002", "worker.js") in found


def test_use_chat_message_rendered_as_html(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "14.0.0", "ai": "3.0.0"}}', encoding="utf-8")
    (tmp_path / "Chat.tsx").write_text(
        "'use client';\nimport { useChat } from 'ai/react';\nexport default function Chat() {\n  const { messages } = useChat();\n"
        "  return <div>{messages.map(m => <p key={m.id} dangerouslySetInnerHTML={{ __html: m.content }} />)}</div>;\n}\n",
        encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False, include_preview=True))
    assert any(f.rule_id == "LLM002" and f.file == "Chat.tsx" for f in res.findings)
