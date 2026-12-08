"""Hostile file contents: huge and minified files, deep nesting, broken encodings and regex-backtracking bait.
The scan must finish, in bounded time, without crashing."""
from __future__ import annotations

import time

from vibeaudit.scanner import Options, scan

BUDGET = 90.0  # seconds for each whole scan; a catastrophic regex takes far longer


def run(root):
    t0 = time.perf_counter()
    res = scan(str(root), Options(offline=True, external="none", cache=False))
    took = time.perf_counter() - t0
    assert took < BUDGET, f"scan took {took:.1f}s"
    return res


def test_huge_and_minified_files(tmp_path):
    (tmp_path / "big.js").write_text("x" * 3_000_000)  # over the default size limit: skipped, not read whole
    line = ";".join(f"var a{i}=fetch('/u/'+q{i})" for i in range(40_000))
    (tmp_path / "min.js").write_text(line[:900_000])  # one 900 KB line, under the limit
    (tmp_path / "long.py").write_text("x = 1\n" * 150_000)
    res = run(tmp_path)
    assert isinstance(res.findings, list)


def test_deep_nesting(tmp_path):
    (tmp_path / "deep.py").write_text("x = " + "(" * 5000 + "1" + ")" * 5000 + "\n")
    (tmp_path / "deep.js").write_text("const x = " + "[" * 20000 + "]" * 20000 + ";\n" + "{" * 20000 + "\n")
    (tmp_path / "deep.json").write_text("[" * 50000 + "]" * 50000)
    (tmp_path / "deep.yml").write_text("".join("  " * i + f"k{i}:\n" for i in range(3000)))
    (tmp_path / "deep.html").write_text("<div>" * 20000)
    run(tmp_path)


def test_malformed_encodings(tmp_path):
    (tmp_path / "bad_utf8.py").write_bytes(b"import os\nos.system('ls ' + \xff\xfe\x80 input())\n")
    (tmp_path / "utf16.js").write_bytes("eval(req.body.x)\n".encode("utf-16"))
    (tmp_path / "nul.js").write_bytes(b"const a = 1;\x00\x00\x00eval(x)\n")
    (tmp_path / "surrogate.ts").write_bytes(b"const s = '\xed\xa0\x80';\n")
    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbfimport os\n")
    (tmp_path / "mixed.env").write_bytes(b"OPENAI_API_KEY=\xc3\x28sk-\r\nX=1\rY=2\n")
    run(tmp_path)


def test_redos_bait(tmp_path):
    bait = {
        "spaces.py": "x = " + " " * 200_000 + "y\n",
        "quotes.js": "'" * 100_000 + "\n",
        "parens.js": "f(" * 50_000 + "\n",
        "dots.py": "a" + ".b" * 60_000 + "(\n",
        "slashes.ts": "/" * 100_000 + "\n",
        "comment.js": "/*" + "*" * 100_000 + "\n",
        "keys.env": "API_KEY=" + "A" * 200_000 + "!\n",
        "url.py": "u = 'http://" + "a" * 100_000 + "'\n",
        "sql.py": "cur.execute(\"SELECT * FROM t WHERE " + "a=1 AND " * 30_000 + "\" + x)\n",
        "tmpl.js": "`" + "${" * 50_000 + "\n",
        "md.md": "[" * 50_000 + "](" * 50_000 + "\n",
        "nested.yml": "on:" + " [" * 30_000 + "\n",
    }
    for name, text in bait.items():
        (tmp_path / name).write_text(text)
    run(tmp_path)
