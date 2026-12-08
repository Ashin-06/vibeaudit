"""Hostile file names and code in findings must not inject markup or break the structure of any report."""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser

from vibeaudit.model import Finding
from vibeaudit.report import Result, render_html, render_json, render_junit, render_markdown, render_sarif

EVIL = '<img src=x onerror=alert(1)></script><script>alert(2)</script>"\'`|](javascript:alert(3))\u202e\x1b[31m'


def evil_result() -> Result:
    f = Finding("BE002", f"src/{EVIL}.js", 3, f"message {EVIL}", "high", snippet=f"exec({EVIL})",
                title=f"title {EVIL}", category="backend", why=f"why {EVIL}", fix=f"fix {EVIL}", fingerprint="a" * 32,
                evidence={"source": {"kind": "request", "expr": EVIL, "file": EVIL, "line": 1},
                          "sink": {"kind": "shell", "call": EVIL, "file": EVIL, "line": 3}, "flow": [], "sanitizers": []})
    return Result("/proj", [f], {"files_scanned": 1})


def test_html_escapes_everything():
    out = render_html(evil_result())
    assert "<img src=x" not in out and "onerror=alert(1)>" not in out
    # the only scripts are the report's own: none carries the injected payload
    scripts: list = []

    class Scripts(HTMLParser):
        inside = False

        def handle_starttag(self, tag, attrs):
            self.inside = self.inside or tag == "script"

        def handle_endtag(self, tag):
            self.inside = self.inside and tag != "script"

        def handle_data(self, data):
            if self.inside:
                scripts.append(data)

    Scripts().feed(out)
    assert not any("alert(2)" in s for s in scripts)
    assert "\x1b" not in out or "&#" in out


def test_markdown_has_no_live_html_or_links():
    out = render_markdown(evil_result())
    out = re.sub(r"```.*?```", "", out, flags=re.S)  # fenced code is inert
    prose = re.sub(r"`[^`\n]*`", "", re.sub(r"\\.", "", out))  # so are escaped characters and code spans
    assert "<img" not in prose and "<script" not in prose and "](javascript:" not in prose


def test_json_and_sarif_round_trip():
    doc = json.loads(render_json(evil_result()))
    assert doc["findings"][0]["message"] == f"message {EVIL}" and doc["findings"][0]["file"] == f"src/{EVIL}.js"
    sarif = json.loads(render_sarif(evil_result()))
    res = sarif["runs"][0]["results"][0]
    assert res["properties"]["verification_status"] == "static" and EVIL in res["message"]["text"]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(".js")


def test_junit_and_docx_are_well_formed_xml():
    import io
    import xml.etree.ElementTree as ET
    import zipfile

    from vibeaudit.report import render_docx

    ET.fromstring(render_junit(evil_result()).encode("utf-8"))
    with zipfile.ZipFile(io.BytesIO(render_docx(evil_result()))) as z:
        ET.fromstring(z.read("word/document.xml"))


def test_real_scan_with_hostile_file_names(tmp_path):
    from vibeaudit.scanner import Options, scan

    name = "x&y'$(id);#[a](javascript:alert(1)) .py"
    (tmp_path / name).write_text("import os\nfrom flask import request\nos.system('ls ' + request.args['d'])\n")
    res = scan(str(tmp_path), Options(offline=True, external="none", cache=False))
    r = Result(str(tmp_path), res.findings, res.meta)
    assert json.loads(render_json(r)) and json.loads(render_sarif(r))
    html = render_html(r)
    assert 'href="javascript' not in html and "<img" not in html
