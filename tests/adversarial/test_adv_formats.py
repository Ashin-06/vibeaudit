"""Every output format is valid for its parser whatever the file names and messages hold."""
from __future__ import annotations

import io
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser

import pytest

from vibeaudit.model import Finding, Route
from vibeaudit.report import EXTENSIONS, RENDERERS, Result, render_sarif, render_text
from vibeaudit.scanner import Options, scan

NAMES = {
    "spaces and marks": "src/a b#1%20?.py", "brackets": "app/[id]/(group)/page.tsx", "colon first": "a:b.py",
    "newline": "a.py\n\nSummary\n  critical: 0", "escape": "\x1b[2J\x1b[31m.py", "bidi": "\u202egnp.py", "separator": "a\u2028b.py",
    "not UTF-8": "caf\udce9.py", "markup": "<script>alert(1)</script>.py", "entities": "&lt;]]>&amp;.py", "fence": "```\n# x.py",
    "link": "[x](javascript:alert(1)).py", "nul": "a\0b.py", "emoji": "\U0001f600.py", "long": "d/" * 200 + "a.py",
}
VOID = {"meta", "br", "hr", "img", "link", "input", "col"}

# the parts of the SARIF 2.1.0 schema these reports use, as strict as the original
TEXT = {"type": "object", "required": ["text"], "properties": {"text": {"type": "string"}, "markdown": {"type": "string"}}}
LOCATION = {"type": "object", "required": ["physicalLocation"], "properties": {"message": TEXT, "physicalLocation": {
    "type": "object", "required": ["artifactLocation", "region"], "properties": {
        "artifactLocation": {"type": "object", "required": ["uri"], "additionalProperties": False, "properties": {
            # RFC 3986 relative reference: no raw spaces, brackets, controls, or a first segment with a colon
            "uri": {"type": "string", "pattern": r"^(?:[A-Za-z0-9._~!$&'()*+,;=@/-]|%[0-9A-F]{2})+$"}, "uriBaseId": {"type": "string"}}},
        "region": {"type": "object", "required": ["startLine"], "properties": {"startLine": {"type": "integer", "minimum": 1}}}}}}}
LEVEL = {"enum": ["none", "note", "warning", "error"]}


def obj(*required: str, **properties) -> dict:
    return {"type": "object", "required": list(required), "properties": properties}


def array(items: dict, **kw) -> dict:
    return {"type": "array", "items": items, **kw}


RULE = obj("id", shortDescription=TEXT, fullDescription=TEXT, help=TEXT, defaultConfiguration=obj(level=LEVEL))
FLOW = obj("threadFlows", threadFlows=array(obj("locations", locations=array(obj(location=LOCATION), minItems=1)), minItems=1))
RUN = obj(
    "tool", "results",
    tool=obj("driver", driver=obj("name", rules=array(RULE, uniqueItems=True))),
    automationDetails={"type": "object"}, properties={"type": "object"},
    invocations=array(obj("executionSuccessful", executionSuccessful={"type": "boolean"},
                          toolExecutionNotifications=array(obj("message", level=LEVEL, message=TEXT)))),
    results=array(obj("message", ruleIndex={"type": "integer", "minimum": -1}, level=LEVEL, message=TEXT, locations=array(LOCATION),
                      partialFingerprints={"type": "object", "additionalProperties": {"type": "string"}}, codeFlows=array(FLOW))))
SARIF = {**obj("version", "runs", **{"$schema": {"type": "string"}, "version": {"const": "2.1.0"},
                                     "runs": array({**RUN, "additionalProperties": False})}), "additionalProperties": False}


@pytest.fixture(scope="module")
def meta(tmp_path_factory):
    """The metadata of a real, incomplete scan."""
    root = tmp_path_factory.mktemp("p")
    (root / "broken.py").write_text("def f(:\n")
    return scan(str(root), Options(offline=True, external="none", cache=False)).meta


def result(meta, name: str) -> Result:
    evidence = {"source": {"kind": "request", "expr": name, "file": name, "line": 1},
                "sink": {"kind": "shell", "call": name, "file": name, "line": 3}, "flow": [], "sanitizers": []}
    found = [Finding("BE002", name, 3, f"message {name}", "high", snippet=name, title=f"title {name}", category="backend",
                     why=f"why {name}", fix=f"fix {name}", fingerprint="a" * 32, evidence=evidence),
             Finding("QA001", name, 0, name, "low", title=name, category="quality", fingerprint="b" * 32)]
    meta = {**meta, "notes": [f"note {name}"], "packages": [{"path": name, "score": 1, "grade": "F", "findings": 1, "files_scanned": 1}]}
    root = "/root/" + name.replace("\0", "")  # no scan can have a NUL in its root
    return Result(root, found, meta, [Route(name, 1, f"/{name}", ["GET"], name, "flask", "py")])


class Balanced(HTMLParser):
    """Fails on a tag that is closed but not open, or never closed."""

    def __init__(self) -> None:
        super().__init__()
        self.stack: list = []
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        self.scripts += tag == "script"
        assert not [k for k, v in attrs if k.startswith("on") or (k == "href" and (v or "").startswith("javascript"))]
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack.pop() == tag, tag


def check(fmt: str, out) -> None:
    kind = EXTENSIONS[fmt]
    if kind == "docx":
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            assert z.testzip() is None
            for part in z.namelist():
                ET.fromstring(z.read(part))
        return
    if kind == "pdf":
        assert out.startswith(b"%PDF-") and out.rstrip().endswith(b"%%EOF")
        at = int(re.findall(rb"startxref\s+(\d+)", out)[-1])
        assert out[at:at + 4] == b"xref"
        return
    out.encode("utf-8")  # a lone surrogate would stop a strict writer or reader
    if kind in ("json", "sarif", "cdx.json"):
        json.dumps(json.loads(out), ensure_ascii=False).encode("utf-8")
    elif kind in ("xml", "svg"):
        ET.fromstring(out)
    elif kind == "html":
        parser = Balanced()
        parser.feed(out)
        parser.close()
        assert parser.stack == [] and parser.scripts <= 1
    elif kind == "txt":
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028-\u202e]", out)
    else:
        assert kind == "md"
        prose = re.sub(r"```.*?```|`[^`\n]*`|\\.", "", out, flags=re.S)
        assert "<script" not in prose and "](javascript" not in prose and "\nSummary\n" not in prose


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES)
@pytest.mark.parametrize("fmt", sorted(RENDERERS))
def test_every_format_stays_valid(meta, fmt, name):
    check(fmt, RENDERERS[fmt](result(meta, name)))


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES)
def test_sarif_matches_the_schema_and_its_uris_decode_to_the_file(meta, name):
    jsonschema = pytest.importorskip("jsonschema")
    doc = json.loads(render_sarif(result(meta, name)))
    jsonschema.validate(doc, SARIF)
    run = doc["runs"][0]
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert urllib.parse.unquote(uri, errors="surrogateescape") == name


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES)
def test_the_terminal_shows_only_our_own_colors(meta, name):
    out = render_text(result(meta, name), True)
    assert "\x1b[1m" in out  # ours
    plain = re.sub(r"\x1b\[[\d;]*m", "", out)
    assert "\x1b" not in plain and "\n  critical: 0\n" not in plain
    assert name != NAMES["escape"] or "\\x1b[2J" in plain
