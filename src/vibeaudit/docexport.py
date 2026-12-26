"""Word (.docx) and PDF versions of the text report, written with the standard library only."""
from __future__ import annotations

import io
import textwrap
import zipfile
from typing import List
from xml.sax.saxutils import escape

# characters XML 1.0 forbids (a scanned file's name or code can contain them); left in, the document is unreadable
# characters XML 1.0 forbids: C0 controls but tab, LF and CR; lone surrogates; U+FFFE and U+FFFF
XML_INVALID = dict.fromkeys([*range(0x09), 0x0B, 0x0C, *range(0x0E, 0x20), *range(0xD800, 0xE000), 0xFFFE, 0xFFFF], 0xFFFD)


def xml_safe(s: str) -> str:
    return s.translate(XML_INVALID)


def _wrap(lines: List[str], width: int) -> List[str]:
    out: List[str] = []
    for line in lines:
        out.extend(textwrap.wrap(line, width, subsequent_indent="    ", drop_whitespace=False) or [""])
    return out


def to_docx(text: str, title: str = "vibeaudit report") -> bytes:
    """One paragraph per report line in a monospace font; the first line is the title, styled as a heading."""
    def para(s: str, bold: bool = False, size: int = 18) -> str:
        rpr = f'<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>{"<w:b/>" if bold else ""}<w:sz w:val="{size}"/></w:rPr>'
        return f'<w:p><w:r>{rpr}<w:t xml:space="preserve">{escape(xml_safe(s))}</w:t></w:r></w:p>'

    body = para(title, bold=True, size=32) + "".join(para(s) for s in text.splitlines())
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f'<w:body>{body}<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
           '<w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr></w:body></w:document>')
    parts = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>',
        "word/document.xml": doc,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, xml in parts.items():
            z.writestr(name, xml)
    return buf.getvalue()


MAX_PDF_LINES = 20_000


def to_pdf(text: str, title: str = "vibeaudit report") -> bytes:
    """US Letter pages of 9pt Courier, 66 lines each; characters outside Latin-1 become '?'."""
    lines = _wrap([title, ""] + text.splitlines(), 100)
    if len(lines) > MAX_PDF_LINES:
        lines = lines[:MAX_PDF_LINES - 1] + ["[truncated: report exceeded PDF line limit]"]
    per_page = 66
    pages = [lines[i:i + per_page] for i in range(0, len(lines), per_page)] or [[]]

    def esc(s: str) -> str:
        clean = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in s)
        return clean.encode("latin-1", "replace").decode("latin-1").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    objs: List[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>", b"", b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"]
    kids = []
    for page in pages:
        stream = "BT /F1 9 Tf 11 TL 50 752 Td " + " ".join(f"({esc(s)}) '" for s in page) + " ET"
        data = stream.encode("latin-1")
        objs.append(b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream")
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> "
                    b"/Contents %d 0 R >>" % len(objs))
        kids.append(len(objs))
    objs[1] = b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) + b"] /Count %d >>" % len(kids)
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for n, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % n + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref))
    return out.getvalue()
