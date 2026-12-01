"""txt, docx and pdf reports: valid files with the findings in them."""
import io
import zipfile

from vibeaudit import Options, scan
from vibeaudit.report import write_report


def _res(tmp_path):
    (tmp_path / "app.py").write_text("import os\ndef run(c):\n    os.system('ls ' + c)\n", encoding="utf-8")
    return scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False))


def test_txt_docx_pdf(tmp_path):
    res = _res(tmp_path)
    for fmt in ("txt", "docx", "pdf"):
        write_report(res, fmt, str(tmp_path / f"out.{fmt}"))
    assert "BE002" in (tmp_path / "out.txt").read_text(encoding="utf-8")
    with zipfile.ZipFile(io.BytesIO((tmp_path / "out.docx").read_bytes())) as z:
        assert "BE002" in z.read("word/document.xml").decode("utf-8")
    pdf = (tmp_path / "out.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF") and b"BE002" in pdf
