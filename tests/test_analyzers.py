"""Tests for the real PDF, DOCX, JPEG and PNG analyzers.

Run from the project folder:
    python tests/test_analyzers.py

Every sample is created synthetically inside a temporary folder and deleted
afterwards. No uploaded/external file is executed.
"""

import hashlib
import io
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from analyzers.docx_analyzer import analyze as docx_analyze  # noqa: E402
from analyzers.image_analyzer import analyze as image_analyze  # noqa: E402
from analyzers.pdf_analyzer import (  # noqa: E402
    _scan_pdf_structure,
    analyze as pdf_analyze,
)
from core.context import FileContext  # noqa: E402


CURRENT_DIR = tempfile.mkdtemp(prefix="doctrace-tests-")


def _ctx_for(path: str, original_name: str, fmt: str) -> FileContext:
    data = Path(path).read_bytes()
    return FileContext(
        path=path,
        original_name=original_name,
        sha256=hashlib.sha256(data).hexdigest(),
        detected_format=fmt,
        size=len(data),
    )


def _write(name: str, data: bytes) -> str:
    path = os.path.join(CURRENT_DIR, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def _finding_ids(result) -> set[str]:
    return {finding.id for finding in result.findings}


# ----------------------------------------------------------------------
# PDF
# ----------------------------------------------------------------------
def _make_pdf(path: str) -> None:
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(path)
    c.setTitle("Quarterly Report")
    c.setAuthor("Test Author")
    c.setSubject("Synthetic PDF")
    c.setCreator("DocuTrace Test")
    c.drawString(72, 720, "Hello from a real PDF")
    c.showPage()
    c.save()


def test_pdf_normal_metadata_and_pages() -> None:
    path = os.path.join(CURRENT_DIR, "normal.pdf")
    _make_pdf(path)
    result = pdf_analyze(_ctx_for(path, "normal.pdf", "pdf"))

    assert result.status in ("completed", "partial")
    labels = {ev.id: ev.value for ev in result.evidence}
    assert "pdf.info.title" in labels
    assert labels["pdf.info.title"] != "(not found)"
    assert "pdf.info.page_count" in labels
    assert str(labels["pdf.info.page_count"]) == "1"
    assert "pdf.info.pdf_version" in labels


def test_pdf_incremental_update_evidence() -> None:
    path = os.path.join(CURRENT_DIR, "incremental.pdf")
    _make_pdf(path)
    # Append an extra end-of-file marker to simulate an incremental update.
    with open(path, "ab") as f:
        f.write(b"\n%%EOF\n")

    result = pdf_analyze(_ctx_for(path, "incremental.pdf", "pdf"))
    assert "pdf.incremental_updates" in _finding_ids(result)


def test_pdf_javascript_attachment_and_link_detection() -> None:
    synthetic = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n"
        b"3 0 obj\n<< /Type /Filespec /F (payload.exe) "
        b"/EF << /F 4 0 R >> >>\nendobj\n"
        b"4 0 obj\n<< /Type /EmbeddedFile >>\nstream\nabc\nendstream\nendobj\n"
        b"5 0 obj\n<< /Type /Annot /A << /S /URI "
        b"/URI (http://example.com) >> >>\nendobj\n"
        b"trailer\n<<>>\n%%EOF\n%%EOF\n"
    )
    path = _write("synthetic.pdf", synthetic)

    structure = _scan_pdf_structure(path)
    assert structure["has_javascript"] is True
    assert structure["has_attachments"] is True
    assert structure["has_links"] is True
    assert structure["has_incremental_updates"] is True

    result = pdf_analyze(_ctx_for(path, "synthetic.pdf", "pdf"))
    ids = _finding_ids(result)
    assert "pdf.javascript_action" in ids
    assert "pdf.embedded_attachment" in ids
    assert "pdf.embedded_link" in ids
    assert "pdf.incremental_updates" in ids


# ----------------------------------------------------------------------
# DOCX
# ----------------------------------------------------------------------
def _make_docx(path: str) -> None:
    from docx import Document

    doc = Document()
    doc.add_paragraph("Hello DOCX")
    props = doc.core_properties
    props.title = "Contract Draft"
    props.author = "Test Author"
    props.subject = "Synthetic document"
    doc.save(path)


def _rewrite_zip(path: str, replacements: dict[str, bytes],
                 additions: dict[str, bytes]) -> None:
    """Rewrite a DOCX ZIP in place, replacing/adding parts."""
    with zipfile.ZipFile(path, "r") as zf:
        parts = {name: zf.read(name) for name in zf.namelist()}

    parts.update(replacements)
    parts.update(additions)

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts.items():
            zf.writestr(name, data)
    Path(path).write_bytes(buffer.getvalue())


def test_docx_core_properties() -> None:
    path = os.path.join(CURRENT_DIR, "normal.docx")
    _make_docx(path)
    result = docx_analyze(_ctx_for(path, "normal.docx", "docx"))

    assert result.status in ("completed", "partial")
    values = {ev.id: ev.value for ev in result.evidence}
    assert values.get("docx.core.creator") == "Test Author"
    assert values.get("docx.core.title") == "Contract Draft"
    assert "docx.core.created" in values


def test_docx_tracked_changes() -> None:
    path = os.path.join(CURRENT_DIR, "tracked.docx")
    _make_docx(path)

    with zipfile.ZipFile(path, "r") as zf:
        xml = zf.read("word/document.xml").decode("utf-8")

    tracked = (
        '<w:ins w:id="1" w:author="Tester" '
        'w:date="2020-01-01T00:00:00Z"><w:r><w:t>inserted</w:t></w:r>'
        "</w:ins>"
    )
    xml = xml.replace("</w:body>", tracked + "</w:body>")
    _rewrite_zip(path, {"word/document.xml": xml.encode("utf-8")}, {})

    result = docx_analyze(_ctx_for(path, "tracked.docx", "docx"))
    assert "docx.content.tracked_changes" in _finding_ids(result)


def test_docx_macro_project_detected() -> None:
    path = os.path.join(CURRENT_DIR, "macro.docx")
    _make_docx(path)
    _rewrite_zip(path, {}, {"word/vbaProject.bin": b"fake-macro-bytes"})

    result = docx_analyze(_ctx_for(path, "macro.docx", "docx"))
    assert "docx.security.macros_present" in _finding_ids(result)
    assert any(f.severity == "high" for f in result.findings)


# ----------------------------------------------------------------------
# Images
# ----------------------------------------------------------------------
def _make_jpeg(path: str, with_exif: bool) -> None:
    from PIL import Image

    image = Image.new("RGB", (32, 24), "orange")
    if with_exif:
        exif = Image.Exif()
        exif[271] = "TestCamera"                  # Make
        exif[272] = "TestModel"                   # Model
        exif[36867] = "2020:01:02 03:04:05"       # DateTimeOriginal
        image.save(path, "JPEG", exif=exif.tobytes())
    else:
        image.save(path, "JPEG")


def test_jpeg_with_exif() -> None:
    path = os.path.join(CURRENT_DIR, "with_exif.jpg")
    _make_jpeg(path, with_exif=True)
    result = image_analyze(_ctx_for(path, "with_exif.jpg", "jpeg"))

    exif_ids = [ev.id for ev in result.evidence if ev.id.startswith("image.jpeg.exif.")]
    assert exif_ids
    assert "image.jpeg.exif_present" not in exif_ids
    # Camera make/model and dates are recorded as evidence.
    assert "image.jpeg.exif.camera" in exif_ids
    assert "image.jpeg.exif.dates" in exif_ids
    # No GPS was added to the test JPEG, so no GPS finding.
    finding_ids = {f.id for f in result.findings}
    assert "image.jpeg.gps_present" not in finding_ids


def test_jpeg_without_exif() -> None:
    path = os.path.join(CURRENT_DIR, "no_exif.jpg")
    _make_jpeg(path, with_exif=False)
    result = image_analyze(_ctx_for(path, "no_exif.jpg", "jpeg"))

    presence = [ev for ev in result.evidence if ev.id == "image.jpeg.exif_present"]
    assert presence and presence[0].value is False
    assert "image.jpeg.no_exif" in _finding_ids(result)


def test_png_text_metadata_and_chunks() -> None:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    path = os.path.join(CURRENT_DIR, "meta.png")
    image = Image.new("RGB", (16, 16), "blue")
    info = PngInfo()
    info.add_text("Comment", "hello from PNG")
    info.add_text("Author", "DocuTrace Test")
    image.save(path, "PNG", pnginfo=info)

    result = image_analyze(_ctx_for(path, "meta.png", "png"))
    ids = {ev.id for ev in result.evidence}
    assert "image.png.chunks" in ids
    assert "image.png.text_metadata" in ids
    assert "image.png.text_metadata_present" in _finding_ids(result)


def main() -> None:
    checks = [
        test_pdf_normal_metadata_and_pages,
        test_pdf_incremental_update_evidence,
        test_pdf_javascript_attachment_and_link_detection,
        test_docx_core_properties,
        test_docx_tracked_changes,
        test_docx_macro_project_detected,
        test_jpeg_with_exif,
        test_jpeg_without_exif,
        test_png_text_metadata_and_chunks,
    ]
    try:
        for check in checks:
            check()
            print(f"[ok] {check.__name__}")
    finally:
        shutil.rmtree(CURRENT_DIR, ignore_errors=True)
    print(f"{len(checks)} analyzer checks passed.")


if __name__ == "__main__":
    main()
