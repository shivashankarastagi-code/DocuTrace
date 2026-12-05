"""End-to-end pipeline tests for all four supported formats.

Run from the project folder:
    python tests/test_pipeline_formats.py

Each sample is built synthetically in a temporary folder. The test checks that
the real analyzers (not fake data) run and that an invalid upload is rejected.
"""

import io
import os
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.pipeline import run_all  # noqa: E402


TMP = tempfile.mkdtemp(prefix="doctrace-e2e-")


def _read(path: str) -> bytes:
    return Path(path).read_bytes()


def _result_for(outcome, module: str):
    return [r for r in outcome["results"] if r.module == module][0]


def _make_pdf(path: str) -> None:
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(path)
    c.setTitle("E2E PDF")
    c.drawString(72, 720, "pipeline pdf")
    c.showPage()
    c.save()


def _make_docx(path: str) -> None:
    from docx import Document

    doc = Document()
    doc.add_paragraph("pipeline docx")
    doc.core_properties.title = "E2E DOCX"
    doc.save(path)


def _make_image(path: str, fmt: str) -> None:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    image = Image.new("RGB", (24, 24), "green")
    if fmt == "PNG":
        info = PngInfo()
        info.add_text("Comment", "pipeline png")
        image.save(path, fmt, pnginfo=info)
    else:
        image.save(path, fmt)


def test_pdf_pipeline() -> None:
    path = os.path.join(TMP, "sample.pdf")
    _make_pdf(path)
    outcome = run_all(_read(path), "sample.pdf")

    assert _result_for(outcome, "validator").status == "completed"
    assert _result_for(outcome, "pdf_analyzer").status in ("completed", "partial")
    assert _result_for(outcome, "docx_analyzer").status == "skipped"
    assert _result_for(outcome, "image_analyzer").status == "skipped"
    assert outcome["context"].detected_format == "pdf"


def test_docx_pipeline() -> None:
    path = os.path.join(TMP, "sample.docx")
    _make_docx(path)
    outcome = run_all(_read(path), "sample.docx")

    assert _result_for(outcome, "validator").status == "completed"
    assert _result_for(outcome, "docx_analyzer").status in ("completed", "partial")
    assert _result_for(outcome, "pdf_analyzer").status == "skipped"
    assert outcome["context"].detected_format == "docx"

    docx_result = _result_for(outcome, "docx_analyzer")
    values = {ev.id: ev.value for ev in docx_result.evidence}
    assert values.get("docx.core.title") == "E2E DOCX"


def test_jpeg_pipeline() -> None:
    path = os.path.join(TMP, "sample.jpg")
    _make_image(path, "JPEG")
    outcome = run_all(_read(path), "sample.jpg")

    assert _result_for(outcome, "validator").status == "completed"
    assert _result_for(outcome, "image_analyzer").status in ("completed", "partial")
    assert _result_for(outcome, "pdf_analyzer").status == "skipped"
    assert outcome["context"].detected_format == "jpeg"


def test_png_pipeline() -> None:
    path = os.path.join(TMP, "sample.png")
    _make_image(path, "PNG")
    outcome = run_all(_read(path), "sample.png")

    assert _result_for(outcome, "validator").status == "completed"
    assert _result_for(outcome, "image_analyzer").status in ("completed", "partial")
    assert outcome["context"].detected_format == "png"


def test_invalid_pdf_extension_rejected() -> None:
    outcome = run_all(b"this is not a pdf at all", "fake.pdf")
    results = outcome["results"]

    # Only the validator should run; nothing is analyzed.
    assert len(results) == 1
    assert results[0].module == "validator"
    assert results[0].status == "failed"
    assert outcome["assessment"].overall_status == "Unable to determine"


def test_no_fake_modules_in_live_results() -> None:
    path = os.path.join(TMP, "live.pdf")
    _make_pdf(path)
    outcome = run_all(_read(path), "live.pdf")
    modules = {r.module for r in outcome["results"]}

    # Fake data used a "virustotal" module; the real pipeline never does.
    assert "virustotal" not in modules
    assert "fake" not in " ".join(modules).lower()


def main() -> None:
    checks = [
        test_pdf_pipeline,
        test_docx_pipeline,
        test_jpeg_pipeline,
        test_png_pipeline,
        test_invalid_pdf_extension_rejected,
        test_no_fake_modules_in_live_results,
    ]
    try:
        for check in checks:
            check()
            print(f"[ok] {check.__name__}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"{len(checks)} end-to-end format checks passed.")


if __name__ == "__main__":
    main()
