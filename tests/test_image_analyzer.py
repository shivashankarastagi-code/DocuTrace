"""
tests/test_image_analyzer.py
============================

Pytest tests for analyzers/image_analyzer.py, run against the synthetic
corpus created by tests/make_corpus.py.

Each test builds a FileContext pointing at one corpus file, calls
image_analyzer.analyze(ctx), and checks the expected evidence / findings.

Run from the DocuTrace project folder:
    pytest tests/test_image_analyzer.py

These tests are self-contained: they do not import M3's ClamAV module or any
other teammate's code.  They test this module ALONE, as the shared contract
requires.
"""

from __future__ import annotations

from pathlib import Path
import sys

# Make the DocuTrace project root importable so we can import core and
# analyzers regardless of the working directory pytest is launched from.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.context import FileContext  # noqa: E402
from analyzers.image_analyzer import analyze  # noqa: E402

# ---------------------------------------------------------------------------
# Helper to build a FileContext for a corpus file
# ---------------------------------------------------------------------------

CORPUS_DIR = PROJECT_ROOT / "tests" / "corpus"


def ctx_for(filename: str, detected_format: str) -> FileContext:
    """Build a FileContext pointing at a corpus file.

    Plain language: packages the path, display name, detected format, and size
    of a corpus file so the analyzer can open it.  sha256 is a placeholder
    (the real validator fills it in); the analyzer never trusts the filename.
    """
    path = CORPUS_DIR / filename
    size = path.stat().st_size if path.exists() else 0
    return FileContext(
        path=str(path),
        original_name=filename,          # display only, never trusted
        sha256="placeholder-sha256",
        detected_format=detected_format,
        size=size,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_photo_exif_jpeg_reports_gps_and_software():
    """photo_exif.jpg should yield completed status with GPS and software findings."""
    ctx = ctx_for("photo_exif.jpg", "jpeg")
    result = analyze(ctx)

    # The file opened fine and we could read its EXIF.
    assert result.status == "completed", f"expected completed, got {result.status}: {result.errors}"
    assert result.errors == [], f"expected no errors, got {result.errors}"

    # Evidence: dimensions + camera + dates + software + GPS.
    evidence_ids = {e.id for e in result.evidence}
    assert "image.jpeg.dimensions" in evidence_ids
    assert "image.jpeg.exif.camera" in evidence_ids
    assert "image.jpeg.exif.dates" in evidence_ids
    assert "image.jpeg.exif.software" in evidence_ids
    assert "image.jpeg.exif.gps" in evidence_ids

    # Findings: GPS present (low) and Software field (info).
    finding_ids = {f.id for f in result.findings}
    assert "image.jpeg.gps_present" in finding_ids
    gps = next(f for f in result.findings if f.id == "image.jpeg.gps_present")
    assert gps.severity == "low"
    assert "GPS" in gps.detail

    assert "image.jpeg.software_editor" in finding_ids
    software = next(f for f in result.findings if f.id == "image.jpeg.software_editor")
    assert software.severity in ("info", "low")
    # Software field must not claim the image was altered.
    assert "does NOT prove" in software.detail or "not prove" in software.detail.lower()


def test_photo_stripped_jpeg_reports_no_exif():
    """photo_stripped.jpg should yield completed status with a no-EXIF info finding."""
    ctx = ctx_for("photo_stripped.jpg", "jpeg")
    result = analyze(ctx)

    assert result.status == "completed", f"expected completed, got {result.status}: {result.errors}"
    assert result.errors == [], f"expected no errors, got {result.errors}"

    evidence_ids = {e.id for e in result.evidence}
    assert "image.jpeg.exif_present" in evidence_ids
    exif_ev = next(e for e in result.evidence if e.id == "image.jpeg.exif_present")
    assert exif_ev.value is False

    finding_ids = {f.id for f in result.findings}
    assert "image.jpeg.no_exif" in finding_ids
    no_exif = next(f for f in result.findings if f.id == "image.jpeg.no_exif")
    assert no_exif.severity == "info"
    # Missing metadata must not be called proof of tampering.
    assert "NOT proof" in no_exif.detail


def test_png_text_reports_chunks_and_metadata():
    """png_text.png should list chunk types and read tEXt metadata."""
    ctx = ctx_for("png_text.png", "png")
    result = analyze(ctx)

    assert result.status == "completed", f"expected completed, got {result.status}: {result.errors}"
    assert result.errors == [], f"expected no errors, got {result.errors}"

    evidence_ids = {e.id for e in result.evidence}
    assert "image.png.chunks" in evidence_ids
    chunks_ev = next(e for e in result.evidence if e.id == "image.png.chunks")
    # The hand-written PNG has IHDR, two tEXt, IDAT, IEND.
    assert "IHDR" in chunks_ev.value
    assert "tEXt" in chunks_ev.value
    assert "IDAT" in chunks_ev.value
    assert "IEND" in chunks_ev.value

    assert "image.png.dimensions" in evidence_ids
    dims_ev = next(e for e in result.evidence if e.id == "image.png.dimensions")
    assert dims_ev.value["width"] == 100
    assert dims_ev.value["height"] == 100

    assert "image.png.text_metadata" in evidence_ids
    finding_ids = {f.id for f in result.findings}
    assert "image.png.text_metadata_present" in finding_ids


def test_mismatch_png_as_pdf_parses_as_png():
    """mismatch_png_as_pdf.pdf is really a PNG; with detected_format='png' it parses."""
    ctx = ctx_for("mismatch_png_as_pdf.pdf", "png")
    result = analyze(ctx)

    assert result.status == "completed", f"expected completed, got {result.status}: {result.errors}"
    assert result.errors == [], f"expected no errors, got {result.errors}"

    evidence_ids = {e.id for e in result.evidence}
    assert "image.png.chunks" in evidence_ids
    chunks_ev = next(e for e in result.evidence if e.id == "image.png.chunks")
    assert "IHDR" in chunks_ev.value
    assert "IDAT" in chunks_ev.value
    assert "IEND" in chunks_ev.value

    # The file content is PNG despite the .pdf extension; our chunk parser reads it.
    assert "image.png.dimensions" in evidence_ids


def test_corrupted_image_returns_failed():
    """A non-image file given as jpeg should return status='failed' with an error."""
    # Point at a real non-image corpus file (clean.pdf) with format jpeg.
    ctx = ctx_for("clean.pdf", "jpeg")
    result = analyze(ctx)

    assert result.status == "failed", f"expected failed, got {result.status}"
    assert len(result.errors) > 0, "expected at least one error message"
    assert len(result.evidence) == 0
    assert len(result.findings) == 0


def test_missing_file_returns_failed():
    """A path that does not exist should return status='failed' with an error."""
    ctx = FileContext(
        path=str(CORPUS_DIR / "does_not_exist.jpg"),
        original_name="does_not_exist.jpg",
        sha256="placeholder-sha256",
        detected_format="jpeg",
        size=0,
    )
    result = analyze(ctx)

    assert result.status == "failed", f"expected failed, got {result.status}"
    assert len(result.errors) > 0, "expected at least one error message"


def test_unsupported_format_returns_skipped():
    """An unsupported format (e.g. bmp) should return status='skipped'."""
    ctx = ctx_for("photo_exif.jpg", "bmp")
    result = analyze(ctx)

    assert result.status == "skipped", f"expected skipped, got {result.status}"
    assert len(result.warnings) > 0, "expected a warning about unsupported format"
