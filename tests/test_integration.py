"""Integration test: run the full pipeline + report builder on a real file.

Run from the project folder:
    python tests/test_integration.py

This test builds a small real PDF in memory (using reportlab), runs the whole
pipeline, and renders the HTML report. It no longer depends on fake data.
"""

import io
import sys
from pathlib import Path


# Make sure "import core..." works no matter where the command is run from.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.pipeline import run_all  # noqa: E402
from core.context import FileContext  # noqa: E402
from report.builder import build_html_report  # noqa: E402


def _build_real_pdf() -> bytes:
    """Create a tiny but valid one-page PDF and return its bytes."""
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer)
    c.drawString(72, 720, "DocuTrace integration test")
    c.showPage()
    c.save()
    return buffer.getvalue()


def test_full_pipeline_to_html() -> None:
    """Run pipeline on a real PDF and generate an HTML report."""
    dummy = _build_real_pdf()

    # Run the full pipeline
    outcome = run_all(dummy, "integration-test.pdf")

    # Check pipeline output structure
    assert "context" in outcome
    assert "results" in outcome
    assert "assessment" in outcome

    context = outcome["context"]
    results = outcome["results"]
    assessment = outcome["assessment"]

    assert isinstance(context, FileContext)
    assert context.original_name == "integration-test.pdf"
    assert context.detected_format == "pdf"
    assert len(context.sha256) == 64

    assert isinstance(results, list)
    # validator + clamav + pdf + docx(skipped) + image(skipped)
    assert len(results) == 5
    modules = {r.module for r in results}
    assert "validator" in modules
    assert "pdf_analyzer" in modules

    validator = [r for r in results if r.module == "validator"][0]
    assert validator.status == "completed"

    pdf_result = [r for r in results if r.module == "pdf_analyzer"][0]
    assert pdf_result.status in ("completed", "partial")

    # Build HTML report
    html = build_html_report(context, results, assessment)

    assert isinstance(html, str)
    assert len(html) > 5000
    assert "<!DOCTYPE html>" in html
    assert "integration-test.pdf" in html
    assert context.sha256 in html
    assert "What this tool cannot prove" in html
    assert "PDF page count" in html

    print("Integration test passed: real pipeline -> HTML report works.")


def main() -> None:
    test_full_pipeline_to_html()
    print("All integration checks passed.")


if __name__ == "__main__":
    main()
