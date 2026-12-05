"""Tests for real report output (HTML, JSON, PDF).

Run from the project folder:
    python tests/test_pdf_report.py
"""

import io
import json
import sys
from dataclasses import asdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.pipeline import run_all  # noqa: E402
from report.builder import build_html_report  # noqa: E402
from report.pdf_builder import build_pdf_report  # noqa: E402


def _pdf_bytes() -> bytes:
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer)
    c.setTitle("Real Report Test")
    c.setAuthor("DocuTrace")
    c.drawString(72, 720, "Report test")
    c.showPage()
    c.save()
    return buffer.getvalue()


def test_reports_from_real_pipeline() -> None:
    outcome = run_all(_pdf_bytes(), "real-report.pdf")
    context = outcome["context"]
    results = outcome["results"]
    assessment = outcome["assessment"]

    # HTML
    html = build_html_report(context, results, assessment)
    assert "<!DOCTYPE html>" in html
    assert context.sha256 in html
    assert "real-report.pdf" in html
    assert "PDF page count" in html
    assert "No findings were produced" not in html or results

    # JSON must round-trip with nested dataclasses converted.
    payload = {
        "context": {
            "original_name": context.original_name,
            "detected_format": context.detected_format,
            "sha256": context.sha256,
            "size": context.size,
        },
        "results": [asdict(r) for r in results],
        "assessment": asdict(assessment),
    }
    text = json.dumps(payload, indent=2, default=str)
    restored = json.loads(text)
    assert restored["context"]["sha256"] == context.sha256
    assert isinstance(restored["results"], list) and restored["results"]

    # PDF
    pdf = build_pdf_report(context, results, assessment)
    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000


def main() -> None:
    test_reports_from_real_pipeline()
    print("[ok] test_reports_from_real_pipeline")
    print("1 report check passed.")


if __name__ == "__main__":
    main()
