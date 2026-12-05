"""Tests for report/builder.py.

Run from the project folder:
    python tests/test_report.py
"""

import sys
from pathlib import Path


# Make sure "import core..." works no matter where the command is run from.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.fake_data import make_fake_results  # noqa: E402
from core.context import FileContext  # noqa: E402
from report.builder import build_html_report  # noqa: E402


def test_build_html_report_returns_string() -> None:
    """build_html_report returns a non-empty HTML string."""
    fake = make_fake_results()
    context = FileContext(
        path="/tmp/test.pdf",
        original_name="test.pdf",
        sha256="a" * 64,
        detected_format="pdf",
        size=1024,
    )

    html = build_html_report(context, fake["results"], fake["assessment"])

    assert isinstance(html, str)
    assert len(html) > 1000
    assert "<!DOCTYPE html>" in html
    assert "<html" in html
    assert "</html>" in html
    assert "test.pdf" in html
    assert "a" * 64 in html


def test_build_html_report_with_dict_context() -> None:
    """build_html_report accepts a plain dict for context."""
    fake = make_fake_results()
    context_dict = {
        "original_name": "dict-test.docx",
        "detected_format": "docx",
        "sha256": "b" * 64,
        "size": 2048,
    }

    html = build_html_report(context_dict, fake["results"], fake["assessment"])

    assert "dict-test.docx" in html
    assert "b" * 64 in html


def test_html_contains_key_sections() -> None:
    """The rendered HTML contains all required sections."""
    fake = make_fake_results()
    context = FileContext(
        path="/tmp/test.pdf",
        original_name="section-test.pdf",
        sha256="c" * 64,
        detected_format="pdf",
        size=4096,
    )

    html = build_html_report(context, fake["results"], fake["assessment"])

    # Overall assessment
    assert "Overall Assessment" in html
    assert "Suspicious elements found" in html

    # Dual badges
    assert "Malware risk" in html
    assert "No known threat" in html
    assert "Integrity concern" in html
    assert "Medium concern" in html

    # Antivirus section
    assert "Antivirus" in html
    assert "Clamav Scan" in html
    assert "Virustotal" in html

    # Findings by category
    assert "Malware" in html
    assert "Integrity" in html
    assert "Content" in html
    assert "Metadata" in html
    assert "Info" in html

    # Specific findings from fake data
    assert "Embedded JavaScript" in html
    assert "Creation date is missing" in html
    assert "No known malware signatures" in html

    # Timestamp table
    assert "Timestamp Evidence" in html
    assert "PDF modification date" in html

    # Warnings & errors
    assert "Warnings &amp; Errors" in html or "Warnings & Errors" in html
    assert "request timed out" in html.lower()

    # Confidence & limitations
    assert "Confidence &amp; Limitations" in html or "Confidence & Limitations" in html
    assert "What this tool cannot prove" in html

    # Recommended steps
    assert "Recommended Next Steps" in html
    assert "JavaScript" in html

    # Footer disclaimer - the text says we NEVER claim these things
    assert "never claims a file is" in html.lower()
    assert "Metadata dates are editable" in html


def main() -> None:
    checks = [
        test_build_html_report_returns_string,
        test_build_html_report_with_dict_context,
        test_html_contains_key_sections,
    ]

    for check in checks:
        check()
        print(f"[ok] {check.__name__}")

    print(f"\n{len(checks)} report builder checks passed.")


if __name__ == "__main__":
    main()
