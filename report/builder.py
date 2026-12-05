"""DocuTrace HTML report builder.

Why this file exists
--------------------
The Streamlit UI needs to offer a polished, self-contained HTML report that
users can download and share. Jinja2 renders a template with the same data
structures the UI uses (context, results, assessment).

This module exports one function:
    build_html_report(context, results, assessment) -> str

The template lives at report/templates/report.html.j2.
"""

from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.schema import Assessment, ModuleResult
from core.context import FileContext


# ----------------------------------------------------------------------
# Jinja2 environment — created once at import time.
# ----------------------------------------------------------------------
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "htm", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)

# The template adds a few custom filters; we register them here.
def _jinja_round(value: float, precision: int = 1) -> float:
    """Round a number to ``precision`` decimal places."""
    return round(value, precision)


_jinja_env.filters["round"] = _jinja_round


def _status_colour(status: str) -> str:
    """Map assessment status to a CSS colour."""
    colours = {
        "No known threat detected": "#06D6A0",
        "Suspicious elements found": "#FFB700",
        "Known threat detected": "#EF476F",
        "Analysis incomplete": "#3A86FF",
        "Unable to determine": "#8D99AE",
    }
    return colours.get(status, "#8D99AE")


def _malware_badge(risk: str) -> tuple[str, str]:
    """Return (label, colour) for malware risk."""
    mapping = {
        "no_known_threat": ("No known threat", "#06D6A0"),
        "unknown": ("Unknown", "#8D99AE"),
        "detected": ("Known threat detected", "#EF476F"),
    }
    return mapping.get(risk, ("Unknown", "#8D99AE"))


def _integrity_badge(concern: str) -> tuple[str, str]:
    """Return (label, colour) for integrity concern."""
    mapping = {
        "none": ("No concern", "#06D6A0"),
        "low": ("Low concern", "#3A86FF"),
        "medium": ("Medium concern", "#FFB700"),
        "high": ("High concern", "#EF476F"),
    }
    return mapping.get(concern, ("Unknown", "#8D99AE"))


# ----------------------------------------------------------------------
# Public function
# ----------------------------------------------------------------------
def build_html_report(
    context: FileContext | dict[str, Any],
    results: list[ModuleResult],
    assessment: Assessment,
) -> str:
    """Render the HTML report.

    Args:
        context: FileContext or dict with keys
            original_name, detected_format, sha256, size.
        results: list of ModuleResult from the pipeline.
        assessment: Assessment from the pipeline.

    Returns:
        Complete HTML document as a string.
    """
    # Normalise context to a plain dict for the template.
    if isinstance(context, FileContext):
        context_dict = {
            "original_name": context.original_name,
            "detected_format": context.detected_format,
            "sha256": context.sha256,
            "size": context.size,
        }
    else:
        context_dict = dict(context)

    # Derived values for the template.
    malware_label, malware_colour = _malware_badge(assessment.malware_risk)
    integrity_label, integrity_colour = _integrity_badge(assessment.integrity_concern)
    status_colour = _status_colour(assessment.overall_status)

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    template = _jinja_env.get_template("report.html.j2")
    html = template.render(
        context=context_dict,
        results=results,
        assessment=assessment,
        scan_time=scan_time,
        malware_label=malware_label,
        malware_colour=malware_colour,
        integrity_label=integrity_label,
        integrity_colour=integrity_colour,
        status_colour=status_colour,
    )
    return html


# ----------------------------------------------------------------------
# Self-test when run directly.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path

    # Make imports work when running from project root.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

    from core.fake_data import make_fake_results
    from core.context import FileContext

    fake = make_fake_results()
    context = FileContext(
        path="/tmp/fake.pdf",
        original_name="demo-report.pdf",
        sha256="a" * 64,
        detected_format="pdf",
        size=12345,
    )

    html = build_html_report(context, fake["results"], fake["assessment"])

    out_path = Path(__file__).resolve().parent / "test_report.html"
    out_path.write_text(html, encoding="utf-8")
    print(f"Test report written to {out_path} ({len(html)} bytes)")
    print("Open it in a browser to verify rendering.")
