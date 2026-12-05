"""DocuTrace PDF report builder.

Why this file exists
--------------------
The UI already exports HTML and JSON. This module adds a shareable PDF export
built directly from the same ``FileContext``, ``ModuleResult`` and
``Assessment`` objects, so every report comes from genuine scan results.

Only one public function is exported:
    build_pdf_report(context, results, assessment) -> bytes

All user/file-derived text is escaped before it is placed into the PDF, so a
crafted filename or metadata value cannot inject reportlab markup.
"""

import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from core.context import FileContext
from core.schema import Assessment, ModuleResult


CATEGORY_LABELS = {
    "malware": "Security / Malware",
    "integrity": "Integrity",
    "content": "Content",
    "metadata": "Metadata",
    "info": "Informational",
}

CATEGORY_ORDER = ["malware", "integrity", "content", "metadata", "info"]


def _text(value: object, max_len: int = 4000) -> str:
    """Return escaped, length-limited text safe for a reportlab Paragraph."""
    if value is None:
        text = ""
    else:
        text = str(value)
    if len(text) > max_len:
        text = text[:max_len] + " ... (truncated)"
    return escape(text)


def _context_dict(context: FileContext | dict) -> dict:
    """Normalise a FileContext or dict into the values the report needs."""
    if isinstance(context, FileContext):
        return {
            "original_name": context.original_name,
            "detected_format": context.detected_format,
            "sha256": context.sha256,
            "size": context.size,
        }
    return dict(context)


def _build_styles() -> dict[str, ParagraphStyle]:
    """Create the paragraph styles used in the report."""
    base = getSampleStyleSheet()

    return {
        "title": ParagraphStyle(
            "DocuTraceTitle",
            parent=base["Title"],
            fontSize=20,
            leading=24,
            spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "DocuTraceSubtitle",
            parent=base["Normal"],
            textColor=colors.HexColor("#555566"),
            fontSize=9,
            leading=12,
            spaceAfter=12,
        ),
        "h1": ParagraphStyle(
            "DocuTraceH1",
            parent=base["Heading1"],
            fontSize=14,
            leading=18,
            spaceBefore=12,
            spaceAfter=6,
            textColor=colors.HexColor("#1a1a2e"),
        ),
        "h2": ParagraphStyle(
            "DocuTraceH2",
            parent=base["Heading2"],
            fontSize=11,
            leading=14,
            spaceBefore=8,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "DocuTraceBody",
            parent=base["BodyText"],
            fontSize=9,
            leading=12,
            alignment=TA_LEFT,
            spaceAfter=4,
        ),
        "small": ParagraphStyle(
            "DocuTraceSmall",
            parent=base["BodyText"],
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#555566"),
        ),
        "mono": ParagraphStyle(
            "DocuTraceMono",
            parent=base["BodyText"],
            fontName="Courier",
            fontSize=7.5,
            leading=9,
            spaceAfter=2,
        ),
    }


def _kv_table(rows: list[tuple[str, str]], styles: dict) -> Table:
    """Build a two-column key/value table."""
    table = Table(
        [
            [
                Paragraph(f"<b>{_text(label)}</b>", styles["body"]),
                Paragraph(value, styles["body"]),
            ]
            for label, value in rows
        ],
        colWidths=[45 * mm, None],
    )
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f5f7fa")),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _human_size(size: int) -> str:
    """Format a byte count in a readable way."""
    if size < 1024:
        return f"{size} bytes"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB ({size} bytes)"
    return f"{size / (1024 * 1024):.2f} MB ({size} bytes)"


def build_pdf_report(
    context: FileContext | dict,
    results: list[ModuleResult],
    assessment: Assessment,
) -> bytes:
    """Render a complete PDF report and return the raw bytes.

    Args:
        context: FileContext or dict describing the uploaded file.
        results: Analyzer results from the pipeline.
        assessment: Combined risk assessment.

    Returns:
        PDF file content as ``bytes``.
    """
    ctx = _context_dict(context)
    styles = _build_styles()
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"DocuTrace Report - {ctx.get('original_name', 'file')}",
        author="DocuTrace",
    )

    story: list = []

    # ---------------- Header ----------------
    story.append(Paragraph("DocuTrace Analysis Report", styles["title"]))
    story.append(
        Paragraph(
            f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
            "&middot; Explainable file security and forensic analysis",
            styles["subtitle"],
        )
    )

    # ---------------- File details ----------------
    story.append(Paragraph("File details", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("File name", _text(ctx.get("original_name", "(unknown)"))),
                (
                    "Detected format",
                    _text(str(ctx.get("detected_format", "unknown")).upper()),
                ),
                ("File size", _text(_human_size(int(ctx.get("size", 0) or 0)))),
                ("SHA-256", _text(ctx.get("sha256", "(not available)"))),
            ],
            styles,
        )
    )

    # ---------------- Assessment summary ----------------
    story.append(Paragraph("Assessment summary", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Overall status", _text(assessment.overall_status)),
                (
                    "Security / malware risk",
                    _text(assessment.malware_risk.replace("_", " ").title()),
                ),
                (
                    "Integrity concern",
                    _text(assessment.integrity_concern.title()),
                ),
                ("Confidence", _text(assessment.confidence.upper())),
            ],
            styles,
        )
    )

    # ---------------- Findings by category ----------------
    story.append(Paragraph("Findings", styles["h1"]))

    any_findings = False
    for category in CATEGORY_ORDER:
        category_findings = [
            (finding, result)
            for result in results
            for finding in result.findings
            if finding.category == category
        ]
        if not category_findings:
            continue

        any_findings = True
        story.append(
            Paragraph(
                _text(CATEGORY_LABELS.get(category, category.title())),
                styles["h2"],
            )
        )

        for finding, result in category_findings:
            story.append(
                Paragraph(
                    f"<b>[{_text(finding.severity.upper())}] "
                    f"{_text(finding.title)}</b>",
                    styles["body"],
                )
            )
            story.append(
                Paragraph(
                    f"{_text(finding.detail)} "
                    f"<i>(module: {_text(result.module)}, id: "
                    f"{_text(finding.id)})</i>",
                    styles["body"],
                )
            )
            if finding.limitations:
                story.append(
                    Paragraph(
                        f"<b>Limitation:</b> {_text(finding.limitations)}",
                        styles["small"],
                    )
                )
            story.append(Spacer(1, 3))

    if not any_findings:
        story.append(
            Paragraph("No findings were produced by the analyzers.", styles["body"])
        )

    # ---------------- Analysis status ----------------
    story.append(Paragraph("Analysis status", styles["h1"]))
    status_rows = [
        (
            result.module,
            Paragraph(
                f"{_text(result.status)} "
                f"({len(result.evidence)} evidence row(s), "
                f"{len(result.findings)} finding(s))",
                styles["body"],
            ),
        )
        for result in results
    ]
    status_table = Table(
        [
            [
                Paragraph("<b>Module</b>", styles["body"]),
                Paragraph("<b>Status</b>", styles["body"]),
            ]
        ]
        + [
            [Paragraph(_text(module), styles["body"]), value]
            for module, value in status_rows
        ],
        colWidths=[55 * mm, None],
    )
    status_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f6")),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(status_table)

    # ---------------- Warnings and errors ----------------
    warnings = [
        (result.module, message)
        for result in results
        for message in result.warnings
    ]
    errors = [
        (result.module, message)
        for result in results
        for message in result.errors
    ]

    if warnings or errors:
        story.append(Paragraph("Warnings and errors", styles["h1"]))
        for module, message in warnings:
            story.append(
                Paragraph(
                    f"<b>Warning ({_text(module)}):</b> {_text(message)}",
                    styles["body"],
                )
            )
        for module, message in errors:
            story.append(
                Paragraph(
                    f"<b>Error ({_text(module)}):</b> {_text(message)}",
                    styles["body"],
                )
            )

    # ---------------- Confidence notes ----------------
    if assessment.confidence_notes:
        story.append(Paragraph("Confidence notes", styles["h1"]))
        for note in assessment.confidence_notes:
            story.append(Paragraph(f"&bull; {_text(note)}", styles["body"]))

    # ---------------- Limitations ----------------
    story.append(PageBreak())
    story.append(Paragraph("What this tool cannot prove", styles["h1"]))
    story.append(
        Paragraph(
            "DocuTrace reports evidence, not verdicts. The limitations below "
            "apply to this report.",
            styles["body"],
        )
    )

    limitations: list[str] = []
    for result in results:
        for evidence in result.evidence:
            if evidence.cannot_prove:
                limitations.append(
                    f"{evidence.label}: {evidence.cannot_prove}"
                )
        for finding in result.findings:
            if finding.limitations and finding.limitations not in limitations:
                limitations.append(finding.limitations)

    if limitations:
        for item in limitations:
            story.append(Paragraph(f"&bull; {_text(item)}", styles["body"]))
    else:
        story.append(
            Paragraph("No specific limitations were recorded.", styles["body"])
        )

    story.append(
        Paragraph(
            "This tool never claims a file is 100% safe. A clean scan only "
            "means no known signature matched. Metadata can be edited and "
            "does not prove who created or changed a file, or when.",
            styles["small"],
        )
    )

    # ---------------- Recommendations ----------------
    story.append(Paragraph("Recommended next steps", styles["h1"]))
    if assessment.recommended_steps:
        for step in assessment.recommended_steps:
            story.append(Paragraph(f"&bull; {_text(step)}", styles["body"]))
    else:
        story.append(
            Paragraph("No specific recommendations were generated.", styles["body"])
        )

    doc.build(story)
    return buffer.getvalue()


# ----------------------------------------------------------------------
# Self-test when run directly.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    from pathlib import Path

    from core.context import FileContext
    from report.pdf_builder import build_pdf_report

    out_path = Path(__file__).resolve().parent / "test_report.pdf"
    demo_context = FileContext(
        path="",
        original_name="demo.pdf",
        sha256="a" * 64,
        detected_format="pdf",
        size=2048,
    )
    demo = Assessment(
        malware_risk="unknown",
        integrity_concern="none",
        overall_status="Analysis incomplete",
        confidence="low",
        confidence_notes=["Antivirus scan failed in this self-test."],
        recommended_steps=["Run with ClamAV for a complete scan."],
    )
    out_path.write_bytes(build_pdf_report(demo_context, [], demo))
    print(f"Test PDF written to {out_path}")
