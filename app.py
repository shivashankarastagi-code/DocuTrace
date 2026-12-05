"""DocuTrace — Streamlit front-end.

Run from the project folder:
    streamlit run app.py

What this file does
-------------------
- Shows a title, a short privacy notice, and a file uploader.
- When the user clicks "Analyze", it runs the real pipeline and stores the
  results in st.session_state so they don't disappear when the user clicks
  other widgets (expanders, download buttons, etc.).
- Renders the results in the exact structure required:
  * coloured status banner
  * malware / integrity badges
  * findings grouped by category
  * evidence expanders
  * timestamp table
  * warnings & errors from failed modules
  * confidence notes
  * "What this tool cannot prove" section
- Provides three download buttons: HTML report, JSON export, and PDF report.

No JavaScript, no localStorage, no forms — just plain Streamlit widgets.
"""

import json
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import streamlit as st

# Make sure "import core..." works when running from any folder.
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import settings
from core.pipeline import run_all
from core.schema import Assessment, Evidence, Finding, ModuleResult
from report.builder import build_html_report
from report.pdf_builder import build_pdf_report


# ----------------------------------------------------------------------
# Page configuration — must be the first Streamlit call.
# ----------------------------------------------------------------------
st.set_page_config(
    page_title="DocuTrace",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# ----------------------------------------------------------------------
# Small helper functions — pure Python, easy to test in isolation.
# ----------------------------------------------------------------------
SEVERITY_COLOURS = {
    "info": "#3A86FF",      # blue
    "low": "#06D6A0",       # green
    "medium": "#FFB700",    # amber
    "high": "#EF476F",      # red
}

STATUS_COLOURS = {
    "No known threat detected": "#06D6A0",
    "Suspicious elements found": "#FFB700",
    "Known threat detected": "#EF476F",
    "Analysis incomplete": "#3A86FF",
    "Unable to determine": "#8D99AE",
}

MALWARE_BADGE = {
    "no_known_threat": ("No known threat", "#06D6A0"),
    "unknown": ("Unknown", "#8D99AE"),
    "detected": ("Known threat detected", "#EF476F"),
}

INTEGRITY_BADGE = {
    "none": ("No concern", "#06D6A0"),
    "low": ("Low concern", "#3A86FF"),
    "medium": ("Medium concern", "#FFB700"),
    "high": ("High concern", "#EF476F"),
}


def _severity_badge(severity: str) -> str:
    """Return a small coloured HTML badge for a severity."""
    colour = SEVERITY_COLOURS.get(severity, "#8D99AE")
    return (
        f"<span style='background:{colour};color:white;padding:2px 8px;"
        f"border-radius:999px;font-size:0.75rem;font-weight:600;'>"
        f"{severity.upper()}</span>"
    )


def _status_banner(status: str) -> None:
    """Draw the big coloured status banner at the top of the results."""
    colour = STATUS_COLOURS.get(status, "#8D99AE")
    st.markdown(
        f"""
        <div style='
            background:{colour};
            color:white;
            padding:1rem 1.5rem;
            border-radius:0.5rem;
            font-size:1.25rem;
            font-weight:600;
            text-align:center;
            margin-bottom:1rem;
        '>
            {status}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _dual_badges(assessment: Assessment) -> None:
    """Draw the two side-by-side badges: malware risk & integrity concern."""
    malware_label, malware_colour = MALWARE_BADGE[assessment.malware_risk]
    integrity_label, integrity_colour = INTEGRITY_BADGE[assessment.integrity_concern]

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(
            f"""
            <div style='
                background:{malware_colour};
                color:white;
                padding:0.75rem;
                border-radius:0.5rem;
                text-align:center;
                font-weight:600;
            '>
                Malware risk<br>{malware_label}
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            f"""
            <div style='
                background:{integrity_colour};
                color:white;
                padding:0.75rem;
                border-radius:0.5rem;
                text-align:center;
                font-weight:600;
            '>
                Integrity concern<br>{integrity_label}
            </div>
            """,
            unsafe_allow_html=True,
        )


def _evidence_table(evidence_list: list[Evidence]) -> None:
    """Render a single evidence row as a small table inside an expander."""
    if not evidence_list:
        st.caption("No evidence linked to this finding.")
        return

    for item in evidence_list:
        with st.expander(f"📎 {item.label}", expanded=False):
            st.markdown(f"**Source:** {item.source}")
            st.markdown(f"**Value:** `{item.value}`")
            st.markdown(f"**Editable by user:** {'Yes' if item.editable else 'No'}")
            st.markdown(f"**Verification:** {item.verification}")
            if item.can_prove:
                st.markdown(f"**Can prove:** {item.can_prove}")
            if item.cannot_prove:
                st.markdown(f"**Cannot prove:** {item.cannot_prove}")


def _render_findings_by_category(results: list[ModuleResult]) -> None:
    """Group all findings by category and render each group."""
    # Collect findings across all modules.
    by_category: dict[str, list[tuple[Finding, ModuleResult]]] = {}
    for result in results:
        for finding in result.findings:
            by_category.setdefault(finding.category, []).append((finding, result))

    category_order = ["malware", "integrity", "content", "metadata", "info"]
    category_labels = {
        "malware": "🦠 Malware",
        "integrity": "🔒 Integrity",
        "content": "📄 Content",
        "metadata": "🏷️ Metadata",
        "info": "ℹ️ Info",
    }

    for cat in category_order:
        if cat not in by_category:
            continue

        st.subheader(category_labels[cat])
        for finding, parent_result in by_category[cat]:
            # Finding card
            with st.container(border=True):
                cols = st.columns([0.08, 0.92])
                with cols[0]:
                    st.markdown(_severity_badge(finding.severity), unsafe_allow_html=True)
                with cols[1]:
                    st.markdown(f"**{finding.title}**")
                    st.caption(f"Module: {parent_result.module} • ID: {finding.id}")

                st.markdown(finding.detail)

                if finding.limitations:
                    st.markdown(f"**Limitations:** {finding.limitations}")

                # Evidence expander
                linked_evidence = [
                    item
                    for item in parent_result.evidence
                    if item.id in finding.evidence_ids
                ]
                if linked_evidence:
                    with st.expander("🔗 Linked evidence", expanded=False):
                        _evidence_table(linked_evidence)


def _render_timestamp_table(results: list[ModuleResult]) -> None:
    """Collect every evidence row that looks like a timestamp and show as a table."""
    timestamp_rows = []
    for result in results:
        for item in result.evidence:
            label_lower = item.label.lower()
            is_timestamp_label = any(
                keyword in label_lower
                for keyword in ["date", "time", "created", "modified"]
            )
            # Names such as "Last Modified By" are not timestamps.
            is_name_row = (
                "by" in label_lower
                and ("modified" in label_lower or "created" in label_lower)
            )
            if is_timestamp_label and not is_name_row:
                timestamp_rows.append(item)

    if not timestamp_rows:
        st.info("No timestamp evidence found.")
        return

    st.subheader("🕒 Timestamp evidence")
    st.markdown(
        "These values come from the file's metadata. They are **recorded values**, "
        "not verified events — users can edit most of them."
    )

    # Build a simple markdown table
    headers = ["Label", "Value", "Source", "Editable", "Verification", "Can prove", "Cannot prove"]
    rows = []
    for item in timestamp_rows:
        rows.append([
            item.label,
            str(item.value),
            item.source,
            "Yes" if item.editable else "No",
            item.verification,
            item.can_prove[:80] + "…" if len(item.can_prove) > 80 else item.can_prove,
            item.cannot_prove[:80] + "…" if len(item.cannot_prove) > 80 else item.cannot_prove,
        ])

    markdown = "| " + " | ".join(headers) + " |\n"
    markdown += "| " + " | ".join("---" for _ in headers) + " |\n"
    for row in rows:
        markdown += "| " + " | ".join(row) + " |\n"

    st.markdown(markdown, unsafe_allow_html=False)


def _render_warnings_and_errors(results: list[ModuleResult]) -> None:
    """Show warnings and errors from failed/partial modules."""
    has_warnings = any(r.warnings for r in results)
    has_errors = any(r.errors for r in results)

    if not has_warnings and not has_errors:
        return

    st.subheader("⚠️ Warnings & errors")

    for result in results:
        if result.warnings:
            with st.expander(f"Warnings from {result.module}", expanded=False):
                for w in result.warnings:
                    st.warning(w)

        if result.errors:
            with st.expander(f"Errors from {result.module}", expanded=True):
                for e in result.errors:
                    st.error(e)


def _render_confidence_and_limitations(assessment: Assessment) -> None:
    """Show confidence notes and the explicit 'cannot prove' section."""
    st.subheader("🎯 Confidence & limitations")

    st.markdown(f"**Overall confidence:** {assessment.confidence.upper()}")

    if assessment.confidence_notes:
        st.markdown("**Why confidence is not higher:**")
        for note in assessment.confidence_notes:
            st.markdown(f"- {note}")

    st.markdown("---")
    st.subheader("🚫 What this tool cannot prove")

    cannot_prove_items = []
    for result in st.session_state.get("results", []):
        for item in result.evidence:
            if item.cannot_prove:
                cannot_prove_items.append(f"{item.label}: {item.cannot_prove}")
        for finding in result.findings:
            if finding.limitations:
                cannot_prove_items.append(f"{finding.title}: {finding.limitations}")

    if cannot_prove_items:
        for item in cannot_prove_items:
            st.markdown(f"- {item}")
    else:
        st.markdown("_No specific limitations recorded._")


def _render_download_buttons(
    context_dict: dict,
    results: list[ModuleResult],
    assessment: Assessment,
) -> None:
    """Provide HTML, JSON, and PDF download buttons."""
    st.subheader("💾 Export")

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    # JSON export — everything serialisable. ``asdict`` converts nested
    # Evidence/Finding dataclasses into plain dictionaries.
    json_payload = {
        "context": context_dict,
        "results": [asdict(result) for result in results],
        "assessment": asdict(assessment),
    }
    json_text = json.dumps(json_payload, indent=2, default=str)

    st.download_button(
        label="Download JSON",
        data=json_text,
        file_name=f"doctrace-report-{timestamp}.json",
        mime="application/json",
        use_container_width=True,
    )

    # HTML report — generated by report/builder.py
    html_report = build_html_report(context_dict, results, assessment)

    st.download_button(
        label="Download HTML report",
        data=html_report,
        file_name=f"doctrace-report-{timestamp}.html",
        mime="text/html",
        use_container_width=True,
    )

    # PDF report — generated by report/pdf_builder.py
    try:
        pdf_report = build_pdf_report(context_dict, results, assessment)
        st.download_button(
            label="Download PDF report",
            data=pdf_report,
            file_name=f"doctrace-report-{timestamp}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
    except Exception as exc:  # noqa: BLE001
        # A PDF rendering problem must not hide the HTML/JSON exports.
        st.warning(f"PDF report could not be generated: {exc}")


# ----------------------------------------------------------------------
# Main app
# ----------------------------------------------------------------------
def main() -> None:
    st.title("🔍 DocuTrace")
    st.caption("Explainable security & forensic report for uploaded documents")

    # --- Privacy notice ---
    st.info(
        "**Privacy notice:** Files are processed locally in this container. "
        "No file content leaves your machine unless you explicitly enable "
        "external lookups (VirusTotal, LLM) in the configuration. "
        "Metadata dates are editable and are not verified events."
    )

    # --- File uploader ---
    uploaded = st.file_uploader(
        "Choose a file",
        type=["pdf", "docx", "jpg", "jpeg", "png"],
        accept_multiple_files=False,
        help=(
            f"Maximum {settings.max_upload_mb} MB. "
            "Supported: PDF, DOCX, JPEG, PNG."
        ),
    )

    analyse_clicked = st.button(
        "🔎 Analyze",
        type="primary",
        disabled=uploaded is None,
        use_container_width=True,
    )

    # --- Session state initialisation ---
    if "results" not in st.session_state:
        st.session_state.results = None
    if "assessment" not in st.session_state:
        st.session_state.assessment = None
    if "context" not in st.session_state:
        st.session_state.context = None

    # --- Run analysis when button clicked ---
    if analyse_clicked and uploaded is not None:
        file_bytes = uploaded.getvalue()
        with st.spinner("Analyzing… this may take a moment."):
            try:
                outcome = run_all(file_bytes, uploaded.name)
            except Exception as exc:  # noqa: BLE001
                # The pipeline is designed not to raise, but if something
                # truly unexpected happens we show a clear error instead of a
                # blank page or a traceback.
                st.error(f"Analysis failed unexpectedly: {type(exc).__name__}: {exc}")
                st.session_state.results = None
                st.session_state.assessment = None
                st.session_state.context = None
            else:
                st.session_state.results = outcome["results"]
                st.session_state.assessment = outcome["assessment"]
                ctx = outcome["context"]
                st.session_state.context = {
                    "original_name": ctx.original_name,
                    "detected_format": ctx.detected_format,
                    "sha256": ctx.sha256,
                    "size": ctx.size,
                }
                st.success("Analysis complete.")
                st.rerun()

    # --- Render results if present ---
    if st.session_state.results and st.session_state.assessment:
        results: list[ModuleResult] = st.session_state.results
        assessment: Assessment = st.session_state.assessment
        context: dict = st.session_state.context

        st.divider()

        # Status banner
        _status_banner(assessment.overall_status)

        # Dual badges
        _dual_badges(assessment)

        # Findings by category
        _render_findings_by_category(results)

        # Timestamp table
        st.divider()
        _render_timestamp_table(results)

        # Warnings & errors
        _render_warnings_and_errors(results)

        # Confidence & limitations
        st.divider()
        _render_confidence_and_limitations(assessment)

        # Recommended steps
        if assessment.recommended_steps:
            st.subheader("✅ Recommended next steps")
            for step in assessment.recommended_steps:
                st.markdown(f"- {step}")

        # Downloads
        st.divider()
        _render_download_buttons(context, results, assessment)

    else:
        st.markdown(
            "> Upload a file and click **Analyze** to see a report."
        )


if __name__ == "__main__":
    main()
