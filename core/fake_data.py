"""Fake analysis results used while the real analyzers are being built.

Why this file exists
--------------------
The UI and the report need realistic data before the PDF, DOCX, image,
ClamAV and VirusTotal modules exist. This module produces a small, believable
set of results that follows the shared contract in ``core/schema.py``.

The data covers the cases the UI must handle:
- a completed antivirus scan with no known signatures
- a PDF with a medium-severity JavaScript finding
- a timestamp evidence row that a user can easily edit
- an info-level finding about missing metadata
- a module that failed with an error message

Everything here is fake. It must never be presented as a real scan.
"""

from core.schema import Assessment, Evidence, Finding, ModuleResult


FAKE_DATA_NOTICE = (
    "Demo data: these results come from core/fake_data.py, not from a real "
    "scan of your file. Replace them with pipeline output once the analyzer "
    "modules are ready."
)


def make_fake_results() -> dict:
    """Build fake analysis results for the UI.

    Returns:
        A dictionary with two keys:
        - ``"results"``: a list of ModuleResult objects
        - ``"assessment"``: one Assessment object

    The return value is shaped this way so the future pipeline can hand the
    same pieces to the UI and the HTML report.
    """

    # ------------------------------------------------------------------
    # Module 1: a completed antivirus scan with no matching signatures.
    # "No known threat" is not the same as "safe", so the wording is careful.
    # ------------------------------------------------------------------
    clamav_result = ModuleResult(
        module="clamav_scan",
        status="completed",
        evidence=[
            Evidence(
                id="clamav.scan.result",
                module="clamav_scan",
                label="ClamAV scan result",
                value="No malware signatures matched",
                source="ClamAV daemon (clamd)",
                editable=False,
                verification="validated",
                can_prove=(
                    "The file did not match any signature in the ClamAV "
                    "database at the time of the scan."
                ),
                cannot_prove=(
                    "That the file is harmless. New or modified malware may "
                    "not have a signature yet."
                ),
            )
        ],
        findings=[
            Finding(
                id="clamav.no_known_threat",
                module="clamav_scan",
                category="malware",
                severity="info",
                title="No known malware signatures matched",
                detail=(
                    "ClamAV compared the file with its current signature "
                    "database and found no match. This means no known threat "
                    "was detected, not that the file has been proven harmless."
                ),
                evidence_ids=["clamav.scan.result"],
                limitations=(
                    "Antivirus signatures only cover threats that are already "
                    "known. New or modified malware can be missed."
                ),
            )
        ],
    )

    # ------------------------------------------------------------------
    # Module 2: a completed PDF inspection.
    # It contains three evidence rows and two findings:
    # one medium JavaScript finding and one info-level missing-metadata note.
    # ------------------------------------------------------------------
    pdf_result = ModuleResult(
        module="pdf_analyzer",
        status="completed",
        evidence=[
            Evidence(
                id="pdf.info.moddate",
                module="pdf_analyzer",
                label="PDF modification date (Info dictionary)",
                value="2024-03-11 09:42:00",
                source="PDF Info dictionary field /ModDate",
                editable=True,
                verification="recorded",
                can_prove=(
                    "This is the date value that the PDF software stored in "
                    "the file's Info dictionary."
                ),
                cannot_prove=(
                    "That the document was really changed on this date. "
                    "Anyone with a PDF editor can rewrite this field."
                ),
            ),
            Evidence(
                id="pdf.object.javascript",
                module="pdf_analyzer",
                label="Embedded JavaScript action",
                value="/JS action attached to /OpenAction",
                source="PDF catalog object",
                editable=True,
                verification="n/a",
                can_prove=(
                    "The PDF contains a script that a viewer may run when the "
                    "document is opened."
                ),
                cannot_prove=(
                    "What the script does or whether it is harmful. This tool "
                    "does not execute embedded code."
                ),
            ),
            Evidence(
                id="pdf.info.creationdate",
                module="pdf_analyzer",
                label="PDF creation date (Info dictionary)",
                value="(not found)",
                source="PDF Info dictionary field /CreationDate",
                editable=True,
                verification="n/a",
                can_prove=(
                    "The creation date field was absent from the Info "
                    "dictionary of this file."
                ),
                cannot_prove=(
                    "Why the field is missing, or whether the file was "
                    "modified. Many export tools simply leave it empty."
                ),
            ),
        ],
        findings=[
            Finding(
                id="pdf.javascript_action",
                module="pdf_analyzer",
                category="content",
                severity="medium",
                title="Embedded JavaScript action in the PDF",
                detail=(
                    "This PDF contains a JavaScript action that can run when "
                    "the document is opened. Many normal PDFs use scripts for "
                    "forms, calculations or navigation, so this alone does not "
                    "mean the file is malicious. It deserves attention because "
                    "scripts can also trigger actions the author did not "
                    "clearly describe."
                ),
                evidence_ids=["pdf.object.javascript"],
                limitations=(
                    "This tool identifies that a script exists but does not "
                    "run it. It cannot tell what the script does or whether "
                    "it is harmful."
                ),
            ),
            Finding(
                id="pdf.missing_creation_date",
                module="pdf_analyzer",
                category="metadata",
                severity="info",
                title="Creation date is missing from the PDF metadata",
                detail=(
                    "The PDF Info dictionary does not contain a creation date. "
                    "Some tools and export settings leave this field empty, so "
                    "a missing date is common and is not evidence of tampering. "
                    "It is listed for completeness only."
                ),
                evidence_ids=["pdf.info.creationdate"],
                limitations=(
                    "A missing value tells us only that the field is absent. "
                    "It does not explain why it is absent."
                ),
            ),
        ],
    )

    # ------------------------------------------------------------------
    # Module 3: a module that failed. The UI must show this honestly
    # instead of hiding it. A failed module lowers confidence because
    # part of the analysis did not run.
    # ------------------------------------------------------------------
    virustotal_result = ModuleResult(
        module="virustotal",
        status="failed",
        warnings=[
            "External reputation was not checked because the lookup failed."
        ],
        errors=[
            "VirusTotal lookup failed: request timed out after 10 seconds."
        ],
    )

    # ------------------------------------------------------------------
    # The overall assessment. Values must use the exact literals from
    # core/schema.py. The wording avoids absolute claims.
    # ------------------------------------------------------------------
    assessment = Assessment(
        malware_risk="no_known_threat",
        integrity_concern="medium",
        overall_status="Suspicious elements found",
        confidence="medium",
        confidence_notes=[
            "The antivirus result only covers threats known to the signature "
            "database at scan time.",
            "Metadata dates are recorded values that users can edit. They are "
            "not verified events.",
            "The external reputation lookup failed, so reputation was not "
            "part of this assessment.",
        ],
        recommended_steps=[
            "Open the PDF in a viewer that asks before running JavaScript, or "
            "disable JavaScript while viewing it.",
            "Treat metadata dates as clues, not as proof of when the document "
            "was created or changed.",
            "If you need an external reputation check, retry later or look up "
            "the SHA-256 hash manually.",
        ],
    )

    return {
        "results": [clamav_result, pdf_result, virustotal_result],
        "assessment": assessment,
    }


# Running this file directly prints the fake data. That is a quick way to
# inspect it without starting Streamlit:
#     python core/fake_data.py
if __name__ == "__main__":
    import pprint

    pprint.pprint(make_fake_results(), width=100)
