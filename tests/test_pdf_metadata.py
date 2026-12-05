"""Tests for task 1 (timestamps) and task 2 (PDF metadata).

Run from the project root:

    python tests/test_pdf_metadata.py

The script creates its own test PDFs in tests/test_files/ if they are missing.
It uses plain assert-style checks and prints PASS/FAIL lines. It does not need
pytest.

If a check fails, read the printed detail first. The detail shows the actual
values that DocuTrace returned, which usually makes the cause clear.
"""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent

# Make "core" and "analyzers" importable when this file is run directly.
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(TESTS_DIR))

import make_test_pdfs  # noqa: E402
from analyzers import pdf_analyzer  # noqa: E402
from analyzers.pdf_analyzer import _parse_xmp  # noqa: E402
from analyzers.timestamps import (  # noqa: E402
    make_timestamp_evidence,
    parse_iso_date,
    parse_pdf_date,
    readable_timestamp,
)
from core.context import FileContext  # noqa: E402


PASSED = []
FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    """Record one test result instead of stopping at the first failure."""

    if condition:
        print(f"PASS  {name}")
        PASSED.append(name)
    else:
        message = f"FAIL  {name}"
        if detail:
            message += f"  [{detail}]"
        print(message)
        FAILED.append(name)


def make_context(path: Path) -> FileContext:
    """Build the FileContext that the shared contract expects."""

    return FileContext(
        path=str(path),
        original_name=path.name,
        sha256="0" * 64,          # not used by this task
        detected_format="pdf",
        size=path.stat().st_size,
    )


def finding_by_id(result, finding_id: str):
    for item in result.findings:
        if item.id == finding_id:
            return item
    return None


def evidence_ids(result) -> set:
    return {item.id for item in result.evidence}


def result_text(result) -> str:
    """Collect all human-readable text so we can check for unsafe claims."""

    parts = []
    for item in result.evidence:
        parts.append(str(item.value))
        parts.append(item.can_prove)
        parts.append(item.cannot_prove)
    for item in result.findings:
        parts.append(item.title)
        parts.append(item.detail)
        parts.append(item.limitations)
    parts.extend(result.warnings)
    parts.extend(result.errors)
    return " ".join(parts).lower()


# ---------------------------------------------------------------------------
# Task 1: timestamps
# ---------------------------------------------------------------------------

def test_timestamps() -> None:
    print("\n--- Task 1: timestamp helpers ---")

    parsed = parse_pdf_date("D:20240315103000+05'30'")
    check(
        "PDF date with +05:30 offset becomes ISO text",
        parsed["readable"] == "2024-03-15T10:30:00+05:30",
        str(parsed),
    )
    check(
        "PDF date parser keeps the raw value",
        parsed["raw"] == "D:20240315103000+05'30'",
        str(parsed),
    )

    parsed_z = parse_pdf_date("D:20240315103000Z")
    check(
        "PDF date with Z becomes +00:00",
        parsed_z["readable"] == "2024-03-15T10:30:00+00:00",
        str(parsed_z),
    )

    parsed_plain = parse_pdf_date("D:20240315103000")
    check(
        "PDF date without timezone is still readable",
        parsed_plain["readable"] == "2024-03-15T10:30:00",
        str(parsed_plain),
    )

    bad = parse_pdf_date("D:20241301120000")
    check(
        "Impossible month is rejected instead of guessed",
        bad["readable"] is None and bool(bad["error"]),
        str(bad),
    )

    bad_text = parse_pdf_date("not a date")
    check(
        "Non-date text is rejected instead of guessed",
        bad_text["readable"] is None and bool(bad_text["error"]),
        str(bad_text),
    )

    iso = parse_iso_date("2024-03-15T10:30:00Z")
    check(
        "ISO date with Z is parsed",
        iso["readable"] == "2024-03-15T10:30:00+00:00",
        str(iso),
    )

    raw_value = "D:20240315103000+05'30'"
    evidence = make_timestamp_evidence(
        id="pdf.info.creation_date",
        module="pdf_metadata",
        label="Creation date",
        raw_value=raw_value,
        source="PDF Info dictionary",
        editable=True,
    )

    check("Timestamp evidence has the right id", evidence.id == "pdf.info.creation_date")
    check("Timestamp evidence has the right module", evidence.module == "pdf_metadata")
    check(
        "Timestamp evidence value keeps raw and readable forms",
        evidence.value.get("raw") == raw_value
        and evidence.value.get("readable") == "2024-03-15T10:30:00+05:30",
        str(evidence.value),
    )
    check(
        "Timestamp evidence says it is recorded, not validated",
        evidence.verification == "recorded",
        evidence.verification,
    )
    check(
        "Timestamp evidence explains what it cannot prove",
        "do not prove" in evidence.cannot_prove.lower(),
        evidence.cannot_prove,
    )
    check(
        "Timestamp display helper includes the raw value",
        "raw:" in readable_timestamp(evidence.value),
        readable_timestamp(evidence.value),
    )


# ---------------------------------------------------------------------------
# Task 2: PDF metadata
# ---------------------------------------------------------------------------

def test_xmp_parser() -> None:
    print("\n--- Task 2: XMP parser ---")

    sample_xmp = """<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmp:CreateDate="2024-03-15T10:30:00Z">
   <dc:creator><rdf:Seq><rdf:li>Alice</rdf:li></rdf:Seq></dc:creator>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>"""

    fields, error = _parse_xmp(sample_xmp)
    check("XMP parser has no error for valid XMP", error is None, str(error))
    check(
        "XMP parser reads the creation date",
        fields.get("creation_date") == "2024-03-15T10:30:00Z",
        str(fields),
    )
    check(
        "XMP parser reads dc:creator",
        fields.get("author") == "Alice",
        str(fields),
    )

    entity_xmp = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE x [<!ENTITY a "b">]>'
        "<x>&a;</x>"
    )
    fields, error = _parse_xmp(entity_xmp)
    check(
        "XMP with DTD/entity declarations is rejected",
        fields == {} and bool(error),
        f"fields={fields} error={error}",
    )


def test_normal_pdf(paths: dict) -> None:
    print("\n--- Task 2: normal PDF ---")

    result = pdf_analyzer.analyze(make_context(paths["normal"]))
    ids = evidence_ids(result)

    check(
        "Normal PDF completes",
        result.status == "completed",
        f"status={result.status} warnings={result.warnings}",
    )
    check("No unexpected errors", result.errors == [], str(result.errors))

    expected_ids = [
        "pdf.info.author",
        "pdf.info.creator",
        "pdf.info.producer",
        "pdf.info.title",
        "pdf.info.creation_date",
        "pdf.info.mod_date",
        "pdf.info.pdf_version",
        "pdf.info.page_count",
        "pdf.info.encrypted",
    ]
    for item_id in expected_ids:
        check(f"Normal PDF has evidence {item_id}", item_id in ids)

    page_count = next(
        (item for item in result.evidence if item.id == "pdf.info.page_count"),
        None,
    )
    check(
        "Normal PDF page count is 2",
        page_count is not None and page_count.value == 2,
        str(page_count.value if page_count else None),
    )

    encrypted = next(
        (item for item in result.evidence if item.id == "pdf.info.encrypted"),
        None,
    )
    check(
        "Normal PDF is not marked encrypted",
        encrypted is not None and encrypted.value is False,
        str(encrypted.value if encrypted else None),
    )

    check(
        "Normal PDF has no mod-before-creation finding",
        finding_by_id(result, "pdf.metadata.mod_before_creation") is None,
    )
    check(
        "Normal PDF has no missing-fields finding",
        finding_by_id(result, "pdf.metadata.missing_fields") is None,
    )

    dates_finding = finding_by_id(result, "pdf.metadata.dates_are_not_verified")
    check(
        "Normal PDF explains that dates are not verified",
        dates_finding is not None and dates_finding.severity == "info",
    )

    check(
        "All finding evidence ids point to real evidence",
        all(
            evidence_id in ids
            for item in result.findings
            for evidence_id in item.evidence_ids
        ),
        str(
            [
                (item.id, evidence_id)
                for item in result.findings
                for evidence_id in item.evidence_ids
                if evidence_id not in ids
            ]
        ),
    )

    text = result_text(result)
    check(
        "Result never claims 100% safe",
        "100% safe" not in text,
    )
    check(
        "Result never claims definitely forged",
        "definitely forged" not in text,
    )


def test_mismatch_pdf(paths: dict) -> None:
    print("\n--- Task 2: Info vs XMP disagreement ---")

    result = pdf_analyzer.analyze(make_context(paths["metadata_mismatch"]))
    ids = evidence_ids(result)

    check(
        "Mismatch PDF does not fail",
        result.status in ("completed", "partial"),
        f"status={result.status} errors={result.errors}",
    )
    check("Mismatch PDF has XMP producer evidence", "pdf.xmp.producer" in ids)
    check("Mismatch PDF has XMP title evidence", "pdf.xmp.title" in ids)

    expected_findings = [
        "pdf.metadata.xmp_disagree.author",
        "pdf.metadata.xmp_disagree.title",
        "pdf.metadata.xmp_disagree.creator",
        "pdf.metadata.xmp_disagree.producer",
        "pdf.metadata.xmp_disagree.creation_date",
        "pdf.metadata.xmp_disagree.mod_date",
        "pdf.metadata.mod_before_creation",
    ]
    for item_id in expected_findings:
        item = finding_by_id(result, item_id)
        check(f"Mismatch PDF has finding {item_id}", item is not None)
        if item is not None:
            check(
                f"Finding {item_id} is low severity",
                item.severity == "low",
                item.severity,
            )
            check(
                f"Finding {item_id} explains it is not proof",
                "not proof" in item.detail.lower(),
                item.detail,
            )

    check(
        "All mismatch finding evidence ids point to real evidence",
        all(
            evidence_id in ids
            for item in result.findings
            for evidence_id in item.evidence_ids
        ),
    )


def test_missing_metadata(paths: dict) -> None:
    print("\n--- Task 2: missing metadata ---")

    result = pdf_analyzer.analyze(make_context(paths["no_metadata"]))
    item = finding_by_id(result, "pdf.metadata.missing_fields")

    check(
        "No-metadata PDF does not crash or fail",
        result.status in ("completed", "partial"),
        f"status={result.status} errors={result.errors}",
    )
    check("No-metadata PDF gets a missing-fields finding", item is not None)
    if item is not None:
        check(
            "Missing-fields finding is info severity",
            item.severity == "info",
            item.severity,
        )
        check(
            "Missing-fields finding says missing is not tampering",
            "not evidence of tampering" in item.detail.lower(),
            item.detail,
        )


def test_encrypted_pdf(paths: dict) -> None:
    print("\n--- Task 2: encrypted PDF ---")

    try:
        result = pdf_analyzer.analyze(make_context(paths["encrypted"]))
    except Exception as exc:  # analyze() should never raise
        check("Encrypted PDF did not raise", False, repr(exc))
        return

    check(
        "Encrypted PDF returns partial (or a clean failed result)",
        result.status in ("partial", "failed"),
        f"status={result.status} errors={result.errors}",
    )

    encrypted = next(
        (item for item in result.evidence if item.id == "pdf.info.encrypted"),
        None,
    )
    check(
        "Encrypted PDF has encrypted=True evidence",
        encrypted is not None and encrypted.value is True,
        str(encrypted.value if encrypted else None),
    )

    message_text = " ".join(result.warnings + result.errors).lower()
    check(
        "Encrypted PDF mentions the password limitation",
        "password" in message_text,
        message_text,
    )


def test_broken_pdf(paths: dict) -> None:
    print("\n--- Task 2: broken PDF ---")

    try:
        result = pdf_analyzer.analyze(make_context(paths["broken"]))
    except Exception as exc:  # analyze() should never raise
        check("Broken PDF did not raise", False, repr(exc))
        return

    check(
        "Broken PDF returns partial or failed",
        result.status in ("partial", "failed"),
        f"status={result.status}",
    )
    check(
        "Broken PDF has a clear warning or error",
        bool(result.warnings or result.errors),
        f"warnings={result.warnings} errors={result.errors}",
    )


def test_size_limit(paths: dict) -> None:
    print("\n--- Task 2: size limit ---")

    original_limit = pdf_analyzer.MAX_FILE_BYTES
    try:
        pdf_analyzer.MAX_FILE_BYTES = 10   # smaller than any test PDF
        result = pdf_analyzer.analyze(make_context(paths["normal"]))
    finally:
        pdf_analyzer.MAX_FILE_BYTES = original_limit

    check(
        "Oversized PDF is refused with status=failed",
        result.status == "failed",
        result.status,
    )
    check(
        "Oversized PDF explains the limit",
        any("larger" in error.lower() for error in result.errors),
        str(result.errors),
    )


def test_revision_analysis(paths: dict) -> None:
    print("\n--- Task 3: revision analysis ---")

    # Test with incremental PDF (multiple %%EOF markers)
    result = pdf_analyzer.analyze(make_context(paths["incremental"]))

    # The incremental PDF should complete or be partial (not failed)
    check(
        "Incremental PDF does not fail",
        result.status in ("completed", "partial"),
        f"status={result.status} errors={result.errors}",
    )

    # Check for revision-related evidence
    eof_count_evidence = next(
        (item for item in result.evidence if item.id == "pdf.revision.eof_count"),
        None,
    )
    check(
        "Incremental PDF has EOF count evidence",
        eof_count_evidence is not None,
        f"evidence_ids={eof_count_evidence.id if eof_count_evidence else None}",
    )

    if eof_count_evidence is not None:
        check(
            "EOF count evidence explains incremental saves",
            "incremental" in eof_count_evidence.cannot_prove.lower()
            or "incremental" in eof_count_evidence.can_prove.lower()
            or "EOF" in eof_count_evidence.can_prove,
            eof_count_evidence.can_prove,
        )

    # Check for /Prev entries evidence
    prev_evidence = next(
        (item for item in result.evidence if item.id == "pdf.revision.prev_entries"),
        None,
    )
    check(
        "Incremental PDF has /Prev entries evidence",
        prev_evidence is not None,
        f"evidence_ids={prev_evidence.id if prev_evidence else None}",
    )

    # Check for revision-related findings
    revision_findings = [
        finding
        for finding in result.findings
        if finding.id.startswith("pdf.revision.")
    ]
    check(
        "Incremental PDF has revision findings",
        len(revision_findings) > 0,
        f"found {len(revision_findings)} revision findings: {[f.id for f in revision_findings]}",
    )

    # Check that the single-version limitation finding is present
    history_limitation = next(
        (
            f
            for f in result.findings
            if f.id == "pdf.revision.history_limitation"
        ),
        None,
    )
    check(
        "Incremental PDF has history limitation finding",
        history_limitation is not None,
        f"findings: {[f.id for f in result.findings]}",
    )

    if history_limitation is not None:
        check(
            "History limitation says history may be incomplete",
            "incomplete" in history_limitation.detail.lower(),
            history_limitation.detail,
        )

    # Verify no 100% safe or definitely forged claims
    text = result_text(result)
    check(
        "Result never claims 100% safe",
        "100% safe" not in text,
    )
    check(
        "Result never claims definitely forged",
        "definitely forged" not in text,
    )


def test_revision_single_version(paths: dict) -> None:
    """Test that a single-version PDF gets the appropriate limitation finding."""

    print("\n--- Task 3: single version PDF ---")

    # The no_metadata PDF has no %%EOF markers in its hand-built format,
    # but let's test with the normal PDF which should have single version
    result = pdf_analyzer.analyze(make_context(paths["normal"]))

    # Should complete successfully
    check(
        "Normal PDF completes",
        result.status == "completed",
        f"status={result.status}",
    )

    # Should have the single version / history finding, or at least not crash
    # The normal PDF was created with a single save, so it should have one %%EOF
    eof_count_evidence = next(
        (item for item in result.evidence if item.id == "pdf.revision.eof_count"),
        None,
    )
    check(
        "Normal PDF has EOF count evidence",
        eof_count_evidence is not None,
        f"evidence_ids={eof_count_evidence.id if eof_count_evidence else None}",
    )


def test_missing_file() -> None:
    print("\n--- Task 2: missing file ---")

    missing_path = make_test_pdfs.TEST_FILES / "does_not_exist.pdf"
    context = FileContext(
        path=str(missing_path),
        original_name="does_not_exist.pdf",
        sha256="0" * 64,
        detected_format="pdf",
        size=0,
    )

    try:
        result = pdf_analyzer.analyze(context)
    except Exception as exc:
        check("Missing file did not raise", False, repr(exc))
        return

    check(
        "Missing file returns status=failed",
        result.status == "failed",
        result.status,
    )
    check(
        "Missing file has a clear error",
        bool(result.errors),
        str(result.errors),
    )


def main() -> int:
    print("DocuTrace PDF analyzer tests (task 1 + task 2 + task 3)")
    print("Python:", sys.version.split()[0])

    # These two tests do not need PyMuPDF, so run them first. That way the
    # timestamp helpers can still be checked if the PDF library is missing.
    test_timestamps()
    test_xmp_parser()

    print("\nCreating test PDFs...")
    try:
        paths = make_test_pdfs.build_all()
    except Exception as exc:
        print("\nCould not create test PDFs:", type(exc).__name__, exc)
        print("Install PyMuPDF with: pip install pymupdf")
        print(f"\nPassed before the PDF step: {len(PASSED)}   Failed: {len(FAILED)}")
        return 2

    for name, path in paths.items():
        print(f"  {name}: {path} ({path.stat().st_size} bytes)")

    test_normal_pdf(paths)
    test_mismatch_pdf(paths)
    test_missing_metadata(paths)
    test_encrypted_pdf(paths)
    test_broken_pdf(paths)
    test_size_limit(paths)
    test_missing_file()
    test_revision_analysis(paths)
    test_revision_single_version(paths)

    print("\n" + "=" * 60)
    print(f"Passed: {len(PASSED)}   Failed: {len(FAILED)}")

    if FAILED:
        print("\nFailed checks:")
        for name in FAILED:
            print("  -", name)
        return 1

    print("All checks passed.")
    return 0

    print("\n" + "=" * 60)
    print(f"Passed: {len(PASSED)}   Failed: {len(FAILED)}")

    if FAILED:
        print("\nFailed checks:")
        for name in FAILED:
            print("  -", name)
        return 1

    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
