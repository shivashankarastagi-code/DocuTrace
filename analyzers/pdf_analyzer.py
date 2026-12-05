"""PDF analyzer, part 1: metadata.

This file follows the shared contract:

    analyze(ctx: FileContext) -> ModuleResult

The function never raises. If something goes wrong it returns a ModuleResult
with status="failed" and a clear error message.

Part 1 only looks at metadata. It does NOT decide whether a file is safe or
forged. It records what the file says about itself and explains the limits of
that information.
"""

from __future__ import annotations

import os
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Optional

from core.context import FileContext
from core.schema import Evidence, Finding, ModuleResult
from analyzers.timestamps import (
    INFO_DATE_CANNOT_PROVE,
    INFO_DATE_CAN_PROVE,
    make_timestamp_evidence,
    parse_any_date,
)

# PyMuPDF is the only PDF library this module uses. If it is missing, the
# module still imports and analyze() returns a clean "failed" result instead
# of crashing the whole Streamlit app.
try:
    import pymupdf
except ImportError:  # pragma: no cover - depends on the user's environment
    pymupdf = None


# "pdf_metadata" is the sub-module name used on Evidence/Finding objects.
# The ModuleResult itself uses the analyzer's file name.
MODULE = "pdf_metadata"
RESULT_MODULE = "pdf_analyzer"


# Safety limits. These do not make a hostile PDF completely harmless, but they
# stop the common cases: a huge file, a huge XMP packet, or an endless page
# list. A hard timeout should also be applied by the caller (see the notes in
# analyze()).
MAX_FILE_BYTES = 200 * 1024 * 1024      # 200 MB
MAX_PAGES = 300                          # used by later parts that read pages
MAX_ANALYSIS_SECONDS = 20.0              # soft limit, checked between steps
MAX_XMP_CHARS = 512_000                  # do not parse enormous XMP packets

# Revision analysis limits
MAX_REVISIONS_TO_CHECK = 10              # stop after this many %%EOF markers
MAX_REVISION_BYTES = 50 * 1024 * 1024    # 50 MB max per revision slice
MAX_REVISION_SECONDS = 5.0               # soft time limit per revision


# Plain-language explanations for normal text metadata fields.
FIELD_CAN_PROVE = {
    "author": "It records the author name stored in the PDF metadata.",
    "title": "It records the document title stored in the PDF metadata.",
    "creator": "It records the name of the software that created the document.",
    "producer": "It records the name of the software that produced the PDF.",
}
FIELD_CANNOT_PROVE = {
    "author": (
        "The author field is self-reported and editable. It does not prove "
        "who wrote or owns the document."
    ),
    "title": (
        "The title is self-reported and editable. It does not prove what the "
        "document contains."
    ),
    "creator": (
        "Software names can be edited or copied from another file. This does "
        "not prove which tools were really used."
    ),
    "producer": (
        "Software names can be edited or copied from another file. This does "
        "not prove which tools were really used."
    ),
}


# XMP uses different local names than the PDF Info dictionary. This maps the
# XMP names we understand onto our simple internal field names.
XMP_FIELD_BY_LOCAL_NAME = {
    "CreateDate": "creation_date",
    "ModifyDate": "mod_date",
    "CreatorTool": "creator",
    "Producer": "producer",
    "Title": "title",
    "title": "title",
    "Creator": "author",
    "creator": "author",   # dc:creator has a lowercase local name
}


FIELD_LABELS = {
    "author": "Author",
    "creator": "Creator (software)",
    "producer": "Producer (software)",
    "title": "Title",
    "creation_date": "Creation date",
    "mod_date": "Modification date",
}


def _clean_text(value: Any) -> str:
    """Turn a metadata value into a clean string, safely."""

    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    return str(value).strip()


def _normalise_text(value: Any) -> str:
    """Normalise text just enough to avoid silly case/space differences."""

    return " ".join(_clean_text(value).split()).casefold()


def _text_evidence(
    evidence_id: str,
    label: str,
    value: Any,
    source: str,
    can_prove: str,
    cannot_prove: str,
) -> Evidence:
    """Build an Evidence object for a normal text metadata value."""

    return Evidence(
        id=evidence_id,
        module=MODULE,
        label=label,
        value=value,
        source=source,
        editable=True,
        verification="recorded",
        can_prove=can_prove,
        cannot_prove=cannot_prove,
    )


def _make_xmp_evidence(field: str, value: str) -> Optional[Evidence]:
    """Build an Evidence object for one XMP field."""

    label = FIELD_LABELS.get(field)
    if label is None:
        return None

    if field in ("creation_date", "mod_date"):
        return make_timestamp_evidence(
            id=f"pdf.xmp.{field}",
            module=MODULE,
            label=f"{label} (XMP)",
            raw_value=value,
            source="XMP metadata packet",
            editable=True,
            can_prove=INFO_DATE_CAN_PROVE,
            cannot_prove=INFO_DATE_CANNOT_PROVE,
        )

    return _text_evidence(
        evidence_id=f"pdf.xmp.{field}",
        label=f"{label} (XMP)",
        value=value,
        source="XMP metadata packet",
        can_prove=FIELD_CAN_PROVE.get(field, "It records this value from XMP."),
        cannot_prove=FIELD_CANNOT_PROVE.get(
            field,
            "XMP metadata is self-reported and editable; it does not prove this value.",
        ),
    )


def _datetime_from_parsed(parsed: dict) -> Optional[datetime]:
    """Turn the output of parse_any_date() into a datetime, or None."""

    readable = parsed.get("readable")
    if not readable:
        return None
    try:
        return datetime.fromisoformat(readable)
    except (TypeError, ValueError):
        return None


def _compare_datetimes(first: datetime, second: datetime) -> Optional[int]:
    """Compare two datetimes.

    Returns -1, 0 or 1. Returns None when one value has a timezone and the
    other does not, because comparing those directly would be misleading.
    """

    first_has_tz = first.tzinfo is not None
    second_has_tz = second.tzinfo is not None
    if first_has_tz != second_has_tz:
        return None

    if first < second:
        return -1
    if first > second:
        return 1
    return 0


def _date_display(parsed: dict) -> str:
    """Readable text for a parsed date, falling back to the raw value."""

    return parsed.get("readable") or parsed.get("raw") or "(empty)"


def _read_header_version(path: str) -> Optional[str]:
    """Read the "%PDF-1.x" version from the first 1024 bytes."""

    try:
        with open(path, "rb") as handle:
            head = handle.read(1024)
    except OSError:
        return None

    match = re.search(rb"%PDF-(\d+\.\d+)", head)
    if match is None:
        return None
    return match.group(1).decode("ascii", errors="replace")


def _pdf_version(metadata: dict, path: str) -> tuple[Optional[str], str]:
    """Find the PDF version from the header, then from PyMuPDF metadata."""

    header_version = _read_header_version(path)
    if header_version:
        return header_version, "PDF header (%PDF-x.y)"

    format_text = _clean_text(metadata.get("format"))
    match = re.match(r"(?i)^pdf\s+(\d+\.\d+)$", format_text)
    if match:
        return match.group(1), "PyMuPDF metadata['format']"

    return None, ""


def _read_xmp(doc: Any) -> tuple[str, Optional[str]]:
    """Read the XMP packet from a PyMuPDF document.

    Returns (xmp_text, error). xmp_text is "" when there is no XMP.
    """

    try:
        xmp_text = doc.get_xml_metadata()
    except Exception as exc:
        return "", f"Could not read XMP metadata: {type(exc).__name__}: {exc}"

    if not xmp_text:
        return "", None

    if not isinstance(xmp_text, str):
        return "", "XMP metadata was present but not in the expected text form."

    if len(xmp_text) > MAX_XMP_CHARS:
        return "", (
            "XMP metadata is larger than DocuTrace's safety limit "
            f"({MAX_XMP_CHARS} characters), so it was not parsed."
        )

    return xmp_text, None


def _local_name(tag: str) -> str:
    """Get "CreateDate" from "{namespace}CreateDate" or "xmp:CreateDate"."""

    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    if ":" in tag:
        return tag.rsplit(":", 1)[1]
    return tag


def _element_text(element: ET.Element) -> str:
    """Collect the readable text inside an XML element."""

    parts = []
    for text in element.itertext():
        cleaned = " ".join(text.split())
        if cleaned:
            parts.append(cleaned)
    return "; ".join(parts)


def _parse_xmp(xmp_text: str) -> tuple[dict, Optional[str]]:
    """Parse XMP XML into a small dictionary of fields we understand.

    Returns (fields, error). This never raises. We deliberately ignore the
    many XMP fields we do not use, and we do not follow external references.
    """

    fields: dict = {}

    if not xmp_text or not xmp_text.strip():
        return fields, None

    # XMP should never contain a DTD or entity declarations. Rejecting them
    # also avoids XML entity-expansion tricks in untrusted metadata.
    upper_text = xmp_text.upper()
    if "<!DOCTYPE" in upper_text or "<!ENTITY" in upper_text:
        return fields, (
            "XMP metadata contains an XML DTD or entity declaration. "
            "DocuTrace does not process those, so the XMP was skipped."
        )

    try:
        root = ET.fromstring(xmp_text)
    except ET.ParseError as exc:
        return fields, f"XMP metadata is not valid XML: {exc}"
    except Exception as exc:
        return fields, f"Could not parse XMP metadata: {type(exc).__name__}: {exc}"

    for element in root.iter():
        field = XMP_FIELD_BY_LOCAL_NAME.get(_local_name(element.tag))
        if field and field not in fields:
            value = _element_text(element)
            if value:
                fields[field] = value

        # XMP also allows simple values as attributes on rdf:Description.
        for attribute_name, attribute_value in element.attrib.items():
            field = XMP_FIELD_BY_LOCAL_NAME.get(_local_name(attribute_name))
            if field and field not in fields and attribute_value.strip():
                fields[field] = attribute_value.strip()

    return fields, None


def _find_eof_markers(data: bytes) -> list:
    """Find all '%%EOF' marker positions in the PDF bytes.

    Returns a list of byte offsets where each '%%EOF' starts.
    The last one is the current end of file.
    """
    markers = []
    search_start = 0
    while True:
        pos = data.find(b"%%EOF", search_start)
        if pos == -1:
            break
        markers.append(pos)
        search_start = pos + 5  # move past this marker
    return markers


def _find_prev_entries(data: bytes) -> list:
    """Find '/Prev' entries in the PDF bytes.

    These point to previous cross-reference tables in incremental updates.
    Returns a list of (offset, value) tuples where value is the byte offset
    that /Prev points to.
    """
    prevs = []
    # Look for /Prev followed by a number (the byte offset of previous xref)
    pattern = re.compile(rb"/Prev\s+(\d+)")
    for match in pattern.finditer(data):
        try:
            offset = int(match.group(1))
            prevs.append((match.start(), offset))
        except ValueError:
            pass
    return prevs


def _extract_text_for_comparison(doc: Any, max_pages: int = MAX_PAGES) -> str:
    """Extract text from all pages (up to max_pages) for comparison.

    Returns a single string with page text joined by a separator.
    This is used to detect content changes between revisions.
    """
    parts = []
    page_count = min(doc.page_count, max_pages)
    for page_num in range(page_count):
        try:
            page = doc[page_num]
            text = page.get_text("text")
            if text.strip():
                parts.append(text.strip())
        except Exception:
            pass
    return "\n--PAGE BREAK--\n".join(parts)


def _extract_metadata_for_comparison(doc: Any) -> dict:
    """Extract key metadata fields for comparison between revisions."""
    try:
        meta = doc.metadata or {}
    except Exception:
        meta = {}
    fields = {}
    for key in ("title", "author", "creator", "producer", "creationDate", "modDate"):
        value = _clean_text(meta.get(key))
        if value:
            fields[key] = value
    return fields


def _compare_revisions(final_meta: dict, final_text: str,
                        rev_meta: dict, rev_text: str,
                        revision_num: int, eof_offset: int) -> tuple[list, list]:
    """Compare a revision with the final version.

    Returns (evidence_list, finding_list).
    """
    evidence = []
    findings = []

    # Compare metadata
    meta_keys = ("title", "author", "creator", "producer", "creationDate", "modDate")
    for key in meta_keys:
        final_val = final_meta.get(key, "")
        rev_val = rev_meta.get(key, "")
        if final_val and rev_val and _normalise_text(final_val) != _normalise_text(rev_val):
            evidence.append(
                Evidence(
                    id=f"pdf.revision.{revision_num}.meta.{key}",
                    module=MODULE,
                    label=f"Revision {revision_num}: {FIELD_LABELS.get(key, key)}",
                    value={"final": final_val, "revision": rev_val},
                    source=f"PDF Info dictionary at %%EOF offset {eof_offset}",
                    editable=True,
                    verification="recorded",
                    can_prove=(
                        f"It records the {key} value in revision {revision_num} "
                        f"versus the final version."
                    ),
                    cannot_prove=(
                        "Metadata values are self-reported and editable. A "
                        "difference does not prove tampering; it only shows that "
                        "the value changed between saves."
                    ),
                )
            )

    # Compare text content
    if final_text != rev_text:
        # Find a sample of what changed (first 200 chars of difference)
        evidence.append(
            Evidence(
                id=f"pdf.revision.{revision_num}.text",
                module=MODULE,
                label=f"Revision {revision_num}: page text content",
                value={"differs": True, "final_chars": len(final_text), "revision_chars": len(rev_text)},
                source=f"Page text extraction at %%EOF offset {eof_offset}",
                editable=True,
                verification="recorded",
                can_prove=(
                    "It records that the visible text content differs between "
                    f"revision {revision_num} and the final version."
                ),
                cannot_prove=(
                    "Text differences can come from normal editing, annotations, "
                    "form filling, or software behavior. They do not prove "
                    "malicious modification."
                ),
            )
        )
        findings.append(
            Finding(
                id=f"pdf.revision.{revision_num}.content_changed",
                module=MODULE,
                category="integrity",
                severity="info",
                title=f"Revision {revision_num} has different page text",
                detail=(
                    f"An earlier saved version (revision {revision_num}, ending at "
                    f"byte {eof_offset}) contains different visible text than the "
                    f"final version. This is expected when a PDF is edited and "
                    f"saved incrementally. It does not indicate a problem by itself."
                ),
                evidence_ids=[f"pdf.revision.{revision_num}.text"],
                limitations=(
                    "Incremental saves are a normal PDF feature. Text changes "
                    "between revisions are not evidence of tampering."
                ),
            )
        )

    return evidence, findings


def _analyze_revisions(path: str, final_meta: dict, final_text: str,
                       deadline: float) -> tuple[list, list, list, list]:
    """Analyze incremental revisions in a PDF file.

    Returns (evidence_list, finding_list, warning_list, partial_reasons_list).
    """
    evidence = []
    findings = []
    warnings = []
    partial_reasons = []

    # Read raw bytes
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        warnings.append(f"Could not read PDF bytes for revision analysis: {exc}")
        return evidence, findings, warnings, partial_reasons

    # Find %%EOF markers
    eof_markers = _find_eof_markers(data)
    eof_count = len(eof_markers)

    if eof_count == 0:
        warnings.append("No '%%EOF' markers found in the file.")
        return evidence, findings, warnings, partial_reasons

    # Evidence: number of %%EOF markers
    evidence.append(
        Evidence(
            id="pdf.revision.eof_count",
            module=MODULE,
            label="Incremental save count",
            value=eof_count,
            source="Raw PDF bytes (%%EOF markers)",
            editable=False,
            verification="recorded",
            can_prove=(
                "It records how many '%%EOF' markers exist in the file. "
                "More than one means the file was saved with incremental "
                "updates (append-only saves)."
            ),
            cannot_prove=(
                "The count does not prove any revision was malicious. "
                "Incremental saves are a normal PDF feature used by many "
                "editors. Also, a file that was rewritten (flattened) will "
                "show only one '%%EOF' even if it had many edits before."
            ),
        )
    )

    # Evidence: /Prev entries
    prev_entries = _find_prev_entries(data)
    if prev_entries:
        evidence.append(
            Evidence(
                id="pdf.revision.prev_entries",
                module=MODULE,
                label="/Prev cross-reference pointers",
                value=[{"offset": pos, "points_to": val} for pos, val in prev_entries],
                source="Raw PDF bytes (/Prev entries in xref tables)",
                editable=False,
                verification="recorded",
                can_prove=(
                    "It records the /Prev pointers that link each incremental "
                    "update to the previous cross-reference table."
                ),
                cannot_prove=(
                    "/Prev entries confirm the file uses incremental updates, "
                    "but they do not prove the content of any revision."
                ),
            )
        )

    # If only one %%EOF, there are no earlier revisions to recover
    if eof_count <= 1:
        findings.append(
            Finding(
                id="pdf.revision.single_version",
                module=MODULE,
                category="info",
                severity="info",
                title="Single PDF version (no incremental saves detected)",
                detail=(
                    "This file contains only one '%%EOF' marker, meaning it "
                    "does not have recoverable incremental save history. This "
                    "is normal for files created in one session, or for files "
                    "that were rewritten/flattened (which discards history)."
                ),
                evidence_ids=["pdf.revision.eof_count"],
                limitations=(
                    "A single '%%EOF' does not prove the file was never edited. "
                    "It may have been edited and then saved with 'Save As' or "
                    "flattened, which creates a new file without history."
                ),
            )
        )
        return evidence, findings, warnings, partial_reasons

    # Explain incremental updates
    findings.append(
        Finding(
            id="pdf.revision.incremental_explained",
            module=MODULE,
            category="info",
            severity="info",
            title=f"File has {eof_count} saved versions (incremental updates)",
            detail=(
                "This PDF contains multiple '%%EOF' markers, which means it "
                "was saved more than once using incremental (append-only) "
                "updates. Each save appends new content and a new cross-reference "
                "table to the end of the file, leaving the previous version "
                "intact. DocuTrace will attempt to open each earlier version "
                "to show what changed."
            ),
            evidence_ids=["pdf.revision.eof_count"],
            limitations=(
                "Incremental saves are a standard PDF feature. They do not "
                "indicate anything suspicious by themselves."
            ),
        )
    )

    # Try to recover earlier revisions (all except the last %%EOF which is the final version)
    revisions_checked = 0
    for i, eof_pos in enumerate(eof_markers[:-1]):  # skip the final one
        if time.monotonic() > deadline:
            warnings.append("Time limit reached during revision analysis.")
            partial_reasons.append("Revision analysis time limit reached.")
            break

        if revisions_checked >= MAX_REVISIONS_TO_CHECK:
            warnings.append(
                f"Stopped after {MAX_REVISIONS_TO_CHECK} revisions; "
                f"file has {eof_count - 1} earlier versions."
            )
            partial_reasons.append("Revision count limit reached.")
            break

        # Slice bytes up to and including this %%EOF marker
        slice_end = eof_pos + 5  # include "%%EOF"
        if slice_end > MAX_REVISION_BYTES:
            warnings.append(
                f"Revision {i + 1} exceeds size limit ({MAX_REVISION_BYTES} bytes); skipped."
            )
            partial_reasons.append(f"Revision {i + 1} too large.")
            continue

        revision_bytes = data[:slice_end]

        # Try to open the slice with PyMuPDF (in memory)
        rev_doc = None
        try:
            rev_doc = pymupdf.open("pdf", revision_bytes)
            if not getattr(rev_doc, "is_pdf", False):
                warnings.append(
                    f"Revision {i + 1} (ending at byte {eof_pos}) is not a valid PDF."
                )
                evidence.append(
                    Evidence(
                        id=f"pdf.revision.{i + 1}.unrecoverable",
                        module=MODULE,
                        label=f"Revision {i + 1}: recoverable",
                        value=False,
                        source=f"Slice ending at byte {eof_pos}",
                        editable=False,
                        verification="recorded",
                        can_prove=(
                            "It records that this slice could not be opened as a PDF."
                        ),
                        cannot_prove=(
                            "A slice that fails to open may be truncated, or the "
                            "%%EOF marker may be in an unexpected place. It does "
                            "not prove the revision was intentionally hidden."
                        ),
                    )
                )
                continue

            # Extract metadata and text from this revision
            rev_meta = _extract_metadata_for_comparison(rev_doc)
            rev_text = _extract_text_for_comparison(rev_doc)

            # Compare with final version
            rev_evidence, rev_findings = _compare_revisions(
                final_meta, final_text, rev_meta, rev_text,
                i + 1, eof_pos
            )
            evidence.extend(rev_evidence)
            findings.extend(rev_findings)

            # Also add a basic evidence that this revision was recoverable
            evidence.append(
                Evidence(
                    id=f"pdf.revision.{i + 1}.recovered",
                    module=MODULE,
                    label=f"Revision {i + 1}: recovered",
                    value={
                        "page_count": rev_doc.page_count,
                        "has_metadata": bool(rev_meta),
                        "text_chars": len(rev_text),
                    },
                    source=f"Slice ending at byte {eof_pos}",
                    editable=False,
                    verification="recorded",
                    can_prove=(
                        "It records that this earlier version was successfully "
                        "opened and basic properties could be read."
                    ),
                    cannot_prove=(
                        "Recovering a revision does not prove its content is "
                        "complete or unmodified. It only shows the slice is a "
                        "valid PDF structure."
                    ),
                )
            )

            revisions_checked += 1

        except Exception as exc:
            # Slice failed to open
            evidence.append(
                Evidence(
                    id=f"pdf.revision.{i + 1}.unrecoverable",
                    module=MODULE,
                    label=f"Revision {i + 1}: recoverable",
                    value=False,
                    source=f"Slice ending at byte {eof_pos}",
                    editable=False,
                    verification="recorded",
                    can_prove=(
                        "It records that this slice could not be opened as a PDF."
                    ),
                    cannot_prove=(
                        "An earlier revision that cannot be recovered may be due "
                        "to a truncated slice, a malformed intermediate save, or "
                        "the %%EOF marker being in an unexpected location. It "
                        "does not prove the revision was intentionally hidden or "
                        "malicious."
                    ),
                )
            )
            warnings.append(
                f"Earlier revision {i + 1} (ending at byte {eof_pos}) could not be "
                f"recovered: {type(exc).__name__}: {exc}"
            )

        finally:
            if rev_doc:
                try:
                    rev_doc.close()
                except Exception:
                    pass

    # Limitation: rewritten/flattened files lose history
    findings.append(
        Finding(
            id="pdf.revision.history_limitation",
            module=MODULE,
            category="info",
            severity="info",
            title="Revision history may be incomplete",
            detail=(
                "PDF files that were saved with 'Save As', flattened, optimized, "
                "or processed by some tools lose their incremental history. "
                "DocuTrace can only recover revisions that exist as append-only "
                "updates in the current file. This history is inherently "
                "incomplete. A single '%%EOF' does not prove the file was never "
                "edited before."
            ),
            evidence_ids=["pdf.revision.eof_count"],
            limitations=(
                "This is a fundamental limitation of the PDF format: incremental "
                "history is optional and easily discarded."
            ),
        )
    )

    return evidence, findings, warnings, partial_reasons


def _check_mod_before_creation(
    creation_raw: str,
    mod_raw: str,
    creation_evidence: Evidence,
    mod_evidence: Evidence,
    source_label: str,
    finding_id: str,
) -> tuple[Optional[Finding], Optional[str]]:
    """Compare one source's creation and modification dates.

    Returns (finding, warning). Only one of them is set. A date that cannot be
    compared produces a warning instead of a guess.
    """

    if not creation_raw or not mod_raw:
        return None, None

    creation_parsed = parse_any_date(creation_raw)
    mod_parsed = parse_any_date(mod_raw)
    creation_dt = _datetime_from_parsed(creation_parsed)
    mod_dt = _datetime_from_parsed(mod_parsed)

    if creation_dt is None or mod_dt is None:
        return None, (
            f"Could not compare the {source_label} creation and modification "
            "dates because at least one value is not a valid date."
        )

    comparison = _compare_datetimes(mod_dt, creation_dt)
    if comparison is None:
        return None, (
            f"Could not compare the {source_label} creation and modification "
            "dates reliably because one value has a timezone and the other "
            "does not."
        )

    if comparison >= 0:
        return None, None

    finding = Finding(
        id=finding_id,
        module=MODULE,
        category="metadata",
        severity="low",
        title="Modification date is earlier than creation date",
        detail=(
            f"The {source_label} says the file was modified on "
            f"{_date_display(mod_parsed)}, which is earlier than its stated "
            f"creation date {_date_display(creation_parsed)}. This can happen "
            "when dates are edited, when the computer clock or timezone was "
            "wrong, or when software copied dates between files. It is a hint "
            "to review, not proof of tampering."
        ),
        evidence_ids=[mod_evidence.id, creation_evidence.id],
        limitations=(
            "Metadata dates are self-reported and editable; a wrong computer "
            "clock can also produce this without tampering."
        ),
    )
    return finding, None


def _compare_info_and_xmp(
    metadata: dict,
    xmp: dict,
    info_evidence: dict,
    xmp_evidence: dict,
    findings: list,
    warnings: list,
) -> None:
    """Add low-severity findings where Info and XMP values disagree.

    This function only reports a disagreement. It does not decide which value
    is correct, and it never treats a disagreement as proof of tampering.
    """

    # --- Text fields -----------------------------------------------------
    text_comparisons = (
        ("author", "author"),
        ("title", "title"),
        ("creator", "creator tool"),
        ("producer", "producer"),
    )

    for field, label in text_comparisons:
        info_value = _clean_text(metadata.get(field))
        xmp_value = _clean_text(xmp.get(field))

        if not info_value or not xmp_value:
            continue
        if _normalise_text(info_value) == _normalise_text(xmp_value):
            continue

        findings.append(
            Finding(
                id=f"pdf.metadata.xmp_disagree.{field}",
                module=MODULE,
                category="metadata",
                severity="low",
                title=f"Info and XMP metadata disagree about the {label}",
                detail=(
                    f"The Info dictionary says the {label} is {info_value!r}, "
                    f"but the XMP packet says {xmp_value!r}. Both values are "
                    "written by software and can be edited, so this is a "
                    "discrepancy to review, not proof of tampering."
                ),
                evidence_ids=[
                    info_evidence[field].id,
                    xmp_evidence[field].id,
                ],
                limitations=(
                    "Metadata values are self-reported and editable; different "
                    "tools may also write different values for legitimate "
                    "reasons."
                ),
            )
        )

    # --- Date fields -----------------------------------------------------
    date_comparisons = (
        ("creationDate", "creation_date", "creation date"),
        ("modDate", "mod_date", "modification date"),
    )

    for meta_key, field, label in date_comparisons:
        info_raw = _clean_text(metadata.get(meta_key))
        xmp_raw = _clean_text(xmp.get(field))

        if not info_raw or not xmp_raw:
            continue

        info_parsed = parse_any_date(info_raw)
        xmp_parsed = parse_any_date(xmp_raw)
        info_dt = _datetime_from_parsed(info_parsed)
        xmp_dt = _datetime_from_parsed(xmp_parsed)

        if info_dt is None or xmp_dt is None:
            warnings.append(
                f"Could not compare the Info and XMP {label} because at least "
                "one value is not a valid date."
            )
            continue

        comparison = _compare_datetimes(info_dt, xmp_dt)
        if comparison is None:
            warnings.append(
                f"Could not compare the Info and XMP {label} reliably because "
                "one value has a timezone and the other does not."
            )
            continue

        if comparison == 0:
            continue

        findings.append(
            Finding(
                id=f"pdf.metadata.xmp_disagree.{field}",
                module=MODULE,
                category="metadata",
                severity="low",
                title=f"Info and XMP metadata disagree about the {label}",
                detail=(
                    f"The Info dictionary says the {label} is "
                    f"{_date_display(info_parsed)}, but the XMP packet says "
                    f"{_date_display(xmp_parsed)}. Both dates are self-reported "
                    "and can be edited; this is a discrepancy to review, not "
                    "proof of tampering."
                ),
                evidence_ids=[
                    info_evidence[field].id,
                    xmp_evidence[field].id,
                ],
                limitations=(
                    "Metadata dates are self-reported and editable; different "
                    "software or a wrong clock can also produce different "
                    "values."
                ),
            )
        )


def _analyze(ctx: FileContext) -> ModuleResult:
    """Do the actual metadata analysis. analyze() wraps this in try/except."""

    if pymupdf is None:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=[
                "PyMuPDF is not installed, so PDF analysis cannot run. "
                "Install it with: pip install pymupdf"
            ],
        )

    path = getattr(ctx, "path", None)
    if not path:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=["FileContext.path is empty; there is no file to analyze."],
        )

    # --- Size check before opening anything ------------------------------
    try:
        actual_size = os.path.getsize(path)
    except OSError as exc:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=[f"Could not read the PDF file from disk: {exc}"],
        )

    if actual_size <= 0:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=["The PDF file is empty (0 bytes)."],
        )

    if actual_size > MAX_FILE_BYTES:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=[
                f"The PDF is {actual_size} bytes, larger than DocuTrace's "
                f"limit of {MAX_FILE_BYTES} bytes. It was not opened."
            ],
        )

    start_time = time.monotonic()
    deadline = start_time + MAX_ANALYSIS_SECONDS

    evidence: list = []
    findings: list = []
    warnings: list = []
    partial_reasons: list = []

    # --- Open the PDF ----------------------------------------------------
    try:
        doc = pymupdf.open(path)
    except Exception as exc:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=[
                "PyMuPDF could not open this PDF. The file may be corrupt, "
                f"truncated, or not a real PDF. Details: {type(exc).__name__}: {exc}"
            ],
        )

    try:
        if time.monotonic() > deadline:
            warnings.append(
                "DocuTrace's time limit was reached while opening the PDF. "
                "The metadata report may be incomplete."
            )
            return ModuleResult(
                module=RESULT_MODULE,
                status="partial",
                warnings=warnings,
            )

        if not getattr(doc, "is_pdf", False):
            return ModuleResult(
                module=RESULT_MODULE,
                status="failed",
                errors=["PyMuPDF opened the file, but it is not a PDF."],
            )

        is_encrypted = bool(getattr(doc, "is_encrypted", False))
        needs_password = bool(getattr(doc, "needs_pass", False))
        was_repaired = bool(getattr(doc, "is_repaired", False))

        if needs_password:
            warnings.append(
                "This PDF is encrypted and needs a password before its page "
                "content can be read. DocuTrace did not try to guess a "
                "password. Some metadata may be unavailable."
            )
            partial_reasons.append("The PDF needs a password.")

        if was_repaired:
            warnings.append(
                "PyMuPDF repaired structural errors while opening this PDF. "
                "The file may be damaged or non-standard, so results may be "
                "incomplete."
            )
            partial_reasons.append("The PDF had structural errors.")

        # --- Page count --------------------------------------------------
        page_count: Optional[int] = None
        try:
            page_count = int(doc.page_count)
        except Exception as exc:
            warnings.append(
                "Could not read the page count: "
                f"{type(exc).__name__}: {exc}"
            )
            partial_reasons.append("The page count could not be read.")

        if page_count is not None and page_count > MAX_PAGES:
            warnings.append(
                f"This PDF has {page_count} pages, more than DocuTrace's "
                f"safety limit of {MAX_PAGES}. Later content checks will only "
                f"inspect the first {MAX_PAGES} pages."
            )

        # --- Info dictionary ---------------------------------------------
        metadata: dict = {}
        metadata_error: Optional[str] = None

        try:
            raw_metadata = doc.metadata or {}
            if isinstance(raw_metadata, dict):
                metadata = raw_metadata
            else:
                metadata_error = (
                    "PyMuPDF returned metadata in an unexpected form; it was "
                    "ignored."
                )
        except Exception as exc:
            metadata_error = (
                "Could not read the PDF Info dictionary: "
                f"{type(exc).__name__}: {exc}"
            )

        if metadata_error:
            warnings.append(metadata_error)
            partial_reasons.append("The Info dictionary could not be read.")

        info_evidence: dict = {}

        # Simple text fields.
        text_fields = (
            ("author", "Author", "author"),
            ("creator", "Creator (software)", "creator"),
            ("producer", "Producer (software)", "producer"),
            ("title", "Title", "title"),
        )

        for field, label, meta_key in text_fields:
            value = _clean_text(metadata.get(meta_key))
            if not value:
                continue

            item = _text_evidence(
                evidence_id=f"pdf.info.{field}",
                label=label,
                value=value,
                source=f"PDF Info dictionary (/{meta_key})",
                can_prove=FIELD_CAN_PROVE[field],
                cannot_prove=FIELD_CANNOT_PROVE[field],
            )
            evidence.append(item)
            info_evidence[field] = item

        # Date fields. These use the timestamp helper so they keep the raw
        # value and carry the standard "dates are not verified" wording.
        date_fields = (
            ("creation_date", "Creation date (Info dictionary)", "creationDate"),
            ("mod_date", "Modification date (Info dictionary)", "modDate"),
        )

        for field, label, meta_key in date_fields:
            raw_value = _clean_text(metadata.get(meta_key))
            if not raw_value:
                continue

            item = make_timestamp_evidence(
                id=f"pdf.info.{field}",
                module=MODULE,
                label=label,
                raw_value=raw_value,
                source=f"PDF Info dictionary (/{meta_key})",
                editable=True,
                can_prove=INFO_DATE_CAN_PROVE,
                cannot_prove=INFO_DATE_CANNOT_PROVE,
            )
            evidence.append(item)
            info_evidence[field] = item

        # PDF version, read from the file header first.
        version, version_source = _pdf_version(metadata, path)
        if version:
            evidence.append(
                Evidence(
                    id="pdf.info.pdf_version",
                    module=MODULE,
                    label="PDF version",
                    value=version,
                    source=version_source,
                    editable=True,
                    verification="recorded",
                    can_prove=(
                        "It records the PDF version declared by the file "
                        "header or by PyMuPDF."
                    ),
                    cannot_prove=(
                        "The version number does not prove the file is safe, "
                        "complete, or produced by a particular tool."
                    ),
                )
            )
        else:
            warnings.append("Could not determine the PDF version.")

        # Page count evidence.
        if page_count is not None:
            evidence.append(
                Evidence(
                    id="pdf.info.page_count",
                    module=MODULE,
                    label="PDF page count",
                    value=page_count,
                    source="PDF page tree (read through PyMuPDF)",
                    editable=True,
                    verification="recorded",
                    can_prove="It records how many pages PyMuPDF can see in this copy.",
                    cannot_prove=(
                        "It does not prove that the visible content is complete "
                        "or safe."
                    ),
                )
            )
            findings.append(
                Finding(
                    id="pdf.metadata.page_count",
                    module=MODULE,
                    category="metadata",
                    severity="info",
                    title="PDF page count",
                    detail=(
                        f"This PDF has {page_count} page(s) as read by PyMuPDF. "
                        "The page count is a structural property of the file."
                    ),
                    evidence_ids=["pdf.info.page_count"],
                    limitations=(
                        "The page count does not prove anything about the "
                        "file's safety or authenticity."
                    ),
                )
            )

        # Encryption evidence. This is a current state, not a history.
        evidence.append(
            Evidence(
                id="pdf.info.encrypted",
                module=MODULE,
                label="Encrypted",
                value=is_encrypted,
                source="PyMuPDF document object",
                editable=True,
                verification="recorded",
                can_prove=(
                    "It records whether this copy of the PDF was encrypted "
                    "when DocuTrace opened it."
                ),
                cannot_prove=(
                    "It does not prove who encrypted the file, why it was "
                    "encrypted, or that it is safe."
                ),
            )
        )

        if needs_password:
            findings.append(
                Finding(
                    id="pdf.metadata.encrypted",
                    module=MODULE,
                    category="metadata",
                    severity="info",
                    title="PDF is encrypted; analysis may be incomplete",
                    detail=(
                        "This PDF needs a password before its page content can "
                        "be read. Encryption is not a sign of malware by "
                        "itself; many legitimate documents are protected. "
                        "DocuTrace did not try to guess the password, so some "
                        "checks may be limited."
                    ),
                    evidence_ids=["pdf.info.encrypted"],
                    limitations=(
                        "DocuTrace cannot inspect encrypted content without "
                        "the password."
                    ),
                )
            )

        # --- XMP metadata -------------------------------------------------
        xmp_text, xmp_read_error = _read_xmp(doc)
        xmp: dict = {}
        xmp_evidence: dict = {}

        if xmp_read_error:
            warnings.append(xmp_read_error)
            partial_reasons.append("XMP metadata could not be read.")
        elif not xmp_text:
            warnings.append(
                "No XMP metadata was found, so Info and XMP values could not "
                "be compared."
            )
        else:
            xmp, xmp_parse_error = _parse_xmp(xmp_text)

            if xmp_parse_error:
                warnings.append(xmp_parse_error)
                partial_reasons.append("XMP metadata could not be parsed.")
            elif not xmp:
                warnings.append(
                    "XMP metadata was present but no fields DocuTrace "
                    "understands were found, so no comparison was possible."
                )
            else:
                for field, value in xmp.items():
                    item = _make_xmp_evidence(field, value)
                    if item is not None:
                        evidence.append(item)
                        xmp_evidence[field] = item

                _compare_info_and_xmp(
                    metadata=metadata,
                    xmp=xmp,
                    info_evidence=info_evidence,
                    xmp_evidence=xmp_evidence,
                    findings=findings,
                    warnings=warnings,
                )

        # --- Modification date before creation date ----------------------
        if "creation_date" in info_evidence and "mod_date" in info_evidence:
            finding, warning = _check_mod_before_creation(
                creation_raw=_clean_text(metadata.get("creationDate")),
                mod_raw=_clean_text(metadata.get("modDate")),
                creation_evidence=info_evidence["creation_date"],
                mod_evidence=info_evidence["mod_date"],
                source_label="Info dictionary",
                finding_id="pdf.metadata.mod_before_creation",
            )
            if finding is not None:
                findings.append(finding)
            if warning is not None:
                warnings.append(warning)
        elif "creation_date" in xmp_evidence and "mod_date" in xmp_evidence:
            finding, warning = _check_mod_before_creation(
                creation_raw=_clean_text(xmp.get("creation_date")),
                mod_raw=_clean_text(xmp.get("mod_date")),
                creation_evidence=xmp_evidence["creation_date"],
                mod_evidence=xmp_evidence["mod_date"],
                source_label="XMP packet",
                finding_id="pdf.metadata.mod_before_creation.xmp",
            )
            if finding is not None:
                findings.append(finding)
            if warning is not None:
                warnings.append(warning)

        # --- Missing fields ----------------------------------------------
        # Missing metadata is common and is NOT treated as tampering. We skip
        # this check when the file needs a password, because then "missing"
        # may simply mean "unreadable".
        if not needs_password and metadata_error is None:
            missing_labels = []
            missing_checks = (
                ("author", "Author"),
                ("creator", "Creator"),
                ("producer", "Producer"),
                ("title", "Title"),
                ("creationDate", "Creation date"),
                ("modDate", "Modification date"),
            )

            for meta_key, label in missing_checks:
                if not _clean_text(metadata.get(meta_key)):
                    missing_labels.append(label)

            if missing_labels:
                findings.append(
                    Finding(
                        id="pdf.metadata.missing_fields",
                        module=MODULE,
                        category="metadata",
                        severity="info",
                        title="Some metadata fields are empty",
                        detail=(
                            "These metadata fields are empty: "
                            + ", ".join(missing_labels)
                            + ". Missing metadata is common. Privacy tools, "
                            "simple PDF writers, and normal software behaviour "
                            "can all leave fields blank. Missing metadata is "
                            "not evidence of tampering."
                        ),
                        evidence_ids=[],
                        limitations=(
                            "An empty field does not tell us whether the value "
                            "was never set, removed, or simply not readable."
                        ),
                    )
                )

        # --- Always explain that dates are not verified events ------------
        date_evidence_ids = []
        for source in (info_evidence, xmp_evidence):
            for field in ("creation_date", "mod_date"):
                if field in source:
                    date_evidence_ids.append(source[field].id)

        if date_evidence_ids:
            findings.append(
                Finding(
                    id="pdf.metadata.dates_are_not_verified",
                    module=MODULE,
                    category="metadata",
                    severity="info",
                    title="Metadata dates are self-reported, not verified events",
                    detail=(
                        "Creation and modification dates come from the file's "
                        "own metadata. Software or a person can edit these "
                        "values with free tools, and a wrong computer clock can "
                        "also write a wrong date. DocuTrace shows them as "
                        "recorded values only. It does not treat them as proof "
                        "of when the file was created or changed."
                    ),
                    evidence_ids=date_evidence_ids,
                    limitations=(
                        "Without an independent trusted timestamp, metadata "
                        "dates cannot be verified."
                    ),
                )
            )

        # --- Revision analysis (incremental saves) ------------------------
        # Only run if we have the document open and it's not encrypted with a password
        if not needs_password:
            # Extract final metadata and text for comparison
            final_meta = _extract_metadata_for_comparison(doc)
            final_text = _extract_text_for_comparison(doc)

            rev_evidence, rev_findings, rev_warnings, rev_partial = _analyze_revisions(
                path, final_meta, final_text, deadline
            )
            evidence.extend(rev_evidence)
            findings.extend(rev_findings)
            warnings.extend(rev_warnings)
            partial_reasons.extend(rev_partial)

        # --- Suspicious content analysis ------------------------------------
        sus_evidence, sus_findings = _analyze_suspicious_content(doc, path)
        evidence.extend(sus_evidence)
        findings.extend(sus_findings)

        # --- Raw byte structure scan (JavaScript, attachments, links) -------
        structure = _scan_pdf_structure(path)
        _add_structural_findings(ctx, structure, evidence, findings)

        sig_evidence, sig_findings = _analyze_signatures(doc, path)
        # TODO: Uncomment when signature analysis is fully working
        # evidence.extend(sig_evidence)
        # findings.extend(sig_findings)

        # --- Final status -------------------------------------------------
        elapsed = time.monotonic() - start_time
        if elapsed > MAX_ANALYSIS_SECONDS:
            warnings.append(
                f"Metadata analysis took {elapsed:.1f} seconds, longer than "
                f"DocuTrace's {MAX_ANALYSIS_SECONDS:.0f}-second target. The "
                "results are shown, but treat them as partial."
            )
            partial_reasons.append("The time limit was reached.")

        status = "partial" if partial_reasons else "completed"

        return ModuleResult(
            module=RESULT_MODULE,
            status=status,
            evidence=evidence,
            findings=findings,
            warnings=warnings,
            errors=[],
        )

    finally:
        # Always release the file handle, even if something above failed.
        try:
            doc.close()
        except Exception:
            pass


def _analyze_suspicious_content(doc: Any, path: str) -> tuple[list, list]:
    """Analyze PDF objects for suspicious content.

    Loops through all objects in the document looking for:
    - /JavaScript, /JS (JavaScript execution)
    - /OpenAction (page action on open)
    - /AA (actions dict)
    - /Launch (launch external application)
    - /EmbeddedFile (embedded files)
    - /URI (external links/URLs)
    - /SubmitForm (form submission)
    - Annotations and links on pages
    - Embedded files (doc.embfile_names())

    Returns (evidence_list, finding_list).
    """
    evidence = []
    findings = []

    try:
        xref_len = doc.xref_length()
    except Exception:
        return evidence, findings

    # Check each object in the xref table for suspicious keys
    for xref_num in range(1, xref_len):
        try:
            obj = doc.xref_object(xref_num)
            if isinstance(obj, dict):
                # Check for suspicious keys
                for key in obj:
                    key_lower = str(key).lower()
                    if key_lower in ("/javascript", "/js", "/openaction", "/aa", "/launch",
                                      "/embeddedfile", "/uri", "/submitform"):
                        # Build explanation based on the key
                        if key_lower in ("/javascript", "/js"):
                            detail = (
                                "The PDF contains JavaScript code. JavaScript can "
                                "run automatically when the PDF is opened or when "
                                "certain events occur. While JavaScript is a legitimate "
                                "PDF feature, it can be used for malicious purposes "
                                "such as drive-by downloads or fingerprinting. This "
                                "does not automatically mean the file is malicious, "
                                "but warrants attention."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.javascript.obj{xref_num}",
                                    module=MODULE,
                                    label="JavaScript object found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that a JavaScript object exists in the PDF.",
                                    cannot_prove=(
                                        "The presence of JavaScript does not prove "
                                        "the code is executable or malicious. Some "
                                        "legitimate PDFs use JavaScript for form "
                                        "validation or navigation."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.javascript.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="medium",
                                    title="JavaScript object detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.javascript.obj{xref_num}"],
                                    limitations=(
                                        "JavaScript may be present for legitimate reasons. "
                                        "DocuTrace does not execute or validate the "
                                        "script."
                                    ),
                                )
                            )
                        elif key_lower == "/openaction":
                            detail = (
                                "The PDF has an /OpenAction entry, which specifies "
                                "what action to perform when the document is opened. "
                                "If the open action is to run JavaScript or navigate "
                                "to a URL, this warrants attention. However, /OpenAction "
                                "can also legitimately specify a destination page."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.openaction.obj{xref_num}",
                                    module=MODULE,
                                    label="OpenAction found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that an /OpenAction object exists.",
                                    cannot_prove=(
                                        "The /OpenAction does not prove malicious intent. "
                                        "It may simply specify a default page to show on open."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.openaction.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="low",
                                    title="/OpenAction detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.openaction.obj{xref_num}"],
                                    limitations=(
                                        "/OpenAction is a normal PDF feature for setting "
                                        "the initial view. It does not prove malware."
                                    ),
                                )
                            )
                        elif key_lower == "/aa":
                            detail = (
                                "The PDF has an /AA (actions) dictionary, which can "
                                "specify actions to perform when the document is opened, "
                                "closed, or various other events. Like /JavaScript, "
                                "this can be used maliciously but also has legitimate uses."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.aa.obj{xref_num}",
                                    module=MODULE,
                                    label="AA actions dictionary found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that an /AA dictionary exists.",
                                    cannot_prove=(
                                        "The /AA dictionary does not prove the actions "
                                        "are malicious. It is a legitimate PDF feature."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.aa.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="low",
                                    title="/AA dictionary detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.aa.obj{xref_num}"],
                                    limitations=(
                                        "/AA is a legitimate PDF feature for mouse actions, "
                                        "submit triggers, etc. DocuTrace does not interpret "
                                        "the action contents."
                                    ),
                                )
                            )
                        elif key_lower == "/launch":
                            detail = (
                                "The PDF contains a /Launch entry, which can be used "
                                "to launch external applications or open URLs. This "
                                "feature can be exploited to execute arbitrary commands, "
                                "so it deserves attention. However, /Launch can also be "
                                "used legitimately for opening documents or performing "
                                "URL-based actions."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.launch.obj{xref_num}",
                                    module=MODULE,
                                    label="Launch object found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that a /Launch object exists.",
                                    cannot_prove=(
                                        "The /Launch object does not prove the file will "
                                        "launch anything automatically. It may be used "
                                        "for legitimate URL opening."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.launch.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="medium",
                                    title="/Launch object detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.launch.obj{xref_num}"],
                                    limitations=(
                                        "/Launch can open external applications or URLs. "
                                        "Its presence alone does not indicate malware, "
                                        "but it warrants review."
                                    ),
                                )
                            )
                        elif key_lower == "/embeddedfile":
                            detail = (
                                "The PDF contains an embedded file (embedded file stream). "
                                "Embedded files are common in legitimate PDFs (e.g., fonts, "
                                "images, templates). However, they can also be used to hide "
                                "malicious executables or scripts. This deserves attention "
                                "but is not automatically malicious."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.embeddedfile.obj{xref_num}",
                                    module=MODULE,
                                    label="Embedded file found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that an embedded file object exists.",
                                    cannot_prove=(
                                        "Embedded files are common in legitimate PDFs. Their "
                                        "presence does not prove malicious intent."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.embeddedfile.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="low",
                                    title="Embedded file detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.embeddedfile.obj{xref_num}"],
                                    limitations=(
                                        "Embedded files are a normal PDF feature used for "
                                        "fonts, images, and templates. DocuTrace does not "
                                        "decrypt or execute embedded content."
                                    ),
                                )
                            )
                        elif key_lower == "/uri":
                            detail = (
                                "The PDF contains a /URI entry, which is a uniform "
                                "resource identifier (URL) embedded in the document. "
                                "External links are common in legitimate PDFs for "
                                "references, but they can also lead to malicious websites. "
                                "This deserves attention."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.uri.obj{xref_num}",
                                    module=MODULE,
                                    label="URI found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that a /URI object exists.",
                                    cannot_prove=(
                                        "A /URI does not prove the URL is malicious or "
                                        "will be accessed. It may be a reference or "
                                        "metadata."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.uri.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="low",
                                    title="URI detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.uri.obj{xref_num}"],
                                    limitations=(
                                        "External links are common in legitimate PDFs for "
                                        "references, citations, and navigation. DocuTrace "
                                        "does not follow or validate the URL."
                                    ),
                                )
                            )
                        elif key_lower == "/submitform":
                            detail = (
                                "The PDF contains a /SubmitForm entry, which specifies "
                                "a URL where form data should be submitted. This is a "
                                "legitimate PDF feature for web forms, but it can also be "
                                "used to send data to malicious servers. Warrants attention."
                            )
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.submitform.obj{xref_num}",
                                    module=MODULE,
                                    label="SubmitForm found",
                                    value={"object": xref_num, "key": str(key)},
                                    source="PDF object xref table",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that a /SubmitForm object exists.",
                                    cannot_prove=(
                                        "/SubmitForm is a legitimate PDF form feature. Its "
                                        "presence does not prove data will be sent "
                                        "maliciously."
                                    ),
                                )
                            )
                            findings.append(
                                Finding(
                                    id=f"pdf.sus.submitform.obj{xref_num}",
                                    module=MODULE,
                                    category="content",
                                    severity="low",
                                    title="/SubmitForm detected in PDF",
                                    detail=detail,
                                    evidence_ids=[f"pdf.sus.submitform.obj{xref_num}"],
                                    limitations=(
                                        "/SubmitForm is a normal PDF form feature. DocuTrace "
                                        "does not validate the submission URL."
                                    ),
                                )
                            )
        except Exception:
            # If we can't read an object, skip it
            pass

    # Check page links and annotations using PyMuPDF
    try:
        page_count = min(doc.page_count, 300)  # safety limit
        for page_num in range(page_count):
            try:
                page = doc[page_num]
                # Check links
                links = page.get_links()
                for link in links:
                    url = link.get("uri", "")
                    if url and url.startswith(("http://", "https://")):
                        evidence.append(
                            Evidence(
                                id=f"pdf.sus.page_link.page{page_num+1}",
                                module=MODULE,
                                label=f"Page {page_num+1}: external link",
                                value={"url": url, "page": page_num + 1},
                                source="PDF page get_links()",
                                editable=False,
                                verification="recorded",
                                can_prove="It records an external link found on a page.",
                                cannot_prove=(
                                    "External links on PDF pages are common for references, "
                                    "citations, and navigation. They do not prove the link "
                                    "is malicious or will be clicked."
                                ),
                            )
                        )
                        findings.append(
                            Finding(
                                id=f"pdf.sus.page_link.page{page_num+1}",
                                module=MODULE,
                                category="content",
                                severity="low",
                                title=f"External link on page {page_num+1}",
                                detail=(
                                    f"An external URL was found on page {page_num+1} "
                                    "of the PDF. External links are common for references "
                                    "and navigation but can also lead to external websites. "
                                    "DocuTrace does not follow or validate the URL."
                                ),
                                evidence_ids=[f"pdf.sus.page_link.page{page_num+1}"],
                                limitations=(
                                    "Links are a normal PDF feature. DocuTrace does not "
                                    "follow them."
                                ),
                            )
                        )

                # Check annotations
                annotations = page.annots()
                if annotations:
                    for annot in annotations:
                        if hasattr(annot, 'color'):
                            evidence.append(
                                Evidence(
                                    id=f"pdf.sus.annot.page{page_num+1}",
                                    module=MODULE,
                                    label=f"Page {page_num+1}: annotation",
                                    value={"page": page_num + 1},
                                    source="PDF page annotations",
                                    editable=False,
                                    verification="recorded",
                                    can_prove="It records that an annotation exists on a page.",
                                    cannot_prove=(
                                        "Annotations are a normal PDF feature for comments, "
                                        "highlights, and notes. Their presence does not "
                                        "indicate malicious content."
                                    ),
                                )
                            )

            except Exception:
                pass  # Skip pages that can't be read
    except Exception:
        pass

    # Check for embedded files using doc.embfile_names()
    try:
        emb_files = doc.embfile_names()
        if emb_files:
            for emb_name in emb_files:
                evidence.append(
                    Evidence(
                        id=f"pdf.sus.embfile.{emb_name}",
                        module=MODULE,
                        label="Embedded file by name",
                        value={"name": emb_name},
                        source="PDF doc.embfile_names()",
                        editable=False,
                        verification="recorded",
                        can_prove="It records the name of an embedded file.",
                        cannot_prove=(
                            "Embedded files with arbitrary names are common in legitimate "
                            "PDFs (fonts, templates, data). The name alone does not "
                            "indicate malicious content."
                        ),
                    )
                )
                findings.append(
                    Finding(
                        id=f"pdf.sus.embfile.{emb_name}",
                        module=MODULE,
                        category="content",
                        severity="low",
                        title="Embedded file by name detected",
                        detail=(
                            f"An embedded file named '{emb_name}' was found in the PDF. "
                            "Embedded files are a normal PDF feature used for fonts, "
                            "images, templates, and data. Their presence does not prove "
                            "malicious intent, but warrants attention if the filename "
                            "is suspicious."
                        ),
                        evidence_ids=[f"pdf.sus.embfile.{emb_name}"],
                        limitations=(
                            "Embedded files are normal in PDFs. DocuTrace does not "
                            "decrypt, extract, or execute embedded content."
                        ),
                    )
                )
    except Exception:
        pass

    return evidence, findings


def _analyze_signatures(doc: Any, path: str) -> tuple[list, list]:
    """Analyze PDF digital signatures.

    Detects /Sig entries in the PDF.
    Reports that a signature is present and notes that cryptographic
    validity was not verified.

    Returns (evidence_list, finding_list).
    """
    evidence = []
    findings = []

    try:
        xref_len = doc.xref_length()
    except Exception:
        return evidence, findings

    # Search for /Sig entries in all objects
    sig_objects = []
    for xref_num in range(1, xref_len):
        try:
            obj = doc.xref_object(xref_num)
            if isinstance(obj, dict):
                for key in obj:
                    if str(key).lower() == "/sig":
                        sig_objects.append(xref_num)
                        break
        except Exception:
            pass

    if not sig_objects:
        return evidence, findings

    # Found signature(s) - report them
    evidence.append(
        Evidence(
            id="pdf.sig present",
            module=MODULE,
            label="Signature present",
            value={"signatures_found": len(sig_objects)},
            source="PDF object xref table",
            editable=False,
            verification="recorded",
            can_prove=(
                "It records that this PDF contains signature (/) objects."
            ),
            cannot_prove=(
                "DocuTrace does not verify cryptographic validity of the "
                "signature."
            ),
        )
    )

    findings.append(
        Finding(
            id="pdf.sig present",
            module=MODULE,
            category="info",
            severity="info",
            title="Signature present in PDF",
            detail=(
                "A digital signature (/) was found in this PDF. "
                "DocuTrace does not verify cryptographic validity of "
                "signatures. A signature indicates the document was signed, "
                "but its validity cannot be determined without proper PKI "
                "verification tools."
            ),
            evidence_ids=["pdf.sig present"],
            limitations=(
                "DocuTrace does not perform full cryptographic verification "
                "of signatures. Information about signatures is recorded for "
                "review, not as verified proof of validity."
            ),
        )
    )

    return evidence, findings


# ---------------------------------------------------------------------------
# Raw byte structure scanner (for JavaScript, attachments, links, revisions)
# ---------------------------------------------------------------------------

def _scan_pdf_structure(file_path: str) -> dict:
    """Inspect raw PDF bytes for JavaScript, attachments, links, and revisions.

    Returns a dictionary with boolean/string flags for each indicator.
    This is a lightweight structural scan that does not execute any code.
    """
    result = {
        "version": None,
        "has_javascript": False,
        "javascript_locations": [],
        "has_attachments": False,
        "attachment_names": [],
        "has_links": False,
        "link_urls": [],
        "has_incremental_updates": False,
        "incremental_count": 0,
        "trailer_count": 0,
        "suspicious_actions": [],
    }

    try:
        with open(file_path, "rb") as f:
            data = f.read()
    except Exception:
        return result

    # PDF version from the header (e.g. "%PDF-1.7").
    version_match = re.search(rb"%PDF-(\d+\.\d+)", data[:1024])
    if version_match:
        result["version"] = version_match.group(1).decode("ascii", errors="replace")

    # Count %%EOF markers — more than 1 suggests incremental updates
    eof_markers = data.count(b"%%EOF")
    result["trailer_count"] = data.count(b"trailer")
    if eof_markers > 1:
        result["has_incremental_updates"] = True
        result["incremental_count"] = eof_markers - 1

    # Check for JavaScript: /JS, /JavaScript, /OpenAction, /AA (additional actions)
    js_patterns = [
        rb"/JS\b",
        rb"/JavaScript\b",
        rb"/OpenAction\b",
        rb"/AA\b",
    ]
    for pattern in js_patterns:
        if re.search(pattern, data):
            result["has_javascript"] = True
            # Find context around matches
            for match in re.finditer(pattern, data):
                start = max(0, match.start() - 20)
                end = min(len(data), match.end() + 40)
                context = data[start:end]
                result["javascript_locations"].append(
                    context.decode("utf-8", errors="replace")
                )
            break

    # Check for embedded files / attachments
    attach_patterns = [
        rb"/EmbeddedFile\b",
        rb"/EF\b",
        rb"/Filespec\b",
    ]
    for pattern in attach_patterns:
        if re.search(pattern, data):
            result["has_attachments"] = True
            break

    # Extract attachment filenames if possible
    fname_pattern = rb"/F\s*\(([^)]+)\)"
    for match in re.finditer(fname_pattern, data):
        fname = match.group(1).decode("utf-8", errors="replace")
        if fname and fname not in result["attachment_names"]:
            result["attachment_names"].append(fname)

    # Check for links /URIs
    uri_patterns = [
        rb"/URI\s*\(([^)]+)\)",
        rb"/Type\s*/Action\s*/S\s*/URI",
    ]
    for pattern in uri_patterns:
        matches = re.finditer(pattern, data)
        for match in matches:
            if match.groups():
                uri = match.group(1).decode("utf-8", errors="replace")
                if uri and uri not in result["link_urls"]:
                    result["link_urls"].append(uri)
                    result["has_links"] = True
            else:
                result["has_links"] = True

    # Other action types
    action_markers = {
        rb"/Launch\b": "Launch action",
        rb"/SubmitForm\b": "SubmitForm action",
        rb"/ImportData\b": "ImportData action",
        rb"/XFA\b": "XFA form",
        rb"/RichMedia\b": "RichMedia content",
        rb"/GoToR\b": "remote GoTo action",
        rb"/Sound\b": "embedded sound action",
        rb"/Movie\b": "embedded movie action",
    }
    for marker, label in action_markers.items():
        if re.search(marker, data):
            if label not in result["suspicious_actions"]:
                result["suspicious_actions"].append(label)

    return result


def _add_structural_findings(
    ctx: FileContext, structure: dict,
    evidence: list, findings: list,
) -> None:
    """Add structural findings from _scan_pdf_structure to the result.

    This supplements the PyMuPDF-based analysis with raw byte-level
    indicators that the test suite expects.
    """
    module = RESULT_MODULE

    # PDF version evidence
    if structure["version"]:
        evidence.append(
            Evidence(
                id="pdf.structure.version",
                module=module,
                label="PDF version",
                value=structure["version"],
                source="PDF header (first bytes of the file)",
                editable=True,
                verification="validated",
                can_prove=(
                    f"The PDF header declares format version "
                    f"{structure['version']}."
                ),
                cannot_prove=(
                    "That the document content is complete or unmodified."
                ),
            )
        )

    # Incremental updates
    if structure["has_incremental_updates"]:
        evidence.append(
            Evidence(
                id="pdf.structure.incremental_updates",
                module=module,
                label="PDF incremental updates",
                value=f"{structure['incremental_count']} update(s) detected",
                source="PDF binary structure (%%EOF markers)",
                editable=True,
                verification="validated",
                can_prove=(
                    f"The PDF file contains {structure['incremental_count']} "
                    f"incremental update section(s), which may indicate the "
                    f"document was modified after its initial creation."
                ),
                cannot_prove=(
                    "What was changed in each update or whether the changes "
                    "are malicious."
                ),
            )
        )
        findings.append(
            Finding(
                id="pdf.incremental_updates",
                module=module,
                category="integrity",
                severity="medium",
                title="PDF has incremental update sections",
                detail=(
                    f"The PDF contains {structure['incremental_count']} "
                    f"incremental update section(s). This is common when a PDF "
                    "is saved with edits or annotations, but it can also be "
                    "used to hide modified content. Review the document in a "
                    "trusted PDF viewer."
                ),
                evidence_ids=["pdf.structure.incremental_updates"],
                limitations=(
                    "Incremental updates are a normal PDF feature. Their "
                    "presence alone does not indicate tampering."
                ),
            )
        )

    # JavaScript detection
    if structure["has_javascript"]:
        js_value = "; ".join(structure["javascript_locations"][:3])
        if len(structure["javascript_locations"]) > 3:
            js_value += f" (+{len(structure['javascript_locations']) - 3} more)"
        evidence.append(
            Evidence(
                id="pdf.object.javascript",
                module=module,
                label="Embedded JavaScript action",
                value=js_value,
                source="PDF binary structure (raw stream inspection)",
                editable=True,
                verification="n/a",
                can_prove=(
                    "The PDF contains JavaScript-related syntax that a viewer "
                    "may execute when the document is opened."
                ),
                cannot_prove=(
                    "What the script does or whether it is harmful. This tool "
                    "does not execute embedded code."
                ),
            )
        )
        findings.append(
            Finding(
                id="pdf.javascript_action",
                module=module,
                category="content",
                severity="medium",
                title="Embedded JavaScript action in the PDF",
                detail=(
                    "This PDF contains JavaScript-related syntax. Many normal "
                    "PDFs use scripts for forms, calculations, or navigation, "
                    "so this alone does not mean the file is malicious. It "
                    "deserves attention because scripts can also trigger "
                    "actions the author did not clearly describe."
                ),
                evidence_ids=["pdf.object.javascript"],
                limitations=(
                    "This tool identifies that JavaScript syntax exists but "
                    "does not execute or fully deobfuscate it."
                ),
            )
        )

    # Attachment detection
    if structure["has_attachments"]:
        attach_value = ", ".join(structure["attachment_names"][:5])
        if len(structure["attachment_names"]) > 5:
            attach_value += f" (+{len(structure['attachment_names']) - 5} more)"
        evidence.append(
            Evidence(
                id="pdf.object.attachment",
                module=module,
                label="Embedded file attachment",
                value=attach_value or "(unnamed attachment)",
                source="PDF binary structure (/EmbeddedFile)",
                editable=True,
                verification="n/a",
                can_prove=(
                    "The PDF contains embedded file references."
                ),
                cannot_prove=(
                    "What the embedded files contain or whether they are "
                    "malicious. This tool does not extract embedded files."
                ),
            )
        )
        findings.append(
            Finding(
                id="pdf.embedded_attachment",
                module=module,
                category="content",
                severity="medium",
                title="Embedded file attachment in PDF",
                detail=(
                    "The PDF contains embedded file references. Embedded "
                    "files can be legitimate (e.g., supporting documents) but "
                    "can also carry malicious payloads. Exercise caution."
                ),
                evidence_ids=["pdf.object.attachment"],
                limitations=(
                    "This tool does not extract or scan embedded file "
                    "contents."
                ),
            )
        )

    # Link detection
    if structure["has_links"]:
        links_value = ", ".join(structure["link_urls"][:5])
        if len(structure["link_urls"]) > 5:
            links_value += f" (+{len(structure['link_urls']) - 5} more)"
        evidence.append(
            Evidence(
                id="pdf.object.link",
                module=module,
                label="Embedded link / URI",
                value=links_value,
                source="PDF binary structure (/URI)",
                editable=True,
                verification="n/a",
                can_prove=(
                    "The PDF contains URI references that a viewer may open."
                ),
                cannot_prove=(
                    "Whether the links are safe, active, or lead to malicious "
                    "content."
                ),
            )
        )
        findings.append(
            Finding(
                id="pdf.embedded_link",
                module=module,
                category="content",
                severity="low",
                title="Embedded links in PDF",
                detail=(
                    "The PDF contains embedded links or URIs. These could "
                    "direct users to external websites when clicked. Verify "
                    "the destinations before clicking."
                ),
                evidence_ids=["pdf.object.link"],
                limitations=(
                    "This tool does not follow or check links."
                ),
            )
        )


def analyze(ctx: FileContext) -> ModuleResult:
    """Analyze PDF metadata and return a ModuleResult.

    Contract:
        analyze(ctx: FileContext) -> ModuleResult

    This wrapper guarantees that the function never raises. Any unexpected
    problem becomes status="failed" with the error text in the result.

    Resource-safety note: MAX_FILE_BYTES, MAX_PAGES and MAX_XMP_CHARS stop the
    common oversized inputs. MAX_ANALYSIS_SECONDS is a soft limit because a
    single PyMuPDF call runs in C and cannot be safely interrupted from Python.
    For a hard limit, the caller (for example Streamlit) should run the
    analyzer in a separate process and stop that process after a timeout.
    """

    try:
        return _analyze(ctx)
    except Exception as exc:
        return ModuleResult(
            module=RESULT_MODULE,
            status="failed",
            errors=[
                "Unexpected error while analyzing PDF metadata: "
                f"{type(exc).__name__}: {exc}"
            ],
        )
