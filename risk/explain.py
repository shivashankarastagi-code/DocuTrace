"""
risk/explain.py
===============

Plain-language explanations for DocuTrace findings.

The main function explain(finding) -> str returns one human-readable sentence
per finding id/category.  It works with NO AI - just a lookup table and a safe
default for unknown ids.

A completely optional LLM rewrite (explain_with_llm) is provided as a stretch
feature.  It sends ONLY structured finding fields (id, category, severity,
title, detail, evidence_ids) - never file contents - and the app works
perfectly without it.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from core.schema import Finding

# ---------------------------------------------------------------------------
# Explanations keyed by finding id
# ---------------------------------------------------------------------------

# These are the finding ids produced by the image analyzer (M4).  Teammates'
# PDF/DOCX/ClamAV analyzers (M3/M5) will add their own ids; this table can be
# extended as those modules land.
_BY_ID: dict[str, str] = {
    # --- image analyzer (JPEG) ------------------------------------------
    "image.jpeg.gps_present": (
        "This image contains GPS coordinates in its EXIF data, so anyone who "
        "receives the file can see roughly where it was taken.  GPS data can "
        "be edited, so treat it as a location hint, not proof of where the "
        "photo was taken."
    ),
    "image.jpeg.software_editor": (
        "The image's EXIF Software field names an editing program.  That field "
        "is easy to change and does NOT prove the picture itself was altered."
    ),
    "image.jpeg.date_inconsistent": (
        "Two EXIF date fields disagree.  EXIF dates are easy to edit, so this "
        "is a hint to look closer, not proof of tampering."
    ),
    "image.jpeg.no_exif": (
        "The image has no EXIF metadata.  That is normal for screenshots and "
        "images sent through messaging apps, which strip metadata; it is NOT "
        "proof of tampering."
    ),
    # --- image analyzer (PNG) -------------------------------------------
    "image.png.text_metadata_present": (
        "The PNG contains text metadata chunks.  These are easy to edit and do "
        "not prove anything about the picture itself."
    ),
    "image.png.no_text_metadata": (
        "The PNG has no embedded text metadata, which is normal and NOT proof "
        "of tampering."
    ),
    # --- expected ClamAV findings (M3) ----------------------------------
    "clamav.malware_detected": (
        "The antivirus scanner detected known malware in this file.  Do not "
        "open or run it."
    ),
    # --- expected PDF findings ------------------------------------------
    "pdf.metadata.dates_inconsistent": (
        "The PDF Info dictionary dates disagree (for example ModDate earlier "
        "than CreationDate).  Those dates are easy to edit and do not prove "
        "when the file was created or whether it was altered."
    ),
    "pdf.content.external_link": (
        "The PDF contains a link to an outside website.  Links deserve "
        "attention, but they are not automatically malicious."
    ),
    "pdf.content.javascript": (
        "The PDF contains a JavaScript action.  Scripts deserve attention, but "
        "they are not automatically malicious."
    ),
    "pdf.content.embedded_file": (
        "The PDF contains an embedded file.  Embedded files deserve attention, "
        "but they are not automatically malicious."
    ),
    # --- expected DOCX findings -----------------------------------------
    "docx.metadata.dates_inconsistent": (
        "The DOCX core-properties dates disagree (modified earlier than "
        "created).  Those dates are easy to edit and do not prove when the "
        "document was created or whether it was altered."
    ),
    "docx.content.tracked_changes": (
        "The document contains tracked changes, meaning it was edited "
        "collaboratively at some point."
    ),
    "docx.content.comments": (
        "The document contains comments added by one or more reviewers."
    ),
    "docx.content.external_link": (
        "The document contains an external relationship (for example a link to "
        "an outside website).  External links deserve attention but are not "
        "automatically malicious."
    ),
    "docx.content.vba_part": (
        "The document contains a VBA macro part.  Macros can carry code, so "
        "review before enabling macros; a VBA part alone is not proof of a "
        "malicious macro."
    ),
}

# ---------------------------------------------------------------------------
# Explanations keyed by category (fallback when the id is unknown)
# ---------------------------------------------------------------------------

_BY_CATEGORY: dict[str, str] = {
    "malware": (
        "A malware-related item was found.  Treat it as deserving attention; "
        "scanners only catch threats they have signatures for."
    ),
    "integrity": (
        "An integrity-related item was found.  Review the detail above."
    ),
    "content": (
        "A content-related item was found (for example a link, script, or "
        "embedded file).  Such items deserve attention but are not automatically "
        "malicious."
    ),
    "metadata": (
        "A metadata-related item was found.  Metadata is easy to edit, so "
        "treat it as a hint, not proof."
    ),
    "info": (
        "An informational item was found.  It does not indicate a problem by "
        "itself."
    ),
}

# Safe default for any finding whose id and category are both unknown.
_DEFAULT_EXPLANATION = (
    "This finding was recorded by an analyzer.  Review the detail above for "
    "more information."
)

# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def explain(finding: Finding) -> str:
    """Return a plain-language sentence explaining a finding.

    Plain language: given a Finding object, this returns one sentence that
    tells the user what the finding means in everyday words.  It works with no
    AI - just a lookup table keyed by finding id, then by category, then a safe
    default for anything unknown.

    It never says a file is "safe" or "forged"; it only describes what was
    observed and why it may deserve attention.
    """
    if finding is None:
        return _DEFAULT_EXPLANATION

    finding_id = getattr(finding, "id", "") or ""
    category = getattr(finding, "category", "info") or "info"

    # 1. Try an exact match on the finding id.
    if finding_id in _BY_ID:
        return _BY_ID[finding_id]

    # 2. Fall back to a category-level explanation.
    if category in _BY_CATEGORY:
        return _BY_CATEGORY[category]

    # 3. Safe default for anything unknown.
    return _DEFAULT_EXPLANATION


def explain_many(findings: list[Finding]) -> list[str]:
    """Return a list of plain-language explanations, one per finding.

    Plain language: convenience wrapper that calls explain() for every finding
    in a list.  Returns an empty list for an empty input.
    """
    if not findings:
        return []
    return [explain(f) for f in findings]


# ---------------------------------------------------------------------------
# Optional LLM rewrite (stretch feature - app works without it)
# ---------------------------------------------------------------------------

def explain_with_llm(
    finding: Finding,
    llm_client: Optional[Callable[[dict[str, Any]], str]] = None,
) -> str:
    """Optionally rewrite a finding explanation using an LLM.

    Plain language: if an LLM client is provided, this asks it to rewrite the
    explanation in plainer words.  It sends ONLY structured finding fields
    (id, category, severity, title, detail, evidence_ids) - NEVER file
    contents.  If no client is provided, it falls back to explain().

    This is a stretch feature.  The app works perfectly without an LLM; call
    explain() directly if you don't have one configured.
    """
    if llm_client is None:
        return explain(finding)

    # Build a structured payload with no file contents whatsoever.
    payload: dict[str, Any] = {
        "id": getattr(finding, "id", ""),
        "module": getattr(finding, "module", ""),
        "category": getattr(finding, "category", ""),
        "severity": getattr(finding, "severity", ""),
        "title": getattr(finding, "title", ""),
        "detail": getattr(finding, "detail", ""),
        "evidence_ids": list(getattr(finding, "evidence_ids", []) or []),
        "limitations": getattr(finding, "limitations", ""),
    }

    try:
        rewritten = llm_client(payload)
        if rewritten and isinstance(rewritten, str) and rewritten.strip():
            return rewritten.strip()
    except Exception:
        # If the LLM fails for any reason, fall back to the rule-based
        # explanation so the app never crashes.
        pass

    return explain(finding)
