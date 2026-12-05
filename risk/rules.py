"""
risk/rules.py
=============

Risk engine for DocuTrace.

Takes a list of ModuleResult objects (one per analyzer module) and produces a
single Assessment.  All decisions are plain if-rules - there is NO numeric
scoring, no weighting, and no machine learning.

Convention for the ClamAV module (built by M3, not by this module):
* The ClamAV analyzer returns a ModuleResult whose module name contains
  "clamav" (case-insensitive), e.g. module == "clamav".
* A detection is reported as a Finding with category == "malware" inside that
  ModuleResult.
* No detection = the ClamAV ModuleResult completes with no malware finding.

This module never reads or writes API keys, never executes files, and never
crashes: any unexpected error is caught and returned inside the Assessment.
"""

from __future__ import annotations

from typing import Any

from core.schema import (
    Assessment,
    ModuleResult,
)

# Status and Severity are Literal types (not classes), so we compare against
# string literals instead of Status.completed / Severity.high, etc.
_STATUS_COMPLETED = "completed"
_STATUS_PARTIAL = "partial"
_STATUS_SKIPPED = "skipped"
_STATUS_FAILED = "failed"

_SEVERITY_INFO = "info"
_SEVERITY_LOW = "low"
_SEVERITY_MEDIUM = "medium"
_SEVERITY_HIGH = "high"

# Rank of each severity so we can pick the "highest" without numeric scoring.
# These are just order labels, not a score.
_SEVERITY_RANK = {
    _SEVERITY_INFO: 0,
    _SEVERITY_LOW: 1,
    _SEVERITY_MEDIUM: 2,
    _SEVERITY_HIGH: 3,
}

# Categories that count toward the integrity concern.
_INTEGRITY_CATEGORIES = ("integrity", "content", "metadata")

# Module-name fragments that identify the ClamAV scanner result.
_CLAMAV_MODULE_FRAGMENTS = ("clamav",)

# Overall status values (mirrors core.schema.Assessment.overall_status).
_STATUS_KNOWN_THREAT = "Known threat detected"
_STATUS_INCOMPLETE = "Analysis incomplete"
_STATUS_SUSPICIOUS = "Suspicious elements found"
_STATUS_UNABLE = "Unable to determine"
_STATUS_NO_THREAT = "No known threat detected"

# Confidence values.
_CONFIDENCE_HIGH = "high"
_CONFIDENCE_MEDIUM = "medium"
_CONFIDENCE_LOW = "low"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _is_clamav_result(result: ModuleResult) -> bool:
    """Return True if this ModuleResult came from the ClamAV scanner.

    Plain language: we identify the ClamAV result by its module name.  M3's
    ClamAV module should set module to something containing "clamav".
    """
    name = (result.module or "").lower()
    return any(fragment in name for fragment in _CLAMAV_MODULE_FRAGMENTS)


def _find_clamav_result(results: list[ModuleResult]) -> ModuleResult | None:
    """Find the ClamAV ModuleResult in the list, or None if it did not run."""
    for result in results:
        if _is_clamav_result(result):
            return result
    return None


def _clamav_reported_detection(clamav_result: ModuleResult) -> bool:
    """Return True if the ClamAV result contains a malware finding.

    Plain language: a detection is any Finding with category == "malware" in
    the ClamAV result.  We never execute the file; we only read what the
    scanner recorded.
    """
    for finding in clamav_result.findings:
        if finding.category == "malware":
            return True
    return False


def _rank(severity: str) -> int:
    """Return the numeric rank of a severity label (for ordering only)."""
    return _SEVERITY_RANK.get(severity, 0)


def _severity_to_integrity(severity: str) -> str:
    """Map a finding severity to an integrity_concern label.

    Plain language: "info" findings do not indicate an integrity problem, so
    they map to "none".  Everything else maps to its own label.
    """
    if severity == _SEVERITY_INFO:
        return "none"
    if severity in (_SEVERITY_LOW, _SEVERITY_MEDIUM, _SEVERITY_HIGH):
        return severity
    return "none"


def _any_module_failed(results: list[ModuleResult]) -> bool:
    """Return True if any analyzer module failed outright."""
    for result in results:
        if result.status == _STATUS_FAILED:
            return True
    return False


def _any_medium_or_high_finding(results: list[ModuleResult]) -> bool:
    """Return True if any finding across all modules is medium or high."""
    for result in results:
        for finding in result.findings:
            if finding.severity in (_SEVERITY_MEDIUM, _SEVERITY_HIGH):
                return True
    return False


def _total_findings(results: list[ModuleResult]) -> int:
    """Count every finding across all module results."""
    total = 0
    for result in results:
        total += len(result.findings)
    return total


def _total_evidence(results: list[ModuleResult]) -> int:
    """Count every evidence item across all module results."""
    total = 0
    for result in results:
        total += len(result.evidence)
    return total


# ---------------------------------------------------------------------------
# Sub-assessments
# ---------------------------------------------------------------------------

def _assess_malware_risk(results: list[ModuleResult]) -> str:
    """Decide malware_risk from the ClamAV result.

    Plain language:
    * "detected"   - ClamAV completed and reported a malware finding.
    * "no_known_threat" - ClamAV completed with no malware finding.
    * "unknown"    - ClamAV skipped, failed, or did not run.
    """
    clamav = _find_clamav_result(results)
    if clamav is None:
        # ClamAV did not run at all.
        return "unknown"
    if clamav.status in (_STATUS_FAILED, _STATUS_SKIPPED):
        # ClamAV could not finish scanning.
        return "unknown"
    if clamav.status == _STATUS_COMPLETED:
        if _clamav_reported_detection(clamav):
            return "detected"
        return "no_known_threat"
    # A partial scan with no malware finding is treated as no known threat.
    return "no_known_threat"


def _assess_integrity_concern(results: list[ModuleResult]) -> str:
    """Highest severity among integrity/content/metadata findings.

    Plain language: we look at every finding whose category is integrity,
    content, or metadata, take the most severe one, and map "info" to "none"
    because an info finding is just an observation, not an integrity problem.
    If there are no such findings at all, the concern is "none".
    """
    best_rank = -1
    best_severity = _SEVERITY_INFO
    found_any = False

    for result in results:
        for finding in result.findings:
            if finding.category not in _INTEGRITY_CATEGORIES:
                continue
            found_any = True
            rank = _rank(finding.severity)
            if rank > best_rank:
                best_rank = rank
                best_severity = finding.severity

    if not found_any:
        return "none"
    return _severity_to_integrity(best_severity)


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def assess(results: list[ModuleResult] | None, context=None) -> Assessment:
    """Build an Assessment from a list of ModuleResult objects.

    Plain language: this is the risk engine's entry point.  It looks at every
    analyzer result and applies plain if-rules (no scoring) to decide:

    * malware_risk        - did ClamAV detect anything?
    * integrity_concern   - how serious are integrity/content/metadata findings?
    * overall_status      - the one-line headline for the user.
    * confidence          - how much can we trust the headline?
    * confidence_notes    - real, honest limitations.
    * recommended_steps   - what the user should do next, based on status.

    The module never crashes: unexpected errors are caught and reported as an
    "Unable to determine" assessment with the error in confidence_notes.
    """
    results = results or []

    results = results or []

    try:
        return _assess_impl(results)
    except Exception as exc:  # pragma: no cover - top-level safety net
        return Assessment(
            malware_risk="unknown",
            integrity_concern="none",
            overall_status=_STATUS_UNABLE,
            confidence=_CONFIDENCE_LOW,
            confidence_notes=[
                f"Risk engine raised an unexpected error: {exc}",
                "ClamAV is signature-based; it only detects known malware it "
                "has signatures for.",
                "VirusTotal was not consulted; this is local offline analysis.",
            ],
            recommended_steps=[
                "Re-run the analysis after resolving the engine error.",
                "If the error repeats, analyze the file with another tool.",
            ],
        )


def _assess_impl(results: list[ModuleResult]) -> Assessment:
    """Core rule logic (split out so assess() can wrap it in try/except)."""

    malware_risk = _assess_malware_risk(results)
    integrity_concern = _assess_integrity_concern(results)

    clamav = _find_clamav_result(results)
    clamav_did_not_run = (
        clamav is None or clamav.status in (_STATUS_FAILED, _STATUS_SKIPPED)
    )
    any_module_failed = _any_module_failed(results)
    any_medium_or_high = _any_medium_or_high_finding(results)
    total_findings = _total_findings(results)
    total_evidence = _total_evidence(results)

    # --- overall_status (priority order, first match wins) ----------------
    if malware_risk == "detected":
        overall_status = _STATUS_KNOWN_THREAT
    elif any_module_failed or clamav_did_not_run:
        overall_status = _STATUS_INCOMPLETE
    elif any_medium_or_high:
        overall_status = _STATUS_SUSPICIOUS
    elif total_findings == 0 and total_evidence == 0:
        overall_status = _STATUS_UNABLE
    else:
        overall_status = _STATUS_NO_THREAT

    # --- confidence --------------------------------------------------------
    if malware_risk == "detected":
        confidence = _CONFIDENCE_HIGH
    elif malware_risk == "no_known_threat":
        # ClamAV ran and found nothing.  Confidence rises if other modules
        # also completed, falls if we only have ClamAV.
        any_other_completed = any(
            (not _is_clamav_result(r)) and r.status == _STATUS_COMPLETED
            for r in results
        )
        confidence = _CONFIDENCE_HIGH if any_other_completed else _CONFIDENCE_MEDIUM
    else:
        # malware_risk == "unknown": ClamAV did not run, so we cannot rule out
        # malware.  Confidence is low.
        confidence = _CONFIDENCE_LOW

    # --- confidence_notes (honest limitations, never hidden) --------------
    confidence_notes: list[str] = [
        "ClamAV is signature-based; it only detects known malware it has "
        "signatures for, and it cannot detect new or unknown threats.",
        "VirusTotal was not consulted; this is local offline analysis only.",
        "Metadata dates and fields (EXIF, PDF Info, DOCX core properties) are "
        "user-editable, so they cannot prove when a file was created or "
        "whether it was altered.",
        "Missing metadata is reported as info only; it is NOT treated as "
        "evidence of tampering.",
        "A suspicious object (script, link, embedded file, VBA part) is not "
        "automatically malicious; it only deserves closer attention.",
    ]
    if malware_risk == "unknown":
        confidence_notes.append(
            "ClamAV did not run, was skipped, or failed, so the malware "
            "status is unknown."
        )
    if integrity_concern in (_SEVERITY_MEDIUM, _SEVERITY_HIGH):
        confidence_notes.append(
            f"Integrity concern is {integrity_concern}; this means there are "
            "medium or high severity findings that deserve review."
        )

    # --- recommended_steps (depend on overall_status) ---------------------
    if overall_status == _STATUS_KNOWN_THREAT:
        recommended_steps = [
            "Do not open, run, or distribute the file.",
            "Quarantine or delete the file.",
            "Notify your IT or security team.",
            "Run a full scan of the system where the file was found.",
        ]
    elif overall_status == _STATUS_INCOMPLETE:
        recommended_steps = [
            "Re-run the analysis after resolving scanner errors.",
            "Make sure ClamAV is installed and its virus definitions are up to date.",
            "Try analyzing the file again once all modules can run.",
        ]
    elif overall_status == _STATUS_SUSPICIOUS:
        recommended_steps = [
            "Review the individual findings above before opening the file.",
            "Do not open macros, scripts, links, or embedded files in the document.",
            "Consider submitting the file to a malware sandbox for deeper analysis.",
        ]
    elif overall_status == _STATUS_UNABLE:
        recommended_steps = [
            "Re-analyze the file with every available scanner.",
            "Check where the file came from and whether you trust the sender.",
            "If possible, inspect the file with additional security tooling.",
        ]
    else:  # _STATUS_NO_THREAT
        recommended_steps = [
            "No known threat was detected, but stay cautious with unexpected files.",
            "Keep your operating system, applications, and antivirus definitions up to date.",
        ]

    return Assessment(
        malware_risk=malware_risk,
        integrity_concern=integrity_concern,
        overall_status=overall_status,
        confidence=confidence,
        confidence_notes=confidence_notes,
        recommended_steps=recommended_steps,
    )
