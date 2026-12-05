"""
tests/test_rules.py
===================

Pytest tests for risk/rules.py.

These tests build simulated ModuleResult objects (as M3's ClamAV module and
M4's image analyzer would return) and call risk.rules.assess() to check each
rule branch.  They do NOT import M3's ClamAV code - they test this module
ALONE, as the shared contract requires.

Run from the DocuTrace project folder:
    pytest tests/test_rules.py
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.schema import ModuleResult, Evidence, Finding  # noqa: E402
from risk.rules import assess  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers to build simulated ModuleResults and Findings
# ---------------------------------------------------------------------------


def mresult(module: str, status: str = "completed",
            findings=None, evidence=None, errors=None) -> ModuleResult:
    """Build a ModuleResult with the given fields.

    Plain language: packages one analyzer module's output (status, findings,
    evidence, errors) so we can feed it into assess().
    """
    return ModuleResult(
        module=module,
        status=status,
        findings=list(findings or []),
        evidence=list(evidence or []),
        errors=list(errors or []),
    )


def finding(category: str, severity: str, title: str,
            finding_id: str = "f", detail: str = "d") -> Finding:
    """Build a Finding with the given category, severity, title, and detail."""
    return Finding(
        id=finding_id,
        module="test",
        category=category,
        severity=severity,
        title=title,
        detail=detail,
        evidence_ids=[],
        limitations="",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_clean_file_no_threat():
    """ClamAV clean + other module clean -> No known threat detected."""
    results = [
        mresult("clamav", "completed"),
        mresult("image_analyzer", "completed",
                evidence=[Evidence(
                    id="image.jpeg.dimensions", module="image_analyzer",
                    label="Image dimensions", value={"width": 100, "height": 100, "pixels": 10000},
                    source="Pillow", editable=True,
                )]),
    ]
    a = assess(results)

    assert a.malware_risk == "no_known_threat"
    assert a.integrity_concern == "none"
    assert a.overall_status == "No known threat detected"
    assert a.confidence == "high"
    # Never use the word "safe".
    text = a.overall_status + " " + " ".join(a.recommended_steps)
    assert "safe" not in text.lower()


def test_clamav_detects_malware():
    """ClamAV detection -> Known threat detected, high confidence."""
    results = [
        mresult("clamav", "completed",
                findings=[finding("malware", "high", "EICAR test file")]),
    ]
    a = assess(results)

    assert a.malware_risk == "detected"
    assert a.overall_status == "Known threat detected"
    assert a.confidence == "high"
    # Recommend quarantine-like steps.
    steps_text = " ".join(a.recommended_steps).lower()
    assert any(w in steps_text for w in ("quarantine", "delete", "do not open"))


def test_clamav_failed_incomplete():
    """ClamAV failed -> Analysis incomplete, malware_risk unknown."""
    results = [
        mresult("clamav", "failed", errors=["clamav binary not found"]),
        mresult("image_analyzer", "completed"),
    ]
    a = assess(results)

    assert a.malware_risk == "unknown"
    assert a.overall_status == "Analysis incomplete"
    assert a.confidence == "low"
    assert any("ClamAV did not run" in n for n in a.confidence_notes)


def test_no_clamav_result_incomplete():
    """No ClamAV module result at all -> Analysis incomplete."""
    results = [
        mresult("image_analyzer", "completed"),
        mresult("pdf_metadata", "completed"),
    ]
    a = assess(results)

    assert a.malware_risk == "unknown"
    assert a.overall_status == "Analysis incomplete"


def test_medium_finding_suspicious():
    """A medium finding with clean ClamAV -> Suspicious elements found."""
    results = [
        mresult("clamav", "completed"),
        mresult("image_analyzer", "completed",
                findings=[finding("metadata", "medium", "weird exif")]),
    ]
    a = assess(results)

    assert a.malware_risk == "no_known_threat"
    assert a.overall_status == "Suspicious elements found"


def test_low_finding_not_suspicious():
    """Low severity findings only -> No known threat detected (not suspicious)."""
    results = [
        mresult("clamav", "completed"),
        mresult("image_analyzer", "completed",
                findings=[finding("metadata", "low", "gps present")]),
    ]
    a = assess(results)

    assert a.overall_status == "No known threat detected"
    assert a.integrity_concern == "low"


def test_high_integrity_finding():
    """High severity integrity finding -> integrity_concern high, suspicious."""
    results = [
        mresult("clamav", "completed"),
        mresult("pdf_metadata", "completed",
                findings=[finding("integrity", "high", "signature mismatch")]),
    ]
    a = assess(results)

    assert a.integrity_concern == "high"
    assert a.overall_status == "Suspicious elements found"


def test_info_only_findings_integrity_none():
    """Info-only metadata findings -> integrity_concern none."""
    results = [
        mresult("clamav", "completed"),
        mresult("image_analyzer", "completed",
                findings=[finding("metadata", "info", "no exif")]),
    ]
    a = assess(results)

    assert a.integrity_concern == "none"
    assert a.overall_status == "No known threat detected"


def test_no_results_incomplete():
    """Empty results list -> Analysis incomplete (ClamAV did not run)."""
    a = assess([])
    assert a.overall_status == "Analysis incomplete"
    assert a.confidence == "low"


def test_none_input_does_not_crash():
    """assess(None) must not crash; returns Analysis incomplete."""
    a = assess(None)
    assert a.overall_status == "Analysis incomplete"


def test_never_uses_safe_or_forged():
    """The assessment must never say a file is 'safe' or 'forged'."""
    results = [
        mresult("clamav", "completed"),
        mresult("image_analyzer", "completed"),
    ]
    a = assess(results)
    all_text = (
        a.overall_status + " " +
        " ".join(a.recommended_steps) + " " +
        " ".join(a.confidence_notes)
    ).lower()
    assert "safe" not in all_text
    assert "forged" not in all_text
