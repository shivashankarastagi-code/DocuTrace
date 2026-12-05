"""Tests for core/fake_data.py.

Run from the project folder:
    python tests/test_fake_data.py

These tests check that the fake data is valid against the shared contract
and that it covers every case the UI must display.
"""

import json
import sys
from dataclasses import asdict
from pathlib import Path


# Make sure "import core..." works no matter where the command is run from.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.fake_data import FAKE_DATA_NOTICE, make_fake_results  # noqa: E402
from core.schema import Assessment, Evidence, Finding, ModuleResult  # noqa: E402


VALID_STATUSES = {"completed", "partial", "skipped", "failed"}
VALID_SEVERITIES = {"info", "low", "medium", "high"}
VALID_CATEGORIES = {"malware", "integrity", "content", "metadata", "info"}
BANNED_PHRASES = ["100% safe", "forged"]


def _all_text_values(results: list, assessment: Assessment) -> list:
    """Collect every text field so we can scan the wording in one place."""
    texts = []

    for result in results:
        texts.append(result.module)
        texts.extend(result.warnings)
        texts.extend(result.errors)

        for item in result.evidence:
            texts.extend(
                [item.id, item.label, str(item.value), item.source,
                 item.can_prove, item.cannot_prove]
            )

        for finding in result.findings:
            texts.extend(
                [finding.id, finding.title, finding.detail, finding.limitations]
            )

    texts.extend(assessment.confidence_notes)
    texts.extend(assessment.recommended_steps)
    return texts


def check_structure() -> None:
    """The function returns results plus one assessment, using our classes."""
    fake = make_fake_results()

    assert isinstance(fake, dict)
    assert set(fake.keys()) == {"results", "assessment"}

    results = fake["results"]
    assessment = fake["assessment"]

    assert isinstance(results, list) and len(results) == 3
    assert all(isinstance(result, ModuleResult) for result in results)
    assert isinstance(assessment, Assessment)

    for result in results:
        assert result.status in VALID_STATUSES
        assert all(isinstance(item, Evidence) for item in result.evidence)
        assert all(isinstance(item, Finding) for item in result.findings)
        for finding in result.findings:
            assert finding.severity in VALID_SEVERITIES
            assert finding.category in VALID_CATEGORIES


def check_unique_ids_and_links() -> None:
    """Every evidence id is unique and every finding points to real evidence."""
    fake = make_fake_results()
    results = fake["results"]

    evidence_ids = [
        item.id for result in results for item in result.evidence
    ]
    assert len(evidence_ids) == len(set(evidence_ids)), "duplicate evidence id"

    known_evidence = set(evidence_ids)
    finding_ids = [
        finding.id for result in results for finding in result.findings
    ]
    assert len(finding_ids) == len(set(finding_ids)), "duplicate finding id"

    for result in results:
        for finding in result.findings:
            for evidence_id in finding.evidence_ids:
                assert evidence_id in known_evidence, (
                    f"finding {finding.id} links to missing evidence {evidence_id}"
                )


def check_required_scenarios() -> None:
    """The five required demonstration cases are present."""
    fake = make_fake_results()
    results = fake["results"]
    assessment = fake["assessment"]

    # 1. A completed clean-scan result.
    completed_scan = [
        result for result in results
        if result.status == "completed"
        and any(item.id == "clamav.scan.result" for item in result.evidence)
    ]
    assert completed_scan, "missing completed clean antivirus scan"

    # 2. A PDF with a medium JavaScript finding.
    javascript_findings = [
        finding
        for result in results
        for finding in result.findings
        if finding.severity == "medium"
        and "javascript" in finding.title.lower()
    ]
    assert javascript_findings, "missing medium JavaScript finding"
    assert "pdf.object.javascript" in javascript_findings[0].evidence_ids

    # 3. A timestamp evidence row that is easy to edit.
    timestamp_evidence = [
        item
        for result in results
        for item in result.evidence
        if item.editable is True
        and item.verification == "recorded"
        and "date" in item.label.lower()
    ]
    assert timestamp_evidence, "missing editable recorded timestamp evidence"

    # 4. An info finding about missing metadata.
    missing_metadata_findings = [
        finding
        for result in results
        for finding in result.findings
        if finding.severity == "info"
        and finding.category == "metadata"
        and "missing" in finding.title.lower()
    ]
    assert missing_metadata_findings, "missing info finding for metadata"

    # 5. A failed module with a real error message.
    failed_modules = [result for result in results if result.status == "failed"]
    assert failed_modules, "missing failed module"
    assert any(result.errors for result in failed_modules), "failed module has no error"

    # The assessment uses the allowed literals from the contract.
    assert assessment.malware_risk in {"no_known_threat", "unknown", "detected"}
    assert assessment.integrity_concern in {"none", "low", "medium", "high"}
    assert assessment.overall_status in {
        "No known threat detected",
        "Suspicious elements found",
        "Known threat detected",
        "Analysis incomplete",
        "Unable to determine",
    }
    assert assessment.confidence in {"low", "medium", "high"}
    assert assessment.confidence_notes
    assert assessment.recommended_steps


def check_wording_rules() -> None:
    """No absolute claims and no "forged" wording anywhere in the fake data."""
    fake = make_fake_results()
    texts = _all_text_values(fake["results"], fake["assessment"])
    combined = " ".join(text.lower() for text in texts)

    for phrase in BANNED_PHRASES:
        assert phrase not in combined, f"banned phrase found: {phrase}"

    assert FAKE_DATA_NOTICE.lower().startswith("demo data")


def check_json_serializable() -> None:
    """The fake data can be turned into JSON for the report download."""
    fake = make_fake_results()
    payload = {
        "results": [asdict(result) for result in fake["results"]],
        "assessment": asdict(fake["assessment"]),
    }

    text = json.dumps(payload, indent=2)
    assert len(text) > 100


def main() -> None:
    checks = [
        check_structure,
        check_unique_ids_and_links,
        check_required_scenarios,
        check_wording_rules,
        check_json_serializable,
    ]

    for check in checks:
        check()
        print(f"[ok] {check.__name__}")

    print(f"\n{len(checks)} fake-data checks passed.")


if __name__ == "__main__":
    main()
