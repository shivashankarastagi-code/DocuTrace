"""
tests/test_explain.py
=====================

Pytest tests for risk/explain.py.

These tests check that explain(finding) returns a plain-language sentence for
known finding ids, falls back to category-level explanations for unknown ids,
uses a safe default for unknown id + unknown category, handles None input, and
never says "safe" or "forged".  The optional LLM path is tested with a fake
client and a broken client.

Run from the DocuTrace project folder:
    pytest tests/test_explain.py

These tests test this module ALONE; they do not require an LLM or any
external service.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.schema import Finding  # noqa: E402
from risk.explain import explain, explain_many, explain_with_llm  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def mkf(finding_id: str, category: str, severity: str = "info",
        title: str = "t", detail: str = "d") -> Finding:
    """Build a Finding with the given fields."""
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
# Tests: explain()
# ---------------------------------------------------------------------------

def test_known_ids_return_sentences():
    """Every known finding id should return a non-empty sentence without 'safe' or 'forged'."""
    known_ids = [
        "image.jpeg.gps_present",
        "image.jpeg.software_editor",
        "image.jpeg.date_inconsistent",
        "image.jpeg.no_exif",
        "image.png.text_metadata_present",
        "image.png.no_text_metadata",
        "clamav.malware_detected",
        "pdf.metadata.dates_inconsistent",
        "pdf.content.external_link",
        "pdf.content.javascript",
        "pdf.content.embedded_file",
        "docx.metadata.dates_inconsistent",
        "docx.content.tracked_changes",
        "docx.content.comments",
        "docx.content.external_link",
        "docx.content.vba_part",
    ]
    for fid in known_ids:
        f = mkf(fid, "metadata")
        out = explain(f)
        assert isinstance(out, str) and len(out) > 0, f"empty explanation for {fid}"
        assert "safe" not in out.lower(), f"uses 'safe' for {fid}: {out}"
        assert "forged" not in out.lower(), f"uses 'forged' for {fid}: {out}"


def test_category_fallback_for_unknown_id():
    """An unknown id with a known category should get the category explanation."""
    for category in ["malware", "integrity", "content", "metadata", "info"]:
        f = mkf("zzz.unknown.id", category)
        out = explain(f)
        assert isinstance(out, str) and len(out) > 0, f"empty for category {category}"


def test_unknown_id_and_category_uses_default():
    """Unknown id + unknown category should use the safe default sentence."""
    f = mkf("nothing.known", "weird_category")
    out = explain(f)
    assert isinstance(out, str) and len(out) > 0
    assert "This finding was recorded" in out


def test_none_input_uses_default():
    """explain(None) should return the safe default without crashing."""
    out = explain(None)
    assert isinstance(out, str) and len(out) > 0
    assert "This finding was recorded" in out


# ---------------------------------------------------------------------------
# Tests: explain_many()
# ---------------------------------------------------------------------------

def test_explain_many_returns_list():
    """explain_many should return one sentence per finding."""
    findings = [
        mkf("image.jpeg.gps_present", "metadata"),
        mkf("clamav.malware_detected", "malware"),
    ]
    outs = explain_many(findings)
    assert isinstance(outs, list) and len(outs) == 2
    assert all(isinstance(o, str) and len(o) > 0 for o in outs)


def test_explain_many_empty():
    """explain_many([]) should return an empty list."""
    assert explain_many([]) == []


# ---------------------------------------------------------------------------
# Tests: explain_with_llm() (optional stretch feature)
# ---------------------------------------------------------------------------

def test_explain_with_llm_no_client_falls_back():
    """With no LLM client, explain_with_llm falls back to explain()."""
    f = mkf("image.jpeg.gps_present", "metadata")
    out = explain_with_llm(f)
    assert isinstance(out, str) and len(out) > 0
    # Should match the rule-based explanation for this id.
    assert out == explain(f)


def test_explain_with_llm_uses_client():
    """With a working LLM client, the client's output is returned."""
    f = mkf("image.jpeg.gps_present", "metadata")

    def fake_llm(payload):
        return f"LLM rewrite of {payload['id']}"

    out = explain_with_llm(f, fake_llm)
    assert out == "LLM rewrite of image.jpeg.gps_present"


def test_explain_with_llm_broken_client_falls_back():
    """If the LLM client raises, explain_with_llm falls back to explain()."""
    f = mkf("image.jpeg.gps_present", "metadata")

    def broken_llm(payload):
        raise RuntimeError("llm is down")

    out = explain_with_llm(f, broken_llm)
    assert isinstance(out, str) and len(out) > 0
    assert out == explain(f)
