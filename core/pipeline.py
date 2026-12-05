"""DocuTrace analysis pipeline — orchestrator.

Why this file exists
--------------------
The Streamlit app must not contain the analysis logic. This module provides a
single function ``run_all(file_bytes, filename)`` that:

1. Validates file signature (not just extension) and size.
2. Computes SHA-256.
3. Writes a temporary file with a UUID name (cleaned up in ``finally``).
4. Calls each analyzer in a ``try/except`` so **one failure produces a
   ModuleResult(status="failed") instead of crashing the whole run**.
5. Builds a ``FileContext`` with the validated info.
6. Runs the risk assessment.
7. Returns a dictionary the UI and the HTML report can consume.

Real analyzers are integrated here. Fake data is NOT used in the live flow.
"""

import hashlib
import tempfile
import uuid
from pathlib import Path
from typing import Any

from core.config import settings
from core.context import FileContext
from core.schema import Assessment, ModuleResult
from security.validator import validate_upload
from security.clamav_scan import analyze as clamav_analyze
from security.virustotal import analyze as virustotal_analyze
from analyzers.pdf_analyzer import analyze as pdf_analyze
from analyzers.docx_analyzer import analyze as docx_analyze
from analyzers.image_analyzer import analyze as image_analyze
from risk.rules import assess as risk_assess


# ----------------------------------------------------------------------
# Allowed file extensions (lower-case, without the dot).
# Keep this list in sync with the Streamlit uploader in app.py.
# ----------------------------------------------------------------------
ALLOWED_EXTENSIONS = {"pdf", "docx", "jpg", "jpeg", "png"}


# ----------------------------------------------------------------------
# Small pure-Python helpers — easy to unit-test in isolation.
# ----------------------------------------------------------------------
def _validate_upload(file_bytes: bytes, filename: str) -> tuple[bool, str | None]:
    """Validate file size and signature (wrapper for security.validator).

    Returns (ok, error_message) for backward compatibility with tests.
    """
    from security.validator import validate_file_signature

    # Size check
    max_bytes = settings.max_upload_bytes
    if len(file_bytes) > max_bytes:
        return False, (
            f"File is {len(file_bytes) / (1024 * 1024):.1f} MB. "
            f"Maximum allowed is {settings.max_upload_mb} MB."
        )

    # Signature check
    ok, error_msg, _detected = validate_file_signature(file_bytes, filename)
    if not ok:
        return False, error_msg or "File validation failed."

    return True, None


def _sha256_of(data: bytes) -> str:
    """Return hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _detect_format(filename: str) -> str:
    """Map extension to the internal format name used by analyzers."""
    suffix = Path(filename).suffix.lstrip(".").lower()
    if suffix in {"jpg", "jpeg"}:
        return "jpeg"
    return suffix  # pdf, docx, png


def _safe_analyze(analyzer_func, *args, module_name: str, **kwargs) -> ModuleResult:
    """Run one analyzer and catch *any* exception.

    If the analyzer raises, we return a failed ModuleResult instead of
    letting the exception bubble up. This guarantees the pipeline never
    crashes because of a single bad module.
    """
    try:
        return analyzer_func(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001  (intentional: catch everything)
        return ModuleResult(
            module=module_name,
            status="failed",
            errors=[f"{module_name} raised {type(exc).__name__}: {exc}"],
        )


# ----------------------------------------------------------------------
# Public function — the only thing app.py imports.
# ----------------------------------------------------------------------
def run_all(file_bytes: bytes, filename: str) -> dict[str, Any]:
    """Run the full analysis pipeline.

    Args:
        file_bytes: Raw file content (already read by Streamlit).
        filename:   Original filename from the uploader (display only).

    Returns:
        Dictionary with keys:
        - "context": FileContext
        - "results": list[ModuleResult]
        - "assessment": Assessment
    """
    # 1. Validate file signature and size
    validator_result = validate_upload(file_bytes, filename)

    if validator_result.status == "failed":
        # Validation failure — still need a context for the UI
        context = FileContext(
            path="",
            original_name=filename,
            sha256=_sha256_of(file_bytes),
            detected_format=_detect_format(filename),
            size=len(file_bytes),
        )
        assessment = Assessment(
            malware_risk="unknown",
            integrity_concern="high",
            overall_status="Unable to determine",
            confidence="low",
            confidence_notes=["Upload validation failed — no analysis performed."],
            recommended_steps=["Fix the upload error and try again."],
        )
        return {
            "context": context,
            "results": [validator_result],
            "assessment": assessment,
        }

    # Extract detected format from validator evidence
    detected_fmt = _detect_format(filename)
    for ev in validator_result.evidence:
        if ev.label == "File signature validation":
            # Parse format from value like "Valid PDF file"
            val = str(ev.value)
            for fmt in ("pdf", "docx", "jpeg", "png"):
                if fmt.upper() in val:
                    detected_fmt = fmt
                    break

    # 2. Hash
    file_sha256 = _sha256_of(file_bytes)

    # 3. Write temp file (UUID name, cleaned up in finally)
    temp_path: Path | None = None
    try:
        temp_dir = Path(tempfile.gettempdir()) / "doctrace_uploads"
        temp_dir.mkdir(parents=True, exist_ok=True)

        temp_name = f"{uuid.uuid4().hex}{Path(filename).suffix.lower()}"
        temp_path = temp_dir / temp_name
        temp_path.write_bytes(file_bytes)

        # 4. Build FileContext
        context = FileContext(
            path=str(temp_path),
            original_name=filename,
            sha256=file_sha256,
            detected_format=detected_fmt,
            size=len(file_bytes),
        )

        # 5. Run analyzers — each wrapped so one failure ≠ pipeline crash
        results: list[ModuleResult] = [validator_result]

        # Always run ClamAV
        clamav_result = _safe_analyze(
            clamav_analyze, context, module_name="clamav_scan"
        )
        results.append(clamav_result)

        # Optional VirusTotal reputation lookup sends SHA-256 only, never file bytes.
        # Only include it when an API key is configured; otherwise skip it
        # entirely so it does not appear as a module result.
        if settings.has_vt_key:
            vt_result = _safe_analyze(
                virustotal_analyze, context, module_name="virustotal"
            )
            results.append(vt_result)

        # Format-specific analyzers
        if detected_fmt == "pdf":
            pdf_result = _safe_analyze(
                pdf_analyze, context, module_name="pdf_analyzer"
            )
            results.append(pdf_result)
        else:
            results.append(ModuleResult(
                module="pdf_analyzer", status="skipped",
                warnings=["Not a PDF — skipped."]
            ))

        if detected_fmt == "docx":
            docx_result = _safe_analyze(
                docx_analyze, context, module_name="docx_analyzer"
            )
            results.append(docx_result)
        else:
            results.append(ModuleResult(
                module="docx_analyzer", status="skipped",
                warnings=["Not a DOCX — skipped."]
            ))

        if detected_fmt in {"jpeg", "png"}:
            image_result = _safe_analyze(
                image_analyze, context, module_name="image_analyzer"
            )
            results.append(image_result)
        else:
            results.append(ModuleResult(
                module="image_analyzer", status="skipped",
                warnings=["Not an image — skipped."]
            ))

        # 6. Risk assessment
        assessment = risk_assess(results, context)

        return {
            "context": context,
            "results": results,
            "assessment": assessment,
        }

    finally:
        # 7. Cleanup temp file — always runs
        if temp_path and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


# ----------------------------------------------------------------------
# Self-test when run directly.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    import pprint

    dummy = b"%PDF-1.4\n%%EOF\n"
    try:
        outcome = run_all(dummy, "test.pdf")
        pprint.pprint(outcome, width=120, depth=3)
    except Exception as exc:
        print(f"Self-test error (expected if ClamAV is not running): {exc}")
