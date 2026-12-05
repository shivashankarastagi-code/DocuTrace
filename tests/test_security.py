"""Tests for file-signature validation and ClamAV state handling.

Run from the project folder:
    python tests/test_security.py

These tests use tiny synthetic samples and never execute uploaded files.
The EICAR test only runs when a ClamAV daemon is reachable; otherwise it
verifies that an unavailable scanner is reported as an error (never clean).
"""

import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.config import settings  # noqa: E402
from core.context import FileContext  # noqa: E402
from security.clamav_scan import _connect_clamd, analyze as clamav_analyze  # noqa: E402
from security.validator import (  # noqa: E402
    validate_file_signature,
    validate_upload,
)


def _make_docx_bytes() -> bytes:
    """Build the smallest valid DOCX-like ZIP (with word/document.xml)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("[Content_Types].xml", "<Types/>")
    return buffer.getvalue()


def test_valid_signatures() -> None:
    assert validate_file_signature(b"%PDF-1.7\n1 0 obj\n", "a.pdf")[0] is True
    assert validate_file_signature(b"\xff\xd8\xff\xe0" + b"x" * 20, "a.jpg")[0] is True
    assert validate_file_signature(b"\xff\xd8\xff\xe0" + b"x" * 20, "a.jpeg")[0] is True
    assert (
        validate_file_signature(b"\x89PNG\r\n\x1a\n" + b"x" * 20, "a.png")[0]
        is True
    )
    assert validate_file_signature(_make_docx_bytes(), "a.docx")[0] is True


def test_rejects_disguised_pdf() -> None:
    """A PNG renamed to .pdf must be rejected."""
    ok, error, detected = validate_file_signature(
        b"\x89PNG\r\n\x1a\n" + b"x" * 20, "invoice.pdf"
    )
    assert ok is False
    assert detected is None
    assert "does not match" in (error or "")


def test_rejects_fake_docx_zip() -> None:
    """A plain ZIP renamed .docx is not a Word document."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("random.txt", "not a document")
    ok, error, detected = validate_file_signature(buffer.getvalue(), "a.docx")
    assert ok is False
    assert detected is None
    assert "word/document.xml" in (error or "")


def test_rejects_empty_and_unsupported() -> None:
    assert validate_file_signature(b"", "a.pdf")[0] is False
    assert validate_file_signature(b"hello", "a.exe")[0] is False


def test_validate_upload_module() -> None:
    good = validate_upload(b"%PDF-1.4\n", "ok.pdf")
    assert good.status == "completed"
    assert good.evidence[0].verification == "validated"

    bad = validate_upload(b"not a pdf", "bad.pdf")
    assert bad.status == "failed"
    assert bad.errors


def test_oversized_upload_rejected() -> None:
    oversized = b"%PDF-" + b"\x00" * settings.max_upload_bytes
    result = validate_upload(oversized, "big.pdf")
    assert result.status == "failed"
    assert any("Maximum allowed" in e for e in result.errors)


def test_clamav_unavailable_is_not_clean() -> None:
    """If ClamAV is down, the module must report a failure, not a clean scan."""
    try:
        _connect_clamd()
        available = True
    except Exception:
        available = False

    if available:
        print("[skip] ClamAV is running; covered by the EICAR test instead.")
        return

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "sample.bin")
        with open(path, "wb") as f:
            f.write(b"harmless data")
        ctx = FileContext(
            path=path,
            original_name="sample.bin",
            sha256="0" * 64,
            detected_format="pdf",
            size=13,
        )
        result = clamav_analyze(ctx)

    assert result.status == "failed"
    assert result.errors
    # A failed scan must not produce a "no known threat" finding.
    assert not any(f.id == "clamav.no_known_threat" for f in result.findings)


def test_eicar_detection_when_clamav_available() -> None:
    """Scan the harmless EICAR test string when a daemon is reachable."""
    try:
        _connect_clamd()
    except Exception:
        print("[skip] ClamAV not reachable; EICAR detection requires the daemon.")
        return

    # Build the EICAR string from pieces so this source file does not contain
    # the full signature (some host antivirus products quarantine such files).
    eicar = (
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "eicar.com")
        with open(path, "wb") as f:
            f.write(eicar.encode("ascii"))
        ctx = FileContext(
            path=path,
            original_name="eicar.com",
            sha256="0" * 64,
            detected_format="pdf",
            size=len(eicar),
        )
        result = clamav_analyze(ctx)

    assert result.status == "completed", result.errors
    assert any(f.id == "clamav.threat_detected" for f in result.findings)


def main() -> None:
    checks = [
        test_valid_signatures,
        test_rejects_disguised_pdf,
        test_rejects_fake_docx_zip,
        test_rejects_empty_and_unsupported,
        test_validate_upload_module,
        test_oversized_upload_rejected,
        test_clamav_unavailable_is_not_clean,
        test_eicar_detection_when_clamav_available,
    ]
    for check in checks:
        check()
        print(f"[ok] {check.__name__}")
    print(f"{len(checks)} security checks passed (skips noted above).")


if __name__ == "__main__":
    main()
