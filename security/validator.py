"""DocuTrace security validators.

Why this file exists
--------------------
The pipeline must verify that an uploaded file's actual content matches its
declared format. Checking only the file extension is insufficient because an
attacker can rename a malicious executable (or a PNG) to ``invoice.pdf``.

This module provides:
- ``validate_file_signature()`` — checks the file's real content against the
  declared extension using known file signatures, plus a structural check for
  DOCX (which must be a ZIP containing ``word/document.xml``).
- ``validate_upload()`` — combined size + signature validation used by the
  pipeline.

All functions are pure and side-effect free so they are easy to unit test.
No external dependencies are required — magic bytes are checked directly.
"""

import zipfile
from pathlib import Path

from core.config import settings
from core.schema import Evidence, Finding, ModuleResult


# ----------------------------------------------------------------------
# File signatures for the four supported formats.
# ``head`` patterns are checked near the start of the file. PDF readers allow
# a small amount of leading junk before ``%PDF-``, so we search the first
# 1024 bytes for PDFs instead of requiring byte 0.
# ----------------------------------------------------------------------
FILE_SIGNATURES = {
    "pdf": {
        "mime": "application/pdf",
        "head": b"%PDF-",
        "search_window": 1024,
    },
    "docx": {
        "mime": (
            "application/vnd.openxmlformats-officedocument."
            "wordprocessingml.document"
        ),
        "head": b"PK\x03\x04",  # DOCX is a ZIP archive
        "search_window": 0,
    },
    "jpeg": {
        "mime": "image/jpeg",
        "head": b"\xff\xd8\xff",
        "search_window": 0,
    },
    "png": {
        "mime": "image/png",
        "head": b"\x89PNG\r\n\x1a\n",
        "search_window": 0,
    },
}

# Extensions users may upload, mapped to the internal format name.
EXTENSION_TO_FORMAT = {
    "pdf": "pdf",
    "docx": "docx",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "png": "png",
}


def _declared_format(filename: str) -> str | None:
    """Return the internal format name for a filename, or None if unsupported."""
    suffix = Path(filename).suffix.lstrip(".").lower()
    return EXTENSION_TO_FORMAT.get(suffix)


def _has_valid_header(file_bytes: bytes, fmt: str) -> bool:
    """Check whether the bytes contain the signature for ``fmt``.

    For PDF we search the first 1024 bytes (the spec allows leading bytes).
    For everything else the signature must be at the very start.
    """
    spec = FILE_SIGNATURES.get(fmt)
    if spec is None:
        return False

    head: bytes = spec["head"]
    window: int = spec["search_window"]

    if window <= 0:
        return file_bytes.startswith(head)

    return head in file_bytes[:window]


def _is_real_docx(file_bytes: bytes) -> bool:
    """A DOCX must be a ZIP containing ``word/document.xml``.

    A random ZIP renamed to ``.docx`` is rejected. We inspect the archive in
    memory only — nothing is extracted to disk.
    """
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return False

    return "word/document.xml" in names


def validate_file_signature(
    file_bytes: bytes, filename: str
) -> tuple[bool, str | None, str | None]:
    """Validate that file content matches its declared format.

    Args:
        file_bytes: Raw file content.
        filename:   Original filename (used only to read the extension).

    Returns:
        ``(ok, error_message, detected_format)``.

        - ``ok`` is True only when the content matches the declared format.
        - ``error_message`` explains the mismatch when ``ok`` is False.
        - ``detected_format`` is the declared internal format when valid,
          otherwise None.
    """
    if len(file_bytes) == 0:
        return False, "File is empty.", None

    declared = _declared_format(filename)
    if declared is None:
        suffix = Path(filename).suffix or "(none)"
        return (
            False,
            f"Unsupported file extension {suffix}. "
            "Allowed: .pdf, .docx, .jpg, .jpeg, .png.",
            None,
        )

    if not _has_valid_header(file_bytes, declared):
        return (
            False,
            f"The file content does not match the declared .{declared} format. "
            "The extension may be wrong, or the file may be corrupt or "
            "deliberately disguised.",
            None,
        )

    # DOCX needs an extra check: it is a ZIP, but not every ZIP is a DOCX.
    if declared == "docx" and not _is_real_docx(file_bytes):
        return (
            False,
            "The file is a ZIP archive but does not contain the DOCX document "
            "part (word/document.xml). It is not a valid DOCX file.",
            None,
        )

    return True, None, declared


def validate_upload(file_bytes: bytes, filename: str) -> ModuleResult:
    """Validate upload size and file signature.

    Returns a ModuleResult with ``status="failed"`` if validation fails, or
    ``status="completed"`` with evidence about the detected format.
    """
    # Size check first: cheap and avoids touching huge files.
    max_bytes = settings.max_upload_bytes
    if len(file_bytes) > max_bytes:
        return ModuleResult(
            module="validator",
            status="failed",
            errors=[
                f"File is {len(file_bytes) / (1024 * 1024):.1f} MB. "
                f"Maximum allowed is {settings.max_upload_mb} MB."
            ],
        )

    ok, error_msg, detected_format = validate_file_signature(file_bytes, filename)

    if not ok or detected_format is None:
        return ModuleResult(
            module="validator",
            status="failed",
            errors=[error_msg or "File validation failed."],
        )

    fmt_upper = detected_format.upper()

    return ModuleResult(
        module="validator",
        status="completed",
        evidence=[
            Evidence(
                id="validator.file_signature",
                module="validator",
                label="File signature validation",
                value=f"Valid {fmt_upper} file",
                source="Magic byte and structure analysis",
                editable=False,
                verification="validated",
                can_prove=(
                    f"The file content matches the {fmt_upper} format signature."
                ),
                cannot_prove=(
                    "That the file is free of malware or has not been tampered "
                    "with. Signature validation only confirms the file format."
                ),
            )
        ],
        findings=[
            Finding(
                id="validator.format_confirmed",
                module="validator",
                category="metadata",
                severity="info",
                title=f"File format confirmed as {fmt_upper}",
                detail=(
                    f"The uploaded file's content matches the {fmt_upper} "
                    "format signature. The extension alone was not trusted."
                ),
                evidence_ids=["validator.file_signature"],
                limitations=(
                    "Format validation does not assess file safety or integrity."
                ),
            )
        ],
    )
