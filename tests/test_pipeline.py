"""Tests for core/pipeline.py.

Run from the project folder:
    python tests/test_pipeline.py
"""

import sys
from pathlib import Path


# Make sure "import core..." works no matter where the command is run from.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.pipeline import (  # noqa: E402
    ALLOWED_EXTENSIONS,
    _detect_format,
    _safe_analyze,
    _sha256_of,
    _validate_upload,
    run_all,
)
from core.schema import Assessment, ModuleResult  # noqa: E402


def test_sha256_of() -> None:
    """Known SHA-256 of empty bytes."""
    assert _sha256_of(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert _sha256_of(b"hello") == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_detect_format() -> None:
    assert _detect_format("file.pdf") == "pdf"
    assert _detect_format("file.DOCX") == "docx"
    assert _detect_format("image.jpg") == "jpeg"
    assert _detect_format("image.JPEG") == "jpeg"
    assert _detect_format("photo.png") == "png"


def test_validate_upload_ok() -> None:
    ok, err = _validate_upload(b"%PDF-1.4\n%%EOF\n", "test.pdf")
    assert ok is True
    assert err is None


def test_validate_upload_too_large() -> None:
    # 21 MB > default 20 MB
    big = b"x" * (21 * 1024 * 1024)
    ok, err = _validate_upload(big, "test.pdf")
    assert ok is False
    assert err is not None
    assert "20 MB" in err


def test_validate_upload_bad_extension() -> None:
    ok, err = _validate_upload(b"small", "test.exe")
    assert ok is False
    assert err is not None
    assert ".exe" in err


def test_safe_analyze_success() -> None:
    def good_fn(x: int) -> ModuleResult:
        return ModuleResult(module="demo", status="completed")

    result = _safe_analyze(good_fn, 42, module_name="demo")
    assert result.status == "completed"
    assert result.module == "demo"


def test_safe_analyze_failure() -> None:
    def bad_fn() -> ModuleResult:
        raise ValueError("boom")

    result = _safe_analyze(bad_fn, module_name="demo")
    assert result.status == "failed"
    assert result.module == "demo"
    assert any("ValueError" in e and "boom" in e for e in result.errors)


def test_run_all_validation_failure_returns_failed_module() -> None:
    big = b"x" * (21 * 1024 * 1024)
    outcome = run_all(big, "too_big.pdf")

    assert isinstance(outcome, dict)
    assert set(outcome.keys()) == {"context", "results", "assessment"}

    results = outcome["results"]
    assert len(results) == 1
    assert results[0].module == "validator"
    assert results[0].status == "failed"
    assert results[0].errors

    context = outcome["context"]
    assert context.original_name == "too_big.pdf"
    assert context.size == len(big)

    assessment = outcome["assessment"]
    assert isinstance(assessment, Assessment)
    assert assessment.overall_status == "Unable to determine"


def test_run_all_success_returns_real_results() -> None:
    # Build a real one-page PDF so PyMuPDF can open it.
    import io
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer)
    c.drawString(72, 720, "Pipeline test")
    c.showPage()
    c.save()
    dummy = buffer.getvalue()

    outcome = run_all(dummy, "sample.pdf")

    assert isinstance(outcome, dict)
    assert set(outcome.keys()) == {"context", "results", "assessment"}

    context = outcome["context"]
    assert context.original_name == "sample.pdf"
    assert context.detected_format == "pdf"
    assert context.sha256 == _sha256_of(dummy)
    assert context.size == len(dummy)
    assert context.path != ""  # temp file path was created

    results = outcome["results"]
    assert isinstance(results, list)
    # validator + clamav + pdf + docx(skipped) + image(skipped) = 5
    assert len(results) == 5
    assert all(isinstance(r, ModuleResult) for r in results)

    # validator should be completed
    validator = [r for r in results if r.module == "validator"][0]
    assert validator.status == "completed"

    # pdf_analyzer should be completed or partial
    pdf = [r for r in results if r.module == "pdf_analyzer"][0]
    assert pdf.status in ("completed", "partial")

    # docx and image should be skipped
    docx = [r for r in results if r.module == "docx_analyzer"][0]
    assert docx.status == "skipped"
    image = [r for r in results if r.module == "image_analyzer"][0]
    assert image.status == "skipped"

    assessment = outcome["assessment"]
    assert isinstance(assessment, Assessment)
    assert assessment.overall_status in {
        "No known threat detected",
        "Suspicious elements found",
        "Known threat detected",
        "Analysis incomplete",
        "Unable to determine",
    }

    # Temp file should be cleaned up
    assert not Path(context.path).exists()


def test_allowed_extensions_matches_uploader() -> None:
    """Keep this in sync with app.py's file_uploader types."""
    expected = {"pdf", "docx", "jpg", "jpeg", "png"}
    assert ALLOWED_EXTENSIONS == expected


def main() -> None:
    checks = [
        test_sha256_of,
        test_detect_format,
        test_validate_upload_ok,
        test_validate_upload_too_large,
        test_validate_upload_bad_extension,
        test_safe_analyze_success,
        test_safe_analyze_failure,
        test_run_all_validation_failure_returns_failed_module,
        test_run_all_success_returns_real_results,
        test_allowed_extensions_matches_uploader,
    ]

    for check in checks:
        check()
        print(f"[ok] {check.__name__}")

    print(f"\n{len(checks)} pipeline checks passed.")


if __name__ == "__main__":
    main()
