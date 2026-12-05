"""Pytest configuration and shared fixtures for DocuTrace tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make the project root importable.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Ensure tests directory is importable too (for make_test_pdfs).
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))


@pytest.fixture
def paths() -> dict:
    """Build all test PDFs and return {name: Path}.

    This fixture creates the test corpus used by test_pdf_metadata.py:
    normal, metadata_mismatch, no_metadata, encrypted, broken, incremental.
    """
    from make_test_pdfs import build_all

    return build_all()
