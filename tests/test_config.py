"""Tests for core/config.py.

Run from the project folder:
    python tests/test_config.py

These tests use plain asserts, so no extra test framework is needed.
They temporarily change environment variables and always restore them.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


# Make sure "import core..." works no matter where the command is run from.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.config import (  # noqa: E402  (import after sys.path change)
    DEFAULT_CLAMD_HOST,
    DEFAULT_CLAMD_PORT,
    DEFAULT_MAX_UPLOAD_MB,
    Settings,
    load_settings,
)


SETTING_NAMES = [
    "MAX_UPLOAD_MB",
    "CLAMD_HOST",
    "CLAMD_PORT",
    "VT_API_KEY",
    "LLM_API_KEY",
]


def _remove_settings_from_environment() -> dict:
    """Remove our variables and return the old values so we can restore them."""
    saved_values = {}
    for name in SETTING_NAMES:
        saved_values[name] = os.environ.get(name)
        os.environ.pop(name, None)
    return saved_values


def _restore_environment(saved_values: dict) -> None:
    """Put the environment back exactly as it was before the test."""
    for name, value in saved_values.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def check_defaults() -> None:
    """With no variables set, the documented defaults are used."""
    saved = _remove_settings_from_environment()
    try:
        settings = load_settings()

        assert isinstance(settings, Settings)
        assert settings.max_upload_mb == DEFAULT_MAX_UPLOAD_MB == 20
        assert settings.clamd_host == DEFAULT_CLAMD_HOST == "127.0.0.1"
        assert settings.clamd_port == DEFAULT_CLAMD_PORT == 3310
        assert settings.max_upload_bytes == 20 * 1024 * 1024
        assert settings.vt_api_key == ""
        assert settings.llm_api_key == ""
        assert settings.has_vt_key is False
        assert settings.has_llm_key is False
    finally:
        _restore_environment(saved)


def check_custom_values() -> None:
    """Valid variables override the defaults."""
    saved = _remove_settings_from_environment()
    try:
        os.environ["MAX_UPLOAD_MB"] = "5"
        os.environ["CLAMD_HOST"] = "clamav"
        os.environ["CLAMD_PORT"] = "3311"
        os.environ["VT_API_KEY"] = "test-vt-key"
        os.environ["LLM_API_KEY"] = "test-llm-key"

        settings = load_settings()

        assert settings.max_upload_mb == 5
        assert settings.clamd_host == "clamav"
        assert settings.clamd_port == 3311
        assert settings.vt_api_key == "test-vt-key"
        assert settings.llm_api_key == "test-llm-key"
        assert settings.has_vt_key is True
        assert settings.has_llm_key is True
    finally:
        _restore_environment(saved)


def check_invalid_values_fall_back() -> None:
    """Bad numbers fall back to defaults instead of crashing."""
    saved = _remove_settings_from_environment()
    try:
        os.environ["MAX_UPLOAD_MB"] = "abc"
        os.environ["CLAMD_PORT"] = "70000"
        os.environ["CLAMD_HOST"] = "   "

        settings = load_settings()

        assert settings.max_upload_mb == 20
        assert settings.clamd_port == 3310
        assert settings.clamd_host == "127.0.0.1"
    finally:
        _restore_environment(saved)


def check_keys_hidden_from_repr() -> None:
    """API key values must not appear when Settings is printed or logged."""
    saved = _remove_settings_from_environment()
    try:
        os.environ["VT_API_KEY"] = "super-secret-vt-value"
        os.environ["LLM_API_KEY"] = "super-secret-llm-value"

        settings = load_settings()
        printed = repr(settings)

        assert "super-secret-vt-value" not in printed
        assert "super-secret-llm-value" not in printed
    finally:
        _restore_environment(saved)


def check_env_file_is_loaded() -> None:
    """A .env file in the working folder is read by python-dotenv.

    It runs in a separate Python process with a temporary working folder so
    it cannot affect this test process.
    """
    with tempfile.TemporaryDirectory() as temporary_folder:
        env_file = Path(temporary_folder) / ".env"
        env_file.write_text(
            "MAX_UPLOAD_MB=7\n"
            "CLAMD_HOST=from-dotenv\n"
            "CLAMD_PORT=9999\n"
            "VT_API_KEY=dotenv-key\n",
            encoding="utf-8",
        )

        child_environment = os.environ.copy()
        for name in SETTING_NAMES:
            child_environment.pop(name, None)
        child_environment["PYTHONPATH"] = str(PROJECT_ROOT)

        code = (
            "from core.config import load_settings\n"
            "s = load_settings()\n"
            "print(s.max_upload_mb, s.clamd_host, s.clamd_port, s.vt_api_key)\n"
        )

        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=temporary_folder,
            env=child_environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

        assert completed.returncode == 0, completed.stderr
        assert completed.stdout.strip() == "7 from-dotenv 9999 dotenv-key"


def main() -> None:
    checks = [
        check_defaults,
        check_custom_values,
        check_invalid_values_fall_back,
        check_keys_hidden_from_repr,
        check_env_file_is_loaded,
    ]

    for check in checks:
        check()
        print(f"[ok] {check.__name__}")

    print(f"\n{len(checks)} config checks passed.")


if __name__ == "__main__":
    main()
