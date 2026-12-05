"""Application settings loaded from environment variables.

Why this file exists
--------------------
Hard-coding passwords or API keys inside source code is a security mistake:
the code may end up on GitHub, in a screenshot, or in a Docker image.
Instead we read settings from *environment variables*. For local development
you can also put them in a file called ``.env`` next to ``app.py``.

``python-dotenv`` reads that ``.env`` file and copies its values into the
environment. It does NOT override variables that are already set, so a real
environment variable always wins.

Defaults are used when a value is missing or clearly invalid, so the app
keeps working instead of crashing.
"""

import os

from dataclasses import dataclass, field

from dotenv import load_dotenv


# Load a local .env file if it exists. override=False means:
# "if the operating system already provides a variable, keep that value".
# This runs once when this module is first imported.
load_dotenv(override=False)


# Default values, kept in one place so tests and documentation can refer to them.
DEFAULT_MAX_UPLOAD_MB = 20
DEFAULT_CLAMD_HOST = "127.0.0.1"
DEFAULT_CLAMD_PORT = 3310


def _read_text(name: str, default: str = "") -> str:
    """Read a text setting from the environment.

    Returns ``default`` when the variable is missing or only whitespace.
    Surrounding whitespace is removed, because it is usually accidental.
    """
    raw_value = os.getenv(name)

    if raw_value is None:
        return default

    cleaned = raw_value.strip()
    if cleaned == "":
        return default

    return cleaned


def _read_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a whole-number setting and keep it inside a safe range.

    If the value is not a number, or is outside ``minimum``..``maximum``,
    we fall back to ``default``. This avoids crashes from typos such as
    ``MAX_UPLOAD_MB=twenty`` or ``CLAMD_PORT=99999``.
    """
    raw_value = _read_text(name)

    if raw_value == "":
        return default

    try:
        number = int(raw_value)
    except ValueError:
        # Not a whole number (for example "20MB" or "abc").
        return default

    if number < minimum or number > maximum:
        return default

    return number


@dataclass(frozen=True)
class Settings:
    """A read-only snapshot of the app configuration.

    ``frozen=True`` means these values cannot be accidentally changed while
    the app is running. Call ``load_settings()`` again to re-read the
    environment if needed.
    """

    max_upload_mb: int
    clamd_host: str
    clamd_port: int

    # API keys are optional. An empty string means "not configured".
    # repr=False keeps the key value out of printed/debug representations,
    # so it does not leak into logs or error messages.
    vt_api_key: str = field(default="", repr=False)
    llm_api_key: str = field(default="", repr=False)

    @property
    def max_upload_bytes(self) -> int:
        """Maximum upload size converted from megabytes to bytes."""
        return self.max_upload_mb * 1024 * 1024

    @property
    def has_vt_key(self) -> bool:
        """True when a VirusTotal API key is configured."""
        return self.vt_api_key != ""

    @property
    def has_llm_key(self) -> bool:
        """True when an LLM API key is configured."""
        return self.llm_api_key != ""


def load_settings() -> Settings:
    """Read all settings from the environment and return them.

    Invalid numbers fall back to their defaults instead of raising an error.
    Missing API keys stay empty instead of stopping the app.
    """
    return Settings(
        max_upload_mb=_read_int(
            "MAX_UPLOAD_MB",
            DEFAULT_MAX_UPLOAD_MB,
            minimum=1,
            maximum=1024,
        ),
        clamd_host=_read_text("CLAMD_HOST", DEFAULT_CLAMD_HOST),
        clamd_port=_read_int(
            "CLAMD_PORT",
            DEFAULT_CLAMD_PORT,
            minimum=1,
            maximum=65535,
        ),
        vt_api_key=_read_text("VT_API_KEY"),
        llm_api_key=_read_text("LLM_API_KEY"),
    )


# A ready-to-use settings object. Import this in the app:
#     from core.config import settings
# If you change environment variables later, call load_settings() again.
settings = load_settings()
