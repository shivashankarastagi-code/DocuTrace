"""Helpers for showing PDF metadata dates honestly.

PDF metadata dates usually look like this:

    D:20240315103000+05'30'

That means 2024-03-15 10:30:00 with a +05:30 timezone offset.
The "D:" means "date", but some software leaves it out.

The helpers in this file do three things:

1. Parse that old PDF date format into normal ISO text
   ("2024-03-15T10:30:00+05:30").
2. Keep the original raw value, because that is what was really found in the
   file. We never throw the raw value away.
3. Put the standard "what this can prove / cannot prove" wording on every
   date Evidence object.

Important: a PDF date is self-reported metadata. It is NOT a trusted event.
It can be edited with free tools, and a wrong computer clock can also write a
wrong date.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

from core.schema import Evidence


# These two strings are the default explanations for PDF date evidence.
# They are deliberately cautious: they never say a date is verified.
INFO_DATE_CAN_PROVE = (
    "It records the date/time value that was written into the PDF metadata "
    "field. That is all the file itself tells us."
)
INFO_DATE_CANNOT_PROVE = (
    "PDF metadata dates are written by software and can be edited with free "
    "tools. A wrong computer clock or timezone can also write a wrong date. "
    "They do not prove when the document was really created or changed."
)


# A PDF date is optional "D:", then a 4-digit year, then optional pairs of
# digits for month, day, hour, minute and second, then an optional timezone.
# Examples that this pattern accepts:
#   D:20240315103000+05'30'
#   D:20240315103000Z
#   D:20240315103000
#   20240315103000-0700
_PDF_DATE_PATTERN = re.compile(
    r"^(?:D:)?"
    r"(?P<year>\d{4})"
    r"(?P<month>\d{2})?"
    r"(?P<day>\d{2})?"
    r"(?P<hour>\d{2})?"
    r"(?P<minute>\d{2})?"
    r"(?P<second>\d{2})?"
    r"(?:(?P<z>Z)|(?P<sign>[+-])(?P<tz_hour>\d{2})'?"
    r"(?:(?P<tz_minute>\d{2})'?)?)?"
    r"\s*$",
    re.IGNORECASE,
)


def _as_text(value: Any) -> str:
    """Turn any value into a clean string without crashing on None."""

    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    return str(value).strip()


def parse_pdf_date(value: Any) -> dict:
    """Parse a PDF-style date string.

    Returns a dictionary with three keys:

        raw       the original text, unchanged (apart from outer spaces)
        readable  ISO text such as "2024-03-15T10:30:00+05:30", or None
        error     a short plain-language error, or None

    This function never raises. If the value is strange, it returns
    readable=None and an error message.
    """

    raw = _as_text(value)
    result = {"raw": raw, "readable": None, "error": None}

    if not raw:
        result["error"] = "the date value is empty"
        return result

    match = _PDF_DATE_PATTERN.match(raw)
    if match is None:
        result["error"] = "this is not a recognisable PDF date string"
        return result

    parts = match.groupdict()

    # Missing month/day/time parts default to the first day and midnight,
    # which is how PDF date strings with partial information are usually read.
    try:
        year = int(parts["year"])
        month = int(parts["month"] or 1)
        day = int(parts["day"] or 1)
        hour = int(parts["hour"] or 0)
        minute = int(parts["minute"] or 0)
        second = int(parts["second"] or 0)
    except (TypeError, ValueError):
        result["error"] = "the date contains a part that is not a number"
        return result

    tzinfo = None
    if parts["z"]:
        tzinfo = timezone.utc
    elif parts["sign"]:
        try:
            tz_hour = int(parts["tz_hour"])
            tz_minute = int(parts["tz_minute"] or 0)
        except (TypeError, ValueError):
            result["error"] = "the timezone offset is not a number"
            return result

        if tz_hour > 23 or tz_minute > 59:
            result["error"] = "the timezone offset is out of range"
            return result

        offset = timedelta(hours=tz_hour, minutes=tz_minute)
        if parts["sign"] == "-":
            offset = -offset
        tzinfo = timezone(offset)

    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
    except ValueError as exc:
        result["error"] = f"the date is not valid: {exc}"
        return result

    result["readable"] = parsed.isoformat()
    return result


def parse_iso_date(value: Any) -> dict:
    """Parse a normal ISO date string (this is what XMP metadata uses).

    Returns the same dictionary shape as parse_pdf_date: raw, readable, error.
    This function also never raises.
    """

    raw = _as_text(value)
    result = {"raw": raw, "readable": None, "error": None}

    if not raw:
        result["error"] = "the date value is empty"
        return result

    text = raw
    # Older Python versions do not understand a trailing "Z" for UTC.
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        result["error"] = f"this is not a recognisable ISO date: {exc}"
        return result

    result["readable"] = parsed.isoformat()
    return result


def parse_any_date(value: Any) -> dict:
    """Try the PDF format first, then the ISO format.

    XMP metadata normally uses ISO dates, while the PDF Info dictionary uses
    the old "D:..." format. Trying both keeps the analyzer simple.
    """

    pdf_result = parse_pdf_date(value)
    if pdf_result["readable"] is not None:
        return pdf_result

    iso_result = parse_iso_date(value)
    if iso_result["readable"] is not None:
        return iso_result

    # Both failed. Return the more useful error message.
    raw = _as_text(value)
    looks_like_iso = "-" in raw or "T" in raw or ":" in raw
    return iso_result if looks_like_iso else pdf_result


def make_timestamp_evidence(
    id: str,
    module: str,
    label: str,
    raw_value: Any,
    source: str,
    editable: bool,
    verification: Literal["recorded", "validated", "n/a"] = "recorded",
    *,
    can_prove: Optional[str] = None,
    cannot_prove: Optional[str] = None,
) -> Evidence:
    """Create an Evidence object for a date/time value.

    The Evidence.value is a small dictionary so we keep both forms:

        {"raw": "D:20240315103000+05'30'",
         "readable": "2024-03-15T10:30:00+05:30"}

    If the date could not be parsed, "parse_error" is added. The raw value is
    always kept. Use readable_timestamp() below to turn this dictionary into
    one display string for the UI.
    """

    parsed = parse_any_date(raw_value)

    evidence_value = {
        "raw": parsed["raw"],
        "readable": parsed["readable"],
    }
    if parsed["error"]:
        evidence_value["parse_error"] = parsed["error"]

    return Evidence(
        id=id,
        module=module,
        label=label,
        value=evidence_value,
        source=source,
        editable=editable,
        verification=verification,
        can_prove=can_prove or INFO_DATE_CAN_PROVE,
        cannot_prove=cannot_prove or INFO_DATE_CANNOT_PROVE,
    )


def readable_timestamp(evidence_value: Any) -> str:
    """Make a friendly display string for a timestamp Evidence.value.

    Example output:
        2024-03-15T10:30:00+05:30 (raw: D:20240315103000+05'30')

    This is a convenience function for the UI. It never raises.
    """

    if not isinstance(evidence_value, dict):
        return _as_text(evidence_value)

    readable = _as_text(evidence_value.get("readable"))
    raw = _as_text(evidence_value.get("raw"))
    error = _as_text(evidence_value.get("parse_error"))

    if readable and raw and readable != raw:
        return f"{readable} (raw: {raw})"
    if readable:
        return readable
    if raw and error:
        return f"{raw} (could not parse: {error})"
    if raw:
        return raw
    return "(empty)"
