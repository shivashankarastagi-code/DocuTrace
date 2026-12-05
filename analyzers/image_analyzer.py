"""
analyzers/image_analyzer.py
===========================

Image analyzer module for DocuTrace.

Analyzes JPEG and PNG images and reports explainable, non-invasive findings:

* JPEG: EXIF metadata via Pillow getexif() — camera make/model, DateTime,
  DateTimeOriginal, DateTimeDigitized, Software, GPS (if present), dimensions.
* PNG: hand-written chunk parser (signature + length/type/data/CRC per chunk)
  that lists chunk types and reads tEXt/iTXt/zTXt/eXIf metadata plus IHDR
  dimensions.

Ground rules followed (see project GROUND RULES):
* Never attempts error-level analysis, tamper detection, or AI-image detection.
* Every code path is wrapped in try/except; corrupted images return
  status="failed" or "partial" with the error recorded.
* Pixel-count limit (MAX_PIXELS) plus Pillow's decompression-bomb protection
  prevent a huge image from exhausting memory.
* Missing metadata is reported as info only — never as proof of tampering.
* Software / date fields are noted as editable — never presented as verified.

Interface required by the shared contract:
    def analyze(ctx: FileContext) -> ModuleResult
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

from PIL import Image
from PIL.Image import DecompressionBombError, DecompressionBombWarning, UnidentifiedImageError

from core.context import FileContext
from core.schema import (
    Evidence,
    Finding,
    ModuleResult,
    Severity,
    Status,
)

# Status is a Literal type (not a class), so we use string literals:
_STATUS_COMPLETED = "completed"
_STATUS_PARTIAL = "partial"
_STATUS_SKIPPED = "skipped"
_STATUS_FAILED = "failed"

# ---------------------------------------------------------------------------
# Safety limits
# ---------------------------------------------------------------------------

# Refuse to process images with more than this many pixels.  A 100 MP image
# can easily consume gigabytes once decoded, so we cap well below that.
MAX_PIXELS = 64_000_000  # 64 megapixels

# Pillow's own decompression-bomb threshold.  We set it to the same limit so
# Pillow raises DecompressionBombError for truly abusive files.
Image.MAX_IMAGE_PIXELS = MAX_PIXELS

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# EXIF tag IDs (decimal / hex)
TAG_MAKE = 0x010F
TAG_MODEL = 0x0110
TAG_SOFTWARE = 0x0131
TAG_DATETIME = 0x0132
TAG_EXIF_IFD = 0x8769   # pointer to Exif sub-IFD
TAG_GPS_IFD = 0x8825    # pointer to GPS sub-IFD
TAG_DATETIME_ORIGINAL = 0x9003
TAG_DATETIME_DIGITIZED = 0x9004

# Common words that indicate the Software field names an editing tool.
EDITING_TOOL_KEYWORDS = (
    "photoshop", "gimp", "paint", "photoscape", "affinity", "pixelmator",
    "corel", "lightroom", "canva", "snapseed", "editor", "editing",
)


# ---------------------------------------------------------------------------
# Evidence / Finding helpers
# ---------------------------------------------------------------------------

def _evidence(
    module: str,
    evidence_id: str,
    label: str,
    value: Any,
    source: str,
    editable: bool,
    verification: str = "recorded",
    can_prove: str = "",
    cannot_prove: str = "",
) -> Evidence:
    """Build an Evidence record.

    Plain language: packages one observed fact about the file — what it is,
    where it came from, and whether a user could easily change it.
    """
    return Evidence(
        id=evidence_id,
        module=module,
        label=label,
        value=value,
        source=source,
        editable=editable,
        verification=verification,
        can_prove=can_prove,
        cannot_prove=cannot_prove,
    )


def _finding(
    module: str,
    finding_id: str,
    category: str,
    severity: Severity,
    title: str,
    detail: str,
    evidence_ids: list[str] | None = None,
    limitations: str = "",
) -> Finding:
    """Build a Finding record.

    Plain language: one conclusion drawn from the evidence — what we noticed,
    why it matters, and what it does NOT prove.
    """
    if evidence_ids is None:
        evidence_ids = []
    return Finding(
        id=finding_id,
        module=module,
        category=category,
        severity=severity,
        title=title,
        detail=detail,
        evidence_ids=list(evidence_ids),
        limitations=limitations,
    )


# ---------------------------------------------------------------------------
# GPS helpers
# ---------------------------------------------------------------------------

def _gps_to_decimal(gps_ifd: dict[int, Any]) -> dict[str, Any] | None:
    """Convert a GPS IFD dictionary into a human-readable decimal location.

    Plain language: takes the raw GPS coordinates (degrees/minutes/seconds
    plus N/S and E/W references) and returns decimal degrees, which are easier
    to read.  Returns None if the IFD lacks enough data.
    """
    try:
        lat = gps_ifd.get(2)
        lat_ref = gps_ifd.get(1)
        lon = gps_ifd.get(4)
        lon_ref = gps_ifd.get(3)
        if lat is None or lon is None:
            return None

        def to_decimal(dms: Any) -> float:
            deg, minute, second = dms[0], dms[1], dms[2]
            return float(deg) + float(minute) / 60.0 + float(second) / 3600.0

        lat_dec = to_decimal(lat)
        lon_dec = to_decimal(lon)
        if lat_ref in ("S", "s"):
            lat_dec = -lat_dec
        if lon_ref in ("W", "w"):
            lon_dec = -lon_dec

        return {
            "latitude": round(lat_dec, 6),
            "longitude": round(lon_dec, 6),
            "latitude_ref": lat_ref,
            "longitude_ref": lon_ref,
            "altitude": gps_ifd.get(6),
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# PNG chunk parser
# ---------------------------------------------------------------------------

def _parse_png_chunks(data: bytes) -> tuple[list[dict[str, Any]], str | None]:
    """Parse a PNG file into a list of chunk dictionaries.

    Plain language: walks the PNG byte-by-byte.  After the 8-byte signature,
    every chunk is: length (4 bytes) + type (4 bytes) + data + CRC (4 bytes).
    Returns the list of chunks and an error message (or None if parsing OK).

    This parser never decodes image pixel data — it only reads the chunk
    directory, so a malicious PNG cannot force us to allocate huge buffers.
    """
    chunks: list[dict[str, Any]] = []
    error: str | None = None

    if not data.startswith(PNG_SIGNATURE):
        return chunks, "not a PNG file (missing signature)"

    pos = 8
    try:
        while pos < len(data):
            # Need at least: length(4) + type(4)
            if pos + 8 > len(data):
                error = "truncated chunk header"
                break
            length = struct.unpack(">I", data[pos:pos + 4])[0]
            pos += 4
            chunk_type = data[pos:pos + 4].decode("latin-1")
            pos += 4
            # Need data(length) + CRC(4)
            if pos + length + 4 > len(data):
                error = f"truncated chunk data for {chunk_type}"
                break
            chunk_data = data[pos:pos + length]
            pos += length
            crc = data[pos:pos + 4]
            pos += 4
            chunks.append(
                {
                    "type": chunk_type,
                    "length": length,
                    "data": chunk_data,
                    "crc": crc,
                }
            )
            # IEND marks the end of the PNG; stop there.
            if chunk_type == "IEND":
                break
    except Exception as exc:  # pragma: no cover - defensive
        error = f"chunk parse error: {exc}"

    return chunks, error


def _read_png_text_chunk(chunk: dict[str, Any]) -> str | None:
    """Extract human-readable text from a tEXt / iTXt / zTXt chunk.

    Plain language: turns a raw metadata chunk into a short string we can show
    the user.  zTXt data is deflate-compressed; we decompress it in memory
    only (never written to disk).
    """
    ctype = chunk["type"]
    data = chunk["data"]

    try:
        if ctype == "tEXt":
            # Format: keyword\0text
            if b"\x00" in data:
                keyword, text = data.split(b"\x00", 1)
                return f"{keyword.decode('utf-8', 'replace')}: {text.decode('utf-8', 'replace')}"
            return data.decode("utf-8", "replace")

        if ctype == "zTXt":
            # Format: keyword\0compressed_text (deflate)
            if b"\x00" in data:
                keyword, compressed = data.split(b"\x00", 1)
                text = zlib.decompress(compressed).decode("utf-8", "replace")
                return f"{keyword.decode('utf-8', 'replace')}: {text}"

        if ctype == "iTXt":
            # Format: keyword\0flag\0method\0lang\0translated_keyword\0text
            parts = data.split(b"\x00")
            if len(parts) >= 6:
                text = parts[5].decode("utf-8", "replace")
                keyword = parts[0].decode("utf-8", "replace")
                return f"{keyword}: {text}"
            return data.decode("utf-8", "replace")

        if ctype == "eXIf":
            # eXIf contains a TIFF-like EXIF block.  We record its presence
            # and length but do not parse the TIFF structure here.
            return f"eXIf block present ({len(data)} bytes)"
    except Exception as exc:  # pragma: no cover - defensive
        return f"<could not read {ctype}: {exc}>"

    return None


def _read_ihdr(chunk: dict[str, Any]) -> dict[str, Any] | None:
    """Read width/height from an IHDR chunk.

    Plain language: the IHDR chunk holds the image dimensions.  We unpack just
    the width and height fields and ignore everything else.
    """
    data = chunk["data"]
    if len(data) < 8:
        return None
    width, height = struct.unpack(">II", data[:8])
    return {"width": width, "height": height}


# ---------------------------------------------------------------------------
# EXIF helpers (JPEG)
# ---------------------------------------------------------------------------

def _flatten_exif(exif: Any) -> dict[str, Any]:
    """Pull the EXIF fields we care about into a plain dict.

    Plain language: reads camera make/model, dates, software, and GPS from the
    Pillow Exif object, including the nested Exif and GPS sub-IFDs.
    """
    flat: dict[str, Any] = {}

    try:
        flat["make"] = exif.get(TAG_MAKE)
        flat["model"] = exif.get(TAG_MODEL)
        flat["software"] = exif.get(TAG_SOFTWARE)
        flat["datetime"] = exif.get(TAG_DATETIME)

        exif_ifd = exif.get_ifd(TAG_EXIF_IFD) or {}
        flat["datetime_original"] = exif_ifd.get(TAG_DATETIME_ORIGINAL)
        # Fallback: some writers store DateTimeOriginal in the main IFD.
        if flat["datetime_original"] is None:
            flat["datetime_original"] = exif.get(TAG_DATETIME_ORIGINAL)
        flat["datetime_digitized"] = exif_ifd.get(TAG_DATETIME_DIGITIZED)
        if flat["datetime_digitized"] is None:
            flat["datetime_digitized"] = exif.get(TAG_DATETIME_DIGITIZED)

        gps_ifd = exif.get_ifd(TAG_GPS_IFD) or {}
        flat["gps_ifd"] = gps_ifd
        flat["gps_decimal"] = _gps_to_decimal(gps_ifd) if gps_ifd else None
    except Exception:  # pragma: no cover - defensive
        pass

    return flat


# ---------------------------------------------------------------------------
# JPEG analysis
# ---------------------------------------------------------------------------

def _analyze_jpeg(ctx: FileContext) -> ModuleResult:
    """Analyze a JPEG file's EXIF metadata.

    Plain language: opens the JPEG with Pillow, reads the EXIF dictionary
    (make, model, dates, software, GPS), reports dimensions, and emits
    findings for GPS presence, editing-software fields, inconsistent dates,
    or missing metadata.
    """
    module = "image_analyzer"
    result = ModuleResult(module=module, status=_STATUS_COMPLETED)

    try:
        im = Image.open(ctx.path)
    except UnidentifiedImageError as exc:
        result.status = _STATUS_FAILED
        result.errors.append(f"cannot open image: {exc}")
        return result
    except DecompressionBombError as exc:
        result.status = _STATUS_FAILED
        result.errors.append(f"image exceeds pixel limit: {exc}")
        return result
    except Exception as exc:
        result.status = _STATUS_FAILED
        result.errors.append(f"cannot open image: {exc}")
        return result

    # --- dimensions evidence ---------------------------------------------
    width, height = im.size
    pixel_count = width * height
    result.evidence.append(
        _evidence(
            module,
            "image.jpeg.dimensions",
            "Image dimensions",
            {"width": width, "height": height, "pixels": pixel_count},
            "Pillow Image.size",
            editable=True,
            can_prove="The image's width and height in pixels.",
            cannot_prove="Nothing about the image's origin or authenticity.",
        )
    )

    # Pixel-count safety check (defense in depth alongside Pillow's limit).
    if pixel_count > MAX_PIXELS:
        result.status = _STATUS_PARTIAL
        result.warnings.append(
            f"image has {pixel_count} pixels, above the {MAX_PIXELS} limit; "
            "pixel data not decoded."
        )
        # Still report what we can from the header (dimensions already read).
        return result

    # --- EXIF ------------------------------------------------------------
    try:
        exif = im.getexif()
    except Exception as exc:
        exif = None
        result.warnings.append(f"could not read EXIF: {exc}")

    if exif is None or len(exif) == 0:
        # No EXIF at all.  Info-only finding with the tampering disclaimer.
        result.evidence.append(
            _evidence(
                module,
                "image.jpeg.exif_present",
                "EXIF metadata present",
                False,
                "Pillow Image.getexif()",
                editable=True,
                can_prove="No EXIF metadata was found in the file.",
                cannot_prove="Missing metadata is NOT proof of tampering; "
                "messaging apps and screenshots strip EXIF routinely.",
            )
        )
        result.findings.append(
            _finding(
                module,
                "image.jpeg.no_exif",
                "info",
                "info",
                "No EXIF metadata",
                "The image contains no EXIF metadata (camera, dates, software, GPS). "
                "This is normal for screenshots and images sent through messaging "
                "apps, which strip metadata.  Missing metadata is NOT proof of "
                "tampering or forgery.",
                limitations="Missing metadata cannot be used to infer anything "
                "about the image's history.",
            )
        )
        return result

    flat = _flatten_exif(exif)

    # Camera make / model
    make = flat.get("make")
    model = flat.get("model")
    if make or model:
        result.evidence.append(
            _evidence(
                module,
                "image.jpeg.exif.camera",
                "Camera make and model",
                {"make": make, "model": model},
                "EXIF Make / Model tags",
                editable=True,
                can_prove="The make/model strings recorded in the EXIF data.",
                cannot_prove="Strings are user-editable and do not verify the "
                "actual camera used.",
            )
        )

    # Dates
    dt = flat.get("datetime")
    dto = flat.get("datetime_original")
    dtd = flat.get("datetime_digitized")
    if dt or dto or dtd:
        result.evidence.append(
            _evidence(
                module,
                "image.jpeg.exif.dates",
                "EXIF date fields",
                {
                    "DateTime": dt,
                    "DateTimeOriginal": dto,
                    "DateTimeDigitized": dtd,
                },
                "EXIF DateTime / DateTimeOriginal / DateTimeDigitized tags",
                editable=True,
                can_prove="The date strings recorded in the EXIF data.",
                cannot_prove="EXIF dates are easily edited and are not verified "
                "events; they cannot prove when a photo was taken.",
            )
        )
        # Inconsistent dates: DateTimeOriginal vs DateTimeDigitized differ.
        if dto and dtd and str(dto) != str(dtd):
            result.findings.append(
                _finding(
                    module,
                    "image.jpeg.date_inconsistent",
                    "metadata",
                    "low",
                    "Inconsistent EXIF date fields",
                    "DateTimeOriginal and DateTimeDigitized differ.  This can "
                    "happen when metadata is edited, but it is not proof of "
                    "tampering because EXIF dates are user-editable.",
                    evidence_ids=["image.jpeg.exif.dates"],
                    limitations="EXIF dates are editable; inconsistency does "
                    "not establish forgery.",
                )
            )

    # Software field
    software = flat.get("software")
    if software:
        software_str = str(software)
        is_editor = any(k in software_str.lower() for k in EDITING_TOOL_KEYWORDS)
        result.evidence.append(
            _evidence(
                module,
                "image.jpeg.exif.software",
                "Software field",
                software_str,
                "EXIF Software tag",
                editable=True,
                can_prove="The Software string recorded in the EXIF data.",
                cannot_prove="The Software field is easily edited and does not "
                "prove the image content was altered.",
            )
        )
        result.findings.append(
            _finding(
                module,
                "image.jpeg.software_editor",
                "metadata",
                "info" if not is_editor else "low",
                "Software field names an editing tool"
                if is_editor else "Software field present",
                f"The EXIF Software field names '{software_str}'.  This field is "
                "editable and does NOT prove the image content was altered; it "
                "only records which program wrote or last saved the file.",
                evidence_ids=["image.jpeg.exif.software"],
                limitations="Software field is user-editable; presence of an "
                "editor name is not evidence of content alteration.",
            )
        )

    # GPS
    gps_ifd = flat.get("gps_ifd") or {}
    gps_decimal = flat.get("gps_decimal")
    if gps_ifd:
        result.evidence.append(
            _evidence(
                module,
                "image.jpeg.exif.gps",
                "GPS location data",
                {"gps_ifd": gps_ifd, "decimal": gps_decimal},
                "EXIF GPS IFD",
                editable=True,
                can_prove="GPS coordinate data recorded in the EXIF data.",
                cannot_prove="GPS data is editable and only shows where the "
                "camera was configured to be (or where the file claims).",
            )
        )
        result.findings.append(
            _finding(
                module,
                "image.jpeg.gps_present",
                "metadata",
                "low",
                "GPS location data present",
                "The image contains GPS coordinates in its EXIF data, meaning "
                "location information is being shared with anyone who receives "
                "the file.  Consider removing EXIF before publishing if privacy "
                "is a concern.",
                evidence_ids=["image.jpeg.exif.gps"],
                limitations="GPS data is editable; coordinates are not a "
                "verified record of where the photo was taken.",
            )
        )

    return result


# ---------------------------------------------------------------------------
# PNG analysis
# ---------------------------------------------------------------------------

def _analyze_png(ctx: FileContext) -> ModuleResult:
    """Analyze a PNG file's chunk structure and text metadata.

    Plain language: parses the PNG chunk directory (signature, then
    length/type/data/CRC for each chunk), lists chunk types, reads IHDR
    dimensions, and extracts text from tEXt/iTXt/zTXt/eXIf chunks.  Emits
    findings for missing metadata or editor-named software fields.
    """
    module = "image_analyzer"
    result = ModuleResult(module=module, status=_STATUS_COMPLETED)

    try:
        data = Path(ctx.path).read_bytes()
    except Exception as exc:
        result.status = _STATUS_FAILED
        result.errors.append(f"cannot read file: {exc}")
        return result

    # File size safety (png files are small, but be consistent).
    if len(data) > MAX_PIXELS:  # reuse pixel limit as a byte-size guard
        result.status = _STATUS_PARTIAL
        result.warnings.append(f"file is {len(data)} bytes; treating as large.")
        return result

    # --- signature + chunk parse -----------------------------------------
    chunks, parse_error = _parse_png_chunks(data)
    if parse_error:
        result.status = _STATUS_FAILED
        result.errors.append(f"PNG parse error: {parse_error}")
        return result

    chunk_types = [c["type"] for c in chunks]
    result.evidence.append(
        _evidence(
            module,
            "image.png.chunks",
            "PNG chunk types",
            chunk_types,
            "PNG chunk directory (length/type/data/CRC)",
            editable=True,
            can_prove="The sequence of chunk types stored in the PNG.",
            cannot_prove="Chunk types describe container structure, not image "
            "content or authenticity.",
        )
    )

    # --- IHDR dimensions -------------------------------------------------
    dimensions = None
    for chunk in chunks:
        if chunk["type"] == "IHDR":
            dimensions = _read_ihdr(chunk)
            break
    if dimensions:
        width = dimensions["width"]
        height = dimensions["height"]
        pixel_count = width * height
        result.evidence.append(
            _evidence(
                module,
                "image.png.dimensions",
                "Image dimensions",
                {"width": width, "height": height, "pixels": pixel_count},
                "PNG IHDR chunk",
                editable=True,
                can_prove="The image's width and height in pixels.",
                cannot_prove="Nothing about the image's origin or authenticity.",
            )
        )
        if pixel_count > MAX_PIXELS:
            result.status = _STATUS_PARTIAL
            result.warnings.append(
                f"image has {pixel_count} pixels, above the {MAX_PIXELS} "
                "limit; not decoded further."
            )
            return result
    else:
        result.warnings.append("no IHDR chunk found; dimensions unknown")

    # --- text metadata chunks --------------------------------------------
    text_chunks = [
        c for c in chunks if c["type"] in ("tEXt", "iTXt", "zTXt", "eXIf")
    ]
    text_values: list[str] = []
    for chunk in text_chunks:
        text = _read_png_text_chunk(chunk)
        if text:
            text_values.append(text)

    if text_values:
        result.evidence.append(
            _evidence(
                module,
                "image.png.text_metadata",
                "PNG text metadata",
                text_values,
                "PNG tEXt / iTXt / zTXt / eXIf chunks",
                editable=True,
                can_prove="The text strings stored in the PNG metadata chunks.",
                cannot_prove="Metadata chunks are editable and do not prove "
                "anything about image content.",
            )
        )
        # Check for software/editor mentions in text metadata.
        joined = " | ".join(text_values).lower()
        is_editor = any(k in joined for k in EDITING_TOOL_KEYWORDS)
        result.findings.append(
            _finding(
                module,
                "image.png.text_metadata_present",
                "info",
                "info" if not is_editor else "low",
                "PNG text metadata present",
                f"The PNG contains {len(text_values)} text metadata chunk(s). "
                "These are editable and do not prove anything about the image "
                "content."
                + (" The text mentions an editing tool." if is_editor else ""),
                limitations="PNG text metadata is user-editable.",
            )
        )
    else:
        result.evidence.append(
            _evidence(
                module,
                "image.png.no_text_metadata",
                "PNG text metadata present",
                False,
                "PNG chunk directory",
                editable=True,
                can_prove="No tEXt / iTXt / zTXt / eXIf chunks were found.",
                cannot_prove="Missing metadata is NOT proof of tampering; "
                "many tools save PNGs without text chunks.",
            )
        )
        result.findings.append(
            _finding(
                module,
                "image.png.no_text_metadata",
                "info",
                "info",
                "No PNG text metadata",
                "The PNG has no tEXt/iTXt/zTXt/eXIf metadata chunks.  This is "
                "normal and NOT proof of tampering — many editors and screenshot "
                "tools save PNGs without embedded text.",
                limitations="Missing metadata cannot be used to infer anything "
                "about the image's history.",
            )
        )

    return result


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def analyze(ctx: FileContext) -> ModuleResult:
    """Analyze an image file and return a ModuleResult.

    Plain language: the entry point for this module.  Based on
    ctx.detected_format ('jpeg' or 'png'), it runs the matching analyzer and
    returns evidence + findings.  Any unexpected error is caught and reported
    as status="failed" with the error message — the module never crashes.

    This module does NOT attempt error-level analysis, tamper detection, or
    AI-image detection.  It only reports container structure and embedded
    metadata, all of which is user-editable.
    """
    module = "image_analyzer"
    fmt = (ctx.detected_format or "").lower()

    try:
        if fmt == "jpeg":
            return _analyze_jpeg(ctx)
        if fmt == "png":
            return _analyze_png(ctx)
        # Unsupported format for this module.
        return ModuleResult(
            module=module,
            status=_STATUS_SKIPPED,
            warnings=[
                f"image_analyzer does not support format '{ctx.detected_format}'; "
                "only jpeg and png are analyzed."
            ],
        )
    except Exception as exc:  # pragma: no cover - top-level safety net
        return ModuleResult(
            module=module,
            status=_STATUS_FAILED,
            errors=[f"unexpected error in image_analyzer: {exc}"],
        )
