"""DocuTrace HTTP API server (Starlette + Uvicorn).

Thin integration layer connecting the React frontend to the existing Python
forensic backend without modifying any core, security, analyzer, risk, or
report logic.

Run locally:
    uvicorn api.server:app --host 127.0.0.1 --port 8000 --reload
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio
from starlette.applications import Starlette
from starlette.datastructures import UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

# Ensure "import core..." works regardless of working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import settings  # noqa: E402
from core.pipeline import ALLOWED_EXTENSIONS, run_all  # noqa: E402
from core.schema import Assessment, ModuleResult  # noqa: E402
from report.builder import build_html_report  # noqa: E402
from report.pdf_builder import build_pdf_report  # noqa: E402
from security.clamav_scan import _connect_clamd  # noqa: E402


# ---------------------------------------------------------------------------
# Ephemeral in-memory report cache (for JSON / HTML / PDF export downloads)
# ---------------------------------------------------------------------------
_REPORT_TTL_SECONDS = 3600  # 1 hour
_MAX_CACHED_REPORTS = 50
_HARD_STREAM_CAP_BYTES = max(
    settings.max_upload_bytes * 2,
    settings.max_upload_bytes + 10 * 1024 * 1024,
)


class _ReportStore:
    """Thread-safe bounded TTL store for completed analysis outcomes."""

    def __init__(self, max_items: int = _MAX_CACHED_REPORTS, ttl: int = _REPORT_TTL_SECONDS) -> None:
        self._max_items = max_items
        self._ttl = ttl
        self._lock = threading.Lock()
        self._items: dict[str, tuple[float, dict[str, Any], list[ModuleResult], Assessment]] = {}

    def _evict_locked(self, now: float) -> None:
        expired = [k for k, (ts, _, _, _) in self._items.items() if now - ts > self._ttl]
        for k in expired:
            self._items.pop(k, None)
        while len(self._items) >= self._max_items:
            oldest_key = min(self._items, key=lambda k: self._items[k][0])
            self._items.pop(oldest_key, None)

    def put(
        self,
        context_dict: dict[str, Any],
        results: list[ModuleResult],
        assessment: Assessment,
    ) -> str:
        report_id = str(uuid.uuid4())
        now = time.monotonic()
        with self._lock:
            self._evict_locked(now)
            self._items[report_id] = (now, context_dict, results, assessment)
        return report_id

    def get(
        self, report_id: str
    ) -> tuple[dict[str, Any], list[ModuleResult], Assessment] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(report_id)
            if entry is None:
                return None
            ts, context_dict, results, assessment = entry
            if now - ts > self._ttl:
                self._items.pop(report_id, None)
                return None
            return context_dict, results, assessment


_store = _ReportStore()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sanitize_filename(raw_name: str | None) -> str:
    """Strip directory components and control characters from an uploaded name."""
    if not raw_name:
        return "uploaded-file"
    # Handle both POSIX and Windows separators safely.
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return cleaned or "uploaded-file"


def _check_clamav_status() -> dict[str, Any]:
    """Check whether the configured ClamAV daemon responds to ping()."""
    try:
        cd = _connect_clamd()
        version: str | None = None
        try:
            version = str(cd.version()).strip()
        except Exception:
            version = None
        return {
            "reachable": True,
            "version": version,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "reachable": False,
            "version": None,
            "error": f"{type(exc).__name__}: {exc}",
        }


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes | None:
    """Read an UploadFile in chunks, aborting early if it exceeds max_bytes."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 1024 * 1024  # 1 MB
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _serialize_context(ctx: Any) -> dict[str, Any]:
    """Return safe FileContext fields without exposing internal server paths."""
    return {
        "original_name": ctx.original_name,
        "detected_format": ctx.detected_format,
        "sha256": ctx.sha256,
        "size": ctx.size,
    }


def _build_json_bytes(
    context_dict: dict[str, Any],
    results: list[ModuleResult],
    assessment: Assessment,
) -> bytes:
    payload = {
        "context": context_dict,
        "results": [asdict(result) for result in results],
        "assessment": asdict(assessment),
    }
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


# ---------------------------------------------------------------------------
# Route handlers
# ---------------------------------------------------------------------------
async def health_endpoint(request: Request) -> JSONResponse:
    """Return backend health, configuration limits, and scanner availability."""
    clamav_status = await anyio.to_thread.run_sync(_check_clamav_status)
    return JSONResponse(
        {
            "status": "ok",
            "max_upload_mb": settings.max_upload_mb,
            "max_upload_bytes": settings.max_upload_bytes,
            "supported_extensions": sorted(ALLOWED_EXTENSIONS),
            "clamav": clamav_status,
            "virustotal_configured": settings.has_vt_key,
            "llm_configured": settings.has_llm_key,
            "history_persisted": False,
        }
    )


async def analyze_endpoint(request: Request) -> JSONResponse:
    """Accept a multipart file upload, run the real Python pipeline, and return JSON."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > _HARD_STREAM_CAP_BYTES:
                return JSONResponse(
                    {
                        "error": (
                            f"Upload exceeds maximum allowed size of "
                            f"{settings.max_upload_mb} MB."
                        )
                    },
                    status_code=413,
                )
        except ValueError:
            pass

    try:
        form = await request.form()
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(
            {"error": f"Invalid multipart upload request: {type(exc).__name__}"},
            status_code=400,
        )

    uploaded = form.get("file")
    if not isinstance(uploaded, UploadFile):
        return JSONResponse(
            {"error": "Missing 'file' field in multipart form data."},
            status_code=400,
        )

    safe_name = _sanitize_filename(uploaded.filename)
    try:
        file_bytes = await _read_upload_bounded(uploaded, _HARD_STREAM_CAP_BYTES)
    finally:
        await uploaded.close()

    if file_bytes is None:
        return JSONResponse(
            {
                "error": (
                    f"Upload exceeds maximum allowed size of "
                    f"{settings.max_upload_mb} MB."
                )
            },
            status_code=413,
        )

    try:
        outcome = await anyio.to_thread.run_sync(run_all, file_bytes, safe_name)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(
            {"error": f"Analysis pipeline failed unexpectedly: {type(exc).__name__}"},
            status_code=500,
        )

    context_dict = _serialize_context(outcome["context"])
    results: list[ModuleResult] = outcome["results"]
    assessment: Assessment = outcome["assessment"]

    report_id = _store.put(context_dict, results, assessment)
    analyzed_at = datetime.now(timezone.utc).isoformat()

    return JSONResponse(
        {
            "report_id": report_id,
            "analyzed_at": analyzed_at,
            "context": context_dict,
            "results": [asdict(r) for r in results],
            "assessment": asdict(assessment),
        }
    )


async def download_report_endpoint(request: Request) -> Response:
    """Generate and download a JSON, HTML, or PDF report for a cached scan."""
    report_id = request.path_params.get("report_id", "")
    fmt = request.query_params.get("format", "json").lower().strip()

    if fmt not in {"json", "html", "pdf"}:
        return JSONResponse(
            {"error": f"Unsupported report format '{fmt}'. Allowed: json, html, pdf."},
            status_code=400,
        )

    cached = _store.get(report_id)
    if cached is None:
        return JSONResponse(
            {
                "error": (
                    "Report not found or expired on the server. "
                    "Please re-analyze the document to generate a fresh export."
                )
            },
            status_code=404,
        )

    context_dict, results, assessment = cached
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    if fmt == "json":
        data = await anyio.to_thread.run_sync(_build_json_bytes, context_dict, results, assessment)
        return Response(
            content=data,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="doctrace-report-{timestamp}.json"'
            },
        )

    if fmt == "html":
        html = await anyio.to_thread.run_sync(
            build_html_report, context_dict, results, assessment
        )
        return Response(
            content=html.encode("utf-8"),
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="doctrace-report-{timestamp}.html"'
            },
        )

    # fmt == "pdf"
    try:
        pdf_bytes = await anyio.to_thread.run_sync(
            build_pdf_report, context_dict, results, assessment
        )
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(
            {"error": f"PDF report could not be generated: {type(exc).__name__}: {exc}"},
            status_code=500,
        )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="doctrace-report-{timestamp}.pdf"'
        },
    )


# ---------------------------------------------------------------------------
# Application assembly + optional production SPA serving
# ---------------------------------------------------------------------------
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"


async def spa_fallback(request: Request) -> Response:
    """Serve built Vite SPA assets if frontend/dist exists."""
    req_path = request.path_params.get("full_path", "").lstrip("/")
    if req_path and FRONTEND_DIST.is_dir():
        candidate = (FRONTEND_DIST / req_path).resolve()
        dist_root = FRONTEND_DIST.resolve()
        if dist_root in candidate.parents and candidate.is_file():
            return FileResponse(candidate)

    index_file = FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return JSONResponse(
        {
            "message": (
                "DocuTrace API is running. Start the Vite dev server in frontend/ "
                "or build frontend/dist for single-origin serving."
            )
        }
    )


routes: list[Route | Mount] = [
    Route("/api/health", health_endpoint, methods=["GET"]),
    Route("/api/analyze", analyze_endpoint, methods=["POST"]),
    Route("/api/reports/{report_id}/download", download_report_endpoint, methods=["GET"]),
]

if (FRONTEND_DIST / "assets").is_dir():
    routes.append(Mount("/assets", app=StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets"))

routes.append(Route("/{full_path:path}", spa_fallback, methods=["GET"]))
routes.append(Route("/", spa_fallback, methods=["GET"]))

app = Starlette(debug=False, routes=routes)

# Restrict CORS to configured origins (primarily Vite local dev server).
_cors_raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
_cors_origins = [origin.strip() for origin in _cors_raw.split(",") if origin.strip()]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response


app.add_middleware(_SecurityHeadersMiddleware)


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
