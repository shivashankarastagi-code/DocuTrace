"""End-to-end HTTP integration tests for api/server.py.

Spins up the real Starlette/Uvicorn ASGI server on an ephemeral localhost
port and verifies health checks, multipart uploads across supported formats,
disguised/oversized rejections, ClamAV / EICAR handling (when clamd is
reachable), path-leak prevention, and JSON/HTML/PDF report downloads.

Run from project root:
    pytest tests/test_api.py
"""

from __future__ import annotations

import io
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import settings  # noqa: E402
from security.clamav_scan import _connect_clamd  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _TestServer:
    def __init__(self) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen[str] | None = None
        self.session = requests.Session()
        self.session.trust_env = False

    def __enter__(self) -> "_TestServer":
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "api.server:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--log-level",
                "error",
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
        )
        deadline = time.monotonic() + 20.0
        last_err: str = ""
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"Uvicorn exited early ({self.proc.returncode})"
                )
            try:
                r = self.session.get(f"{self.base_url}/api/health", timeout=3)
                if r.status_code == 200:
                    return self
                last_err = f"HTTP {r.status_code}: {r.text}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                time.sleep(0.2)
        raise RuntimeError(f"Test Uvicorn server did not become ready in time ({last_err}).")

    def __exit__(self, exc_type, exc, tb) -> None:
        self.session.close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def _make_pdf_bytes() -> bytes:
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.setTitle("API Integration PDF")
    c.setAuthor("DocuTrace QA")
    c.drawString(72, 720, "DocuTrace API Test")
    c.showPage()
    c.save()
    return buf.getvalue()


def _make_docx_bytes() -> bytes:
    from docx import Document

    buf = io.BytesIO()
    doc = Document()
    doc.add_paragraph("DocuTrace API DOCX Test")
    doc.core_properties.title = "API DOCX"
    doc.core_properties.author = "DocuTrace QA"
    doc.save(buf)
    return buf.getvalue()


def _make_jpeg_with_exif() -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    img = Image.new("RGB", (32, 32), "brown")
    exif = Image.Exif()
    exif[271] = "TestCam"
    exif[36867] = "2024:03:15 10:30:00"
    img.save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


def _make_png_bytes() -> bytes:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    buf = io.BytesIO()
    img = Image.new("RGB", (24, 24), "teal")
    info = PngInfo()
    info.add_text("Comment", "API PNG test")
    img.save(buf, "PNG", pnginfo=info)
    return buf.getvalue()


def test_api_end_to_end_workflows() -> None:
    with _TestServer() as srv:
        http = srv.session
        # 1. Health endpoint
        health = http.get(f"{srv.base_url}/api/health", timeout=10)
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["status"] == "ok"
        assert hdata["max_upload_mb"] == settings.max_upload_mb
        assert "pdf" in hdata["supported_extensions"]
        # Ensure secrets are never exposed
        assert "vt_api_key" not in hdata
        assert "llm_api_key" not in hdata
        # Ensure security headers exist
        assert health.headers.get("X-Content-Type-Options") == "nosniff"
        assert health.headers.get("X-Frame-Options") == "DENY"

        # 2. Normal PDF upload + report downloads (JSON / HTML / PDF)
        pdf_bytes = _make_pdf_bytes()
        resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("../dir/report_sample.pdf", pdf_bytes, "application/pdf")},
            timeout=30,
        )
        assert resp.status_code == 200, resp.text
        pdata = resp.json()
        assert pdata["context"]["original_name"] == "report_sample.pdf"
        assert "path" not in pdata["context"]
        assert pdata["context"]["detected_format"] == "pdf"
        assert len(pdata["context"]["sha256"]) == 64

        report_id = pdata["report_id"]
        for fmt, prefix in [
            ("json", b"{"),
            ("html", b"<!DOCTYPE html>"),
            ("pdf", b"%PDF-"),
        ]:
            dl = http.get(
                f"{srv.base_url}/api/reports/{report_id}/download?format={fmt}",
                timeout=30,
            )
            assert dl.status_code == 200, dl.text
            assert dl.content.lstrip().startswith(prefix)

        # 3. DOCX upload
        docx_resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("sample.docx", _make_docx_bytes(), "application/octet-stream")},
            timeout=30,
        )
        assert docx_resp.status_code == 200
        ddata = docx_resp.json()
        assert ddata["context"]["detected_format"] == "docx"
        docx_mod = next(r for r in ddata["results"] if r["module"] == "docx_analyzer")
        assert docx_mod["status"] == "completed"

        # 4. JPEG + PNG uploads
        jpg_resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("photo.jpg", _make_jpeg_with_exif(), "image/jpeg")},
            timeout=30,
        )
        assert jpg_resp.status_code == 200
        assert jpg_resp.json()["context"]["detected_format"] == "jpeg"

        png_resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("graphic.png", _make_png_bytes(), "image/png")},
            timeout=30,
        )
        assert png_resp.status_code == 200
        assert png_resp.json()["context"]["detected_format"] == "png"

        # 5. Disguised PNG renamed to .pdf must be rejected by validator
        bad_resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("disguised.pdf", _make_png_bytes(), "application/pdf")},
            timeout=30,
        )
        assert bad_resp.status_code == 200
        bdata = bad_resp.json()
        assert bdata["results"][0]["module"] == "validator"
        assert bdata["results"][0]["status"] == "failed"
        assert bdata["assessment"]["overall_status"] == "Unable to determine"

        # 6. Oversized upload (21 MB > 20 MB limit -> validator failure)
        oversized = b"%PDF-" + b"\x00" * (settings.max_upload_bytes + 512 * 1024)
        big_resp = http.post(
            f"{srv.base_url}/api/analyze",
            files={"file": ("oversized.pdf", oversized, "application/pdf")},
            timeout=30,
        )
        assert big_resp.status_code == 200
        big_data = big_resp.json()
        assert big_data["results"][0]["status"] == "failed"

        # 7. ClamAV EICAR check via API (inside a minimal valid DOCX ZIP so validator
        # accepts it as a DOCX and ClamAV unpacks & detects EICAR inside the archive)
        try:
            _connect_clamd()
            clam_ok = True
        except Exception:
            clam_ok = False

        if clam_ok:
            import zipfile

            eicar_str = (
                "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
                "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            )
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("word/document.xml", "<w:document/>")
                zf.writestr("eicar.txt", eicar_str)
            eicar_resp = http.post(
                f"{srv.base_url}/api/analyze",
                files={"file": ("eicar_test.docx", zbuf.getvalue(), "application/octet-stream")},
                timeout=30,
            )
            assert eicar_resp.status_code == 200
            edata = eicar_resp.json()
            assert edata["assessment"]["malware_risk"] == "detected"
            assert edata["assessment"]["overall_status"] == "Known threat detected"

        # 8. Missing report ID returns 404 JSON
        missing = http.get(
            f"{srv.base_url}/api/reports/nonexistent-id/download?format=json",
            timeout=10,
        )
        assert missing.status_code == 404
        assert "error" in missing.json()

        # 9. Built SPA fallback check when frontend/dist exists
        if (PROJECT_ROOT / "frontend" / "dist" / "index.html").is_file():
            spa = http.get(f"{srv.base_url}/", timeout=10)
            assert spa.status_code == 200
            assert '<div id="root">' in spa.text
