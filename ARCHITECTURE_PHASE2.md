# DocuTrace Phase 2 — React Frontend & ASGI Integration Architecture

## 1. Architecture Summary

DocuTrace Phase 2 replaces the Streamlit UI (`app.py`) with a **React + TypeScript + Vite + Tailwind CSS + Framer Motion + Lucide** frontend while preserving the **entire Python forensic backend untouched** (`core/`, `security/`, `analyzers/`, `risk/`, `report/`, and `app.py`).

Instead of introducing a redundant Node.js/Express middleman or spawning Python subprocesses per upload, integration uses a thin, isolated ASGI wrapper ([api/server.py](api/server.py)) built on **Starlette + Uvicorn** (already present in `.venv` via `requirements.txt`):

- **Zero backend duplication:** `api/server.py` calls `core.pipeline.run_all`, `report.builder.build_html_report`, `report.pdf_builder.build_pdf_report`, and `security.clamav_scan._connect_clamd` directly inside worker threads (`anyio.to_thread.run_sync`).
- **Original Streamlit app preserved:** `streamlit run app.py` continues to work identically.
- **No Node.js/Express process needed:** In development, Vite proxies `/api/*` to Uvicorn (`127.0.0.1:8000`). In production, Uvicorn serves the built `frontend/dist/` bundle and `/api/*` from a single origin.

---

## 2. How to Run

### Prerequisites
- Python virtual environment `.venv` with `requirements.txt` installed
- Node.js 22+ / npm 10+ (for frontend dev/build)
- Optional (for live malware scanning): Docker ClamAV container running on `127.0.0.1:3310`:
  ```powershell
  docker compose up -d clamav
  ```

### Option 1 — Development Mode (Hot Reload: Vite + Python API)

**Terminal 1 — Python API Backend (port 8000):**
```powershell
cd c:\Users\Shivashankar\Documents\Paradox\work\DocuTrace_Phase2
.\.venv\Scripts\Activate.ps1
uvicorn api.server:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 — React + Vite Frontend (port 5173):**
```powershell
cd c:\Users\Shivashankar\Documents\Paradox\work\DocuTrace_Phase2\frontend
npm install
npm run dev
```
Open **http://127.0.0.1:5173** in your browser. Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000`.

### Option 2 — Single-Origin Production Mode (Built Frontend + Python API)

```powershell
cd c:\Users\Shivashankar\Documents\Paradox\work\DocuTrace_Phase2\frontend
npm install
npm run build

cd ..
.\.venv\Scripts\Activate.ps1
uvicorn api.server:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000** in your browser.

### Option 3 — Original Streamlit UI (Preserved)
```powershell
cd c:\Users\Shivashankar\Documents\Paradox\work\DocuTrace_Phase2
.\.venv\Scripts\Activate.ps1
streamlit run app.py
```

---

## 3. API Endpoints (`api/server.py`)

| Method & Path | Purpose | Security & Behavior |
|---|---|---|
| `GET /api/health` | Backend readiness, upload limits, ClamAV ping status, feature flags | Never exposes `VT_API_KEY` or `LLM_API_KEY` values |
| `POST /api/analyze` | Accepts `multipart/form-data` (`file`), runs `core.pipeline.run_all()` | Sanitizes filename basename, enforces hard stream cap, runs in worker thread, omits `context.path` from JSON, caches outcome by UUID (`report_id`) for 1h |
| `GET /api/reports/{report_id}/download?format=json\|html\|pdf` | Generates official JSON, HTML (`report/builder.py`), or PDF (`report/pdf_builder.py`) exports | Prevents client tampering with report payloads; returns HTTP 404 if expired/missing |

---

## 4. Known Backend Limitations Reflected Honestly in the UI

- **Digital signature verification:** `analyzers/pdf_analyzer.py` has `_analyze_signatures` commented out (`TODO`), and cryptographic PKI / byte-range / certificate / RFC 3161 timestamp verification is not implemented. The **Digital Signatures** screen reports `Not checked` (PDF/DOCX) or `Not applicable` (JPEG/PNG).
- **Stateless history:** The Python backend does not persist scans to a database. The sidebar **Session History** holds only current-tab browser session results in memory.
- **ClamAV clean-scan finding category:** `security/clamav_scan.py` tags clean-scan findings with `category="scan_status"`. The React frontend renders both `scan_status` and `malware` findings cleanly without modifying `security/clamav_scan.py`.
