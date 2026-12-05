# DocuTrace

Explainable security & forensic report for uploaded documents (PDF, DOCX, JPG, PNG).

> **A college hackathon project** — built for learning, not production use.

DocuTrace performs two independent investigations on every upload:

1. **Security analysis** — ClamAV malware scan plus structural checks for
   embedded scripts, attachments, macros, links, and other risky content.
2. **Forensic / integrity analysis** — metadata, timestamps, revisions,
   tracked changes, embedded objects, PNG chunks, and structural indicators.

It then produces a single report with evidence, severity, confidence,
recommendations, and an explicit **"What this tool cannot prove"** section.

---

## Quick Start

### Option A: Docker Compose (recommended)

**Prerequisites:**
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running
- Git (optional, for cloning)

```powershell
# 1. Clone or download the project
git clone <your-repo-url> doctrace
cd doctrace

# 2. Copy the example environment file
copy .env.example .env

# 3. (Optional) Edit .env to add your VirusTotal or LLM API keys
#    Not required — the app works without them.

# 4. Build and start both containers (app + ClamAV)
#    The first ClamAV start downloads signatures, which can take a few minutes.
docker compose up --build -d

# 5. Open the UI
#    http://localhost:8501

# 6. Watch ClamAV become ready, if you want to confirm signatures loaded
docker compose logs -f clamav
```

**To stop:**
```powershell
docker compose down
```

**To stop and remove the ClamAV database volume:**
```powershell
docker compose down -v
```

---

### Option B: Local Python (no Docker)

**Prerequisites:**
- Python **3.12** or **3.13** (3.14 works in this environment but some wheels may be missing elsewhere)
- `pip` and `venv`

```powershell
# 1. Clone or download the project
git clone <your-repo-url> doctrace
cd doctrace

# 2. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Copy .env.example to .env and edit if needed
copy .env.example .env

# 5. Run the Streamlit app
streamlit run app.py

# 6. Open the UI (printed in console, usually http://localhost:8501)
```

Without a running ClamAV daemon the app still works, but the antivirus module
reports **"scanner unavailable"** and the overall status becomes
**"Analysis incomplete"**. A failed scan is never shown as a clean scan.

To get real malware scanning locally, run a ClamAV daemon on
`127.0.0.1:3310` (or point `CLAMD_HOST` / `CLAMD_PORT` at one).

---

## What the App Does

1. **Upload** a PDF, DOCX, JPG, or PNG file (max 20 MB by default).
2. **Click "Analyze"** — the pipeline:
   - Validates the real file signature (not just the extension), including
     checking that a DOCX is a genuine Word ZIP package.
   - Enforces the upload size limit and computes SHA-256.
   - Writes a UUID-named temporary copy and deletes it in a `finally` block.
   - Runs the ClamAV scan and reports clean / infected / failed states.
   - Runs the format-specific analyzer(s) in `analyzers/`.
   - Combines results into separate security and integrity assessments.
3. **View results** in the browser:
   - Coloured status banner and malware/integrity badges
   - Findings grouped by category with plain-language explanations
   - Linked evidence expanders
   - Timestamp evidence table (with "editable", "can prove", "cannot prove")
   - Warnings & errors from failed or partial modules
   - Confidence notes and recommended next steps
4. **Download** a self-contained **HTML**, **JSON**, or **PDF** report.

---

## Supported Analysis

### PDF (`analyzers/pdf_analyzer.py`)
- Title, author, subject, creator, producer, creation/modification dates
- PDF version and page count
- Embedded JavaScript (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`)
- Embedded files and attachments (`/EmbeddedFile`, `/Filespec`)
- Links / URIs
- Incremental updates (multiple `%%EOF` sections)
- Other actions: launch, form submit, XFA, RichMedia, remote GoTo, etc.

### DOCX (`analyzers/docx_analyzer.py`)
- Core properties (title, author, subject, timestamps, revision, etc.)
- ZIP/XML package structure
- Tracked changes counts (`w:ins`, `w:del`, moves)
- Comments part
- VBA macro project (`word/vbaProject.bin`) — treated as a high-severity warning
- Embedded object parts
- External relationships (remote templates/links)

### JPEG (`analyzers/image_analyzer.py`)
- EXIF metadata and timestamps
- Missing-metadata reporting
- Image dimensions, mode, and format

### PNG (`analyzers/image_analyzer.py`)
- Chunk inventory and critical chunk types
- `tEXt`, `zTXt`, `iTXt` metadata chunks
- Missing-metadata reporting

### ClamAV (`security/clamav_scan.py`)
- TCP connection to `clamd` via `pyclamd`
- Clean scan, detection, timeout, connection error, and parse error states
- Engine/signature database version recorded as evidence
- The Docker `clamav` service runs `freshclam` for signature updates

> **Not implemented (optional enhancements):** VirusTotal lookups, AI
> explanations, advanced image-manipulation detection, cloud deployment,
> user accounts, and investigation history. `fake_data.py` remains only for
> unit tests and the report self-test; it is **not** used by the live pipeline.

---

## Project Structure

```
.
├── app.py                      # Streamlit UI (HTML/JSON/PDF downloads)
├── core/
│   ├── __init__.py
│   ├── schema.py               # Shared contract (Evidence, Finding, ModuleResult, Assessment)
│   ├── context.py              # FileContext
│   ├── config.py               # Settings from environment variables
│   ├── fake_data.py            # Demo data for unit tests only (not live)
│   └── pipeline.py             # Validate -> hash -> temp file -> analyzers -> assess
├── security/
│   ├── __init__.py
│   ├── validator.py            # Magic-byte + DOCX structure validation
│   └── clamav_scan.py          # ClamAV daemon integration
├── analyzers/
│   ├── __init__.py
│   ├── pdf_analyzer.py
│   ├── docx_analyzer.py
│   └── image_analyzer.py
├── risk/
│   ├── __init__.py
│   └── rules.py                # Security + integrity assessment
├── report/
│   ├── __init__.py
│   ├── builder.py              # Jinja2 HTML report
│   ├── pdf_builder.py          # reportlab PDF report
│   └── templates/
│       └── report.html.j2
├── tests/
│   ├── test_config.py
│   ├── test_fake_data.py
│   ├── test_pipeline.py
│   ├── test_pipeline_formats.py
│   ├── test_security.py
│   ├── test_analyzers.py
│   ├── test_report.py
│   ├── test_pdf_report.py
│   └── test_integration.py
├── Dockerfile
├── docker-compose.yml          # App + ClamAV
├── requirements.txt
├── .env.example
├── .gitignore
├── PROJECT_STATUS.md
└── .streamlit/config.toml
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_UPLOAD_MB` | `20` | Maximum upload size in megabytes |
| `CLAMD_HOST` | `127.0.0.1` | ClamAV hostname (Compose overrides this with `clamav`) |
| `CLAMD_PORT` | `3310` | ClamAV daemon port |
| `VT_API_KEY` | *(empty)* | VirusTotal API key (optional, not used yet) |
| `LLM_API_KEY` | *(empty)* | LLM API key for future AI features (optional) |

Set them in `.env` (local) or in the `environment:` section of `docker-compose.yml`.

---

## Security Notes

- **Signature validation** — files must match their declared format; a PNG
  renamed to `.pdf` is rejected, and a random ZIP renamed to `.docx` is rejected.
- **No file execution** — uploaded files are never executed, only parsed.
- **No ZIP extraction to disk** — DOCX packages are read in memory.
- **Temp files cleaned up** — UUID-named temp copy is deleted in `finally`.
- **ClamAV not exposed** — the ClamAV container publishes no host ports.
  The shared Docker network is *not* marked `internal` because `freshclam`
  needs outbound internet access to download signatures.
- **API keys in env only** — never hard-coded; `.env` is git-ignored.
- **HTML auto-escaping** — Jinja2 autoescape is enabled, and PDF text is
  escaped before rendering.
- **Honest wording** — the UI/report never say "100% safe" or "definitely
  forged". Metadata dates are labelled as editable recorded values, not events.

---

## Running the Tests

```powershell
# From the project root, with the virtual environment activated:
python tests\test_config.py
python tests\test_fake_data.py
python tests\test_pipeline.py
python tests\test_pipeline_formats.py
python tests\test_security.py
python tests\test_analyzers.py
python tests\test_report.py
python tests\test_pdf_report.py
python tests\test_integration.py
```

All tests use plain `assert` — no external test framework is required.

What the tests cover:

| Test file | Coverage |
|---|---|
| `test_security.py` | Signatures, disguised files, fake DOCX, oversize, ClamAV unavailable, EICAR when ClamAV is reachable |
| `test_analyzers.py` | Real PDF metadata/pages/revisions/JS/attachments/links, DOCX properties/tracked changes/macros, JPEG EXIF present/absent, PNG chunks/text |
| `test_pipeline_formats.py` | Full pipeline for PDF, DOCX, JPEG, PNG and invalid PDF rejection |
| `test_pdf_report.py` | HTML, JSON, and PDF report generation from real results |

The EICAR check runs only if a ClamAV daemon is reachable; otherwise it
verifies the scanner-unavailable path instead.

---

## Manual Testing Procedure

1. Start the app (`docker compose up --build -d` or `streamlit run app.py`).
2. Upload a normal PDF and click **Analyze**. Confirm the status banner,
   PDF metadata, page count, and SHA-256 appear.
3. Upload a DOCX with tracked changes (or use
   `python tests\test_analyzers.py` fixtures). Confirm the tracked-changes
   finding appears.
4. Upload a JPEG with EXIF and one without. Confirm EXIF rows appear for the
   first and "No EXIF metadata" appears for the second.
5. Upload a PNG with text metadata (e.g. saved with a comment). Confirm PNG
   chunk and text-metadata evidence.
6. Rename a PNG file to `fake.pdf` and upload it. Confirm the upload is
   rejected with a signature-mismatch error.
7. With Docker Compose running, scan the harmless EICAR test file. Confirm
   ClamAV reports a detection.
8. Stop the `clamav` container and scan a file. Confirm the UI shows
   **Analysis incomplete** and a scanner error — never a clean result.
9. Click each of the **HTML**, **JSON**, and **PDF** download buttons and open
   the files to confirm the real results are present.
10. Confirm the original uploaded file on disk is unchanged (the app only
    reads the upload into memory).

---

## License

MIT — hackathon project, use freely for learning.

---

## Disclaimer

**This is a student/hackathon project.** It is not a substitute for
professional forensic tools or enterprise antivirus solutions. Results are for
educational purposes only. A clean scan does not prove a file is safe, and
metadata does not prove who created or changed a file.


---

## Windows local run (PowerShell)

1. Install Python 3.12 or 3.13.
2. Open PowerShell in this project folder.
3. Create and activate a virtual environment:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

4. Install dependencies:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

5. Start the application:

```powershell
streamlit run app.py
```

6. Open the local address printed by Streamlit, normally:

`http://localhost:8501`

### ClamAV requirement

The Python app connects to a ClamAV daemon. For the full security scan, start ClamAV using Docker Compose in a second PowerShell window:

```powershell
docker compose up -d clamav
```

Wait for ClamAV's first signature download to finish, then run the Streamlit app. If Docker/ClamAV is unavailable, the app should report the scanner as unavailable rather than claiming the file is clean.

To stop ClamAV:

```powershell
docker compose down
```

### Important current integration notes

- `analyzers/pdf_analyzer.py` and `analyzers/timestamps.py` were merged from the PDF analyzer module ZIP.
- `analyzers/image_analyzer.py`, the risk rules, explanations, and the forensic test corpus were merged from the M4 ZIP.
- The M1 ZIP supplies the Streamlit app, validation, pipeline, ClamAV client, and report builders.
- The supplied PDF analyzer ZIP did not contain a DOCX analyzer. A basic DOCX metadata/structure analyzer has therefore been added as `analyzers/docx_analyzer.py` so the pipeline import resolves. It should be reviewed and expanded by the team.
- Full integration tests still need to be run on a machine with dependencies installed and ClamAV running. The merged package has not been verified on your Windows laptop yet.


## M3 integration notes
- DOCX analysis now uses hardened XML parsing (`defusedxml`) and inspects core/application properties, metadata inconsistencies, comments, tracked changes, VBA indicators, embedded objects, external relationships, and unusual package parts.
- Optional VirusTotal reputation lookup is integrated into the pipeline. It sends only the file's SHA-256 hash, never the uploaded file bytes. Set `VT_API_KEY` to enable it; otherwise the module reports `skipped`.
- The existing M1/M2/M4 validator, ClamAV adapter, PDF/image analyzers, risk engine, reports, and Docker setup remain the primary integrated implementations. M3's standalone validator and ClamAV adapter were not copied over because they duplicate existing interfaces and are not wired to this application's configuration.
- A VirusTotal `404` means the hash is unknown to VirusTotal, not that the file is safe. A zero-detection report is not a safety guarantee.
