# DocuTrace — Project Status

Last updated: 2026-12-04

This file is the hand-off document for the DocuTrace MVP. It records what is
implemented, what remains, how the code fits together, and how to continue.

---

## 1. Completed Work

### Core flow
- `core/schema.py` — shared dataclasses. **Unchanged** from the agreed contract.
- `core/context.py` — shared `FileContext`. **Unchanged**.
- `core/config.py` — environment-based settings, safe defaults for invalid
  values, API keys hidden from `repr`.
- `core/pipeline.py` — real orchestration:
  - strict file-signature + size validation
  - SHA-256 hashing
  - UUID-named temp file with `finally` cleanup
  - per-analyzer `_safe_analyze()` wrapper (one failure never crashes the run)
  - format-specific dispatch and risk assessment
  - **no fake data in the live path**

### Security
- `security/validator.py`
  - magic-byte checks for PDF, DOCX, JPEG, PNG
  - declared extension must match real content (disguised files rejected)
  - DOCX must be a real ZIP containing `word/document.xml`
  - upload size enforcement
- `security/clamav_scan.py`
  - TCP connection to `clamd` through `pyclamd`
  - clean / infected / unavailable / timeout / parse-error states
  - engine and signature database version recorded as evidence
  - a failed scan is never reported as clean
- `docker-compose.yml`
  - ClamAV service with `freshclam` signature updates
  - ClamAV publishes no host ports
  - network is **not** `internal` (needed for signature downloads)
  - app startup does not block on ClamAV health, so scanner errors are visible

### Analyzers
- `analyzers/pdf_analyzer.py`
  - Info-dictionary metadata (keys normalised — fixes a casing bug)
  - PDF version and page count
  - JavaScript / OpenAction / additional actions
  - embedded files and attachments
  - links / URIs
  - incremental updates (`%%EOF` count)
  - launch / submit / XFA / RichMedia / remote actions
- `analyzers/docx_analyzer.py`
  - core document properties
  - ZIP/XML structure (single `with ZipFile(...)` handle — fixes Windows file-lock cleanup)
  - tracked change counts (insertions, deletions, moves)
  - comments part
  - VBA macro project (high severity)
  - embedded object parts
  - external relationships
- `analyzers/image_analyzer.py`
  - JPEG EXIF metadata and timestamps
  - JPEG missing-metadata reporting
  - PNG chunk inventory and text chunks
  - image format, dimensions, colour mode

### Risk assessment
- `risk/rules.py`
  - separate malware-risk and integrity-concern values
  - overall status derived honestly (detection wins; failed scanner means
    "Analysis incomplete"; expected `skipped` modules do not lower confidence)
  - confidence notes and recommended steps generated from real findings

### Reports and UI
- `report/builder.py` + `report/templates/report.html.j2` — real HTML report
- `report/pdf_builder.py` — **new** PDF export via reportlab
- `app.py`
  - upload → analyze → render real results
  - spinner, explicit error handling, session state
  - HTML, JSON, and PDF downloads
  - findings by category, evidence expanders, timestamp table,
    warnings/errors, confidence, "What this tool cannot prove"
  - no fake findings displayed

### Packaging and docs
- `requirements.txt` updated with the real dependencies and pins
- `.streamlit/config.toml` enforces a 20 MB upload ceiling
- `.env.example` corrected for local vs Docker ClamAV host
- `Dockerfile` comment updated (no unused system packages)
- `README.md` updated with real capabilities, security notes, tests, and a
  manual testing procedure

### Tests (all passing locally)
| File | Checks | Result |
|---|---|---|
| `tests/test_config.py` | 5 | pass |
| `tests/test_fake_data.py` | 5 | pass |
| `tests/test_pipeline.py` | 10 | pass |
| `tests/test_pipeline_formats.py` | 6 | pass |
| `tests/test_security.py` | 8 | pass (EICAR skipped when ClamAV absent) |
| `tests/test_analyzers.py` | 9 | pass |
| `tests/test_report.py` | 3 | pass |
| `tests/test_pdf_report.py` | 1 | pass |
| `tests/test_integration.py` | 1 | pass |

Streamlit boot check: `/_stcore/health` returned `ok`.

---

## 2. Remaining Work

1. **Run ClamAV end-to-end** in Docker on a machine with Docker available.
   This session verified the unavailable-scanner path but could not run the
   daemon, so the live EICAR detection path was skipped.
2. **Build the Docker image** (`docker compose build`) — configuration is
   written but was not built or run here.
3. **Optional enhancement:** VirusTotal integration (not started).
4. **Optional enhancement:** AI explanations of existing findings (not started).
5. **Optional enhancement:** advanced image manipulation analysis.
6. **Optional enhancement:** user accounts / investigation history / cloud.

---

## 3. Current Architecture

```
Streamlit app.py
    │
    ▼
core.pipeline.run_all(file_bytes, filename)
    │
    ├─ security.validator.validate_upload       → ModuleResult
    ├─ write UUID temp file (finally cleanup)
    ├─ security.clamav_scan.analyze             → ModuleResult
    ├─ analyzers.pdf_analyzer.analyze           → ModuleResult  (PDF only)
    ├─ analyzers.docx_analyzer.analyze          → ModuleResult  (DOCX only)
    ├─ analyzers.image_analyzer.analyze         → ModuleResult  (JPEG/PNG only)
    └─ risk.rules.assess(results, context)      → Assessment
    │
    ▼
{ "context": FileContext, "results": [...], "assessment": Assessment }
    │
    ├─ app.py renders results + download buttons
    ├─ report.builder.build_html_report(...)     → HTML string
    └─ report.pdf_builder.build_pdf_report(...)  → PDF bytes
```

Every analyzer follows the contract:

```python
def analyze(ctx: FileContext) -> ModuleResult:
    ...
```

`core.pipeline._safe_analyze()` converts any unexpected exception into a
`ModuleResult(status="failed")`.

---

## 4. Important File Locations

| Purpose | Path |
|---|---|
| Orchestrator | `core/pipeline.py` |
| Shared contract | `core/schema.py` |
| File validation | `security/validator.py` |
| ClamAV client | `security/clamav_scan.py` |
| PDF analyzer | `analyzers/pdf_analyzer.py` |
| DOCX analyzer | `analyzers/docx_analyzer.py` |
| Image analyzer | `analyzers/image_analyzer.py` |
| Risk rules | `risk/rules.py` |
| HTML report | `report/builder.py`, `report/templates/report.html.j2` |
| PDF report | `report/pdf_builder.py` |
| UI | `app.py` |
| Docker | `Dockerfile`, `docker-compose.yml` |

---

## 5. Known Bugs / Limitations

- ClamAV is not running in this development environment, so every local scan
  produces an **"Analysis incomplete"** status. This is intentional and honest.
- Docker Compose was not executed in this session; the `clamav` healthcheck
  and signature-download flow are unverified on a live Docker host.
- PDF JavaScript/attachment/link detection is a lightweight raw-structure
  scan. It can report syntax that is not actually active, and it does not
  deobfuscate scripts or extract attachments.
- DOCX macro inspection detects the presence of `word/vbaProject.bin`; it does
  not analyse macro code.
- Image analysis reports EXIF/PNG metadata; it does not prove manipulation.
- `core/fake_data.py` still exists and is used by unit tests and
  `python -m report.builder`. It is not used by the live pipeline or UI.
- No VirusTotal, AI, accounts, or history features.

---

## 6. How to Continue Development

1. Start Docker Desktop and run:
   ```powershell
   copy .env.example .env
   docker compose up --build -d
   docker compose logs -f clamav
   ```
   Wait for the signature database to download, then scan the EICAR test file
   and confirm a detection.
2. To add VirusTotal safely, create `security/virustotal.py` following the same
   `analyze(ctx) -> ModuleResult` contract, gate it behind `settings.has_vt_key`,
   and only hash-lookup (or ask for consent before uploading content).
3. To add AI explanations, feed existing `Finding` objects to the model and
   explicitly forbid inventing findings; return `ModuleResult` with status
   `skipped` when no key is configured.
4. Keep all new modules compatible with `core/schema.py`; do not change the
   contract without updating every analyzer.
5. Add a test for every new analyzer or state change, and run the full suite.

---

## 7. Exact Run Commands

```powershell
# Docker (recommended)
copy .env.example .env
docker compose up --build -d
# open http://localhost:8501

# Local
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py

# Tests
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


---

## Merge handoff (2026-12-04)

This folder combines the three supplied ZIPs:
- M1 application/integration package
- M4 image analyzer, risk rules/explanations, and synthetic test corpus
- PDF analyzer module package

Merge decisions:
- M1's `core/schema.py` and `core/context.py` were retained as the shared contracts.
- M4 risk rules replaced the M1 risk rules; the `assess()` function accepts the pipeline's optional context argument for compatibility.
- PDF analyzer and timestamp helper were added from the PDF module package.
- The PDF analyzer ZIP did not include `analyzers/docx_analyzer.py`. A basic DOCX metadata/structure analyzer was added to resolve the pipeline import and provide initial analysis. It needs team review and more tests.
- `PyMuPDF` was added to requirements because the PDF analyzer imports `pymupdf`.
- Windows-style ZIP paths were normalized into standard folder paths.

Validation performed during merge:
- Python syntax compilation passed.
- M4 image/risk/explanation tests: 27 passed.
- DOCX analyzer manually exercised against clean, tracked-change, and external-relationship corpus samples.
- Full test collection could not run in this environment because `pyclamd` is not installed here. Install `requirements.txt` and run tests on the target machine.
- ClamAV daemon availability and the complete Streamlit workflow have not been verified on the user's Windows machine.

Next:
1. Install requirements in a fresh virtual environment.
2. Start ClamAV with Docker Compose.
3. Run `pytest -q`.
4. Run `streamlit run app.py`.
5. Test PDF, DOCX, JPG and PNG uploads and inspect the generated reports.
