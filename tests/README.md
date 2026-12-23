# Tests (`tests/`)

Automated `pytest` suite verifying ScamShield's backend API, input validators, URL inspection, risk normalization, SQLite persistence, and error handling.

## Files

- `conftest.py` — Shared Flask test client fixture using an isolated temporary SQLite database per test.
- `test_email.py` — Tests email text analysis (legitimate & phishing), prompt-injection handling, missing API key handling, URL extraction & static heuristics, Safe Browsing response handling, invalid JSON, oversized/empty body, invalid sender email, scan history, and dashboard stats.
- `test_image.py` — Tests valid PNG/JPEG screenshot uploads, temp file cleanup, unsupported file extensions, disguised non-image files, oversized uploads, missing file field, and Gemini failure handling.
- `test_reports.py` — Tests database initialization, saving and retrieving reports, foreign key linking to scans, rejecting nonexistent `scan_id`, missing required fields, and official reporting resource metadata.

## How to Run

From the project root directory:
```powershell
pytest -v
```
