# API Routes (`backend/routes/`)

Contains Flask Blueprints that handle HTTP requests, run input validation, delegate business logic to `backend/services/`, and return structured JSON responses with appropriate status codes.

## Files

- `email_routes.py`
  - `POST /api/analyze/email` — Analyse pasted email text and save scan.
  - `POST /api/analyze/url` — Inspect URLs safely without visiting them.
  - `GET /api/history` — Return database-backed dashboard stats and scan history.
  - `GET /api/history/<scan_id>` — Retrieve full stored analysis for a single scan.
- `image_routes.py`
  - `POST /api/analyze/email-image` — Accept multipart PNG/JPG/JPEG screenshot upload and analyse via Gemini vision.
- `report_routes.py`
  - `POST /api/reports` — Save a scam report inside SQLite (`SAVED_IN_SCAMSHIELD`).
  - `GET /api/reports` — Retrieve saved scam reports and official external reporting links.

## How to Test

Run `pytest tests/test_email.py tests/test_image.py tests/test_reports.py -v` or probe `/api/health` while Flask is running.
