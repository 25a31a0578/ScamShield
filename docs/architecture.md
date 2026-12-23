# ScamShield Architecture

ScamShield follows a simple, modular three-layer architecture designed so second-year computer science students can read, explain, and maintain every file.

## Component Overview

```text
Browser (frontend/*.html + css/style.css + js/app.js)
        │  HTTP JSON / Multipart Form Data
        ▼
Flask App (backend/app.py)
  ├── Routes (backend/routes/)
  │     ├── email_routes.py   (/api/analyze/email, /api/analyze/url, /api/history)
  │     ├── image_routes.py   (/api/analyze/email-image)
  │     └── report_routes.py  (/api/reports)
  ├── Validators (backend/utils/validators.py)
  └── Services (backend/services/)
        ├── email_analyzer.py
        ├── image_analyzer.py
        ├── url_checker.py    ──► Google Safe Browsing API v4 (optional)
        ├── gemini_service.py ──► Google Gemini API (official google-genai SDK)
        └── risk_analyzer.py
        │  Parameterised SQL (PRAGMA foreign_keys = ON)
        ▼
SQLite Database (database/database.py + schema.sql)
  ├── email_scans
  └── email_reports
```

## Email Text Scan Flow

1. User enters optional sender, optional subject, and required email body in `email-scanner.html`.
2. `POST /api/analyze/email` validates input lengths and sender format.
3. `url_checker.py` extracts URLs safely without visiting them, runs local static heuristics, and queries Google Safe Browsing v4 if `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
4. `gemini_service.py` wraps untrusted email content in delimiters with strict anti-prompt-injection rules and calls Gemini for structured JSON analysis.
5. `risk_analyzer.py` validates JSON, clamps score `0–100`, enforces classification bands (`SAFE 0–29`, `SUSPICIOUS 30–69`, `DANGEROUS 70–100`), merges any Safe Browsing threat hits, and attaches heuristic disclaimers.
6. `database.py` persists the scan in `email_scans` and returns `scan_id` to redirect the user to `results.html?scan_id=...`.

## Screenshot Scan Flow

1. User drops or picks a PNG/JPG/JPEG screenshot in `image-scanner.html`.
2. `POST /api/analyze/email-image` verifies extension, byte size, and actual image integrity with Pillow.
3. `image_analyzer.py` stages the image temporarily in `uploads/`, sends bytes to Gemini vision, removes the temporary file in `finally`, inspects any extracted URLs safely, normalizes risk output with screenshot authenticity disclaimers, and stores the scan.

## Security Boundaries

- **No secrets in frontend:** `GEMINI_API_KEY` and `GOOGLE_SAFE_BROWSING_API_KEY` stay strictly on the server via `.env`.
- **No visiting suspicious URLs:** URLs are checked strictly as text or via Safe Browsing API.
- **Prompt-injection defence:** Email content is explicitly marked as untrusted data and never executed as instructions.
- **Honest AI & reporting states:** Opt-in mock mode is always labelled `MOCK_PROVIDER`. Saved reports are clearly distinguished from external portal visits and official complaint submissions.
