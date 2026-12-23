# Frontend JavaScript (`frontend/js/`)

Contains `app.js`, a single modular script without external dependencies that powers all dynamic behaviour on ScamShield pages.

## Responsibilities

- Mobile navigation menu toggling (`initNavigation`).
- Checking `/api/health` to surface clear banners when `GEMINI_API_KEY` is missing or `MOCK_PROVIDER` mode is active.
- Fetching real SQLite stats and scan history on `dashboard.html`.
- Validating and submitting email text scans on `email-scanner.html`.
- Handling drag-and-drop, file preview, validation, and multipart uploads on `image-scanner.html`.
- Rendering normalized risk classifications, red flags, URL checks, extracted screenshot text, and disclaimers on `results.html`.
- Pre-filling, saving, and listing scam reports on `reports.html`, plus displaying honest status notices when external official reporting portals are opened.

## Security Notes

- Contains **zero** API keys or secrets.
- Uses `textContent` and `escapeHtml()` for all dynamic values to prevent cross-site scripting (XSS).

## How to Test

Open the browser Developer Tools console while using each page and verify zero JS errors, working loading spinners, and clear error banners when invalid inputs are submitted.
