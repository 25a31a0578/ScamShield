# Frontend (`frontend/`)

This folder contains the complete user interface for ScamShield built with plain **HTML5**, **CSS3**, and **JavaScript** (no frameworks or build step required).

## Pages

- `index.html` — Landing page introducing ScamShield's four email security features and how it works.
- `dashboard.html` — Database-backed scan statistics (Total, Safe, Suspicious, Dangerous) and recent email scan history.
- `email-scanner.html` — Form to paste sender email, subject, and body with character counter, quick sample fillers, validation, and `SCAN EMAIL` button.
- `image-scanner.html` — Drag-and-drop and click-to-upload email screenshot scanner (PNG/JPG/JPEG, max 5 MB) with live preview and remove button.
- `results.html` — Detailed risk banner, heuristic score meter, red flags with severity levels, explanation, recommended actions, URL inspection panel, and screenshot disclaimer when applicable.
- `reports.html` — Local scam report form, saved reports table, and official external reporting links with honest status distinctions.

## Subfolders

- `css/` — Shared stylesheet defining the clean white/navy enterprise design system.
- `js/` — Client-side logic communicating with Flask `/api/*` endpoints.

## How to Test

Start the Flask server from the project root (`python -m backend.app`), visit `http://127.0.0.1:5000`, navigate across all six pages, and confirm there are no console errors or broken links.
