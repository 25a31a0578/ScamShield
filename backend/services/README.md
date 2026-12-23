# Services (`backend/services/`)

Contains the reusable business logic modules separated from Flask route definitions.

## Files

- `gemini_service.py` — Integrates with the official `google-genai` Python SDK for text and multimodal screenshot analysis. Wraps untrusted email content with prompt-injection protections and enforces structured JSON output. Includes an opt-in, clearly labelled `MOCK_PROVIDER` only when `SCAMSHIELD_MOCK_AI=true`.
- `url_checker.py` — Extracts URLs from email text without visiting them, performs local static lexical checks, and queries Google Safe Browsing API v4 when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
- `risk_analyzer.py` — Parses and validates Gemini JSON output, enforces the score bands (`0–29` SAFE, `30–69` SUSPICIOUS, `70–100` DANGEROUS), incorporates Safe Browsing threat hits, and attaches heuristic and screenshot disclaimers.
- `email_analyzer.py` — Coordinates URL extraction, AI analysis, normalization, and SQLite persistence for text scans.
- `image_analyzer.py` — Stages validated screenshot bytes temporarily in `uploads/`, runs Gemini vision analysis, deletes the temporary file immediately in a `finally` block, checks extracted URLs, and saves the scan.

## How to Test

Run `pytest -v` from the project root; unit and integration tests mock or isolate external Gemini calls so tests remain fast and deterministic.
