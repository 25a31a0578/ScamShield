# ScamShield — AI-Powered Email Scam Detection & Analysis Platform

ScamShield is a focused, easy-to-maintain email security web application that helps everyday users, students, and working professionals detect potentially fraudulent, phishing, and suspicious emails.

**Scope:** ScamShield analyses **emails only** (pasted email text and uploaded email screenshots). It does not scan SMS, WhatsApp, or social media messages.

## Four Core Features

1. **AI Email Text Scanner** — Paste sender address, subject, and body text. Analyses phishing cues, impersonation, OTP/password requests, urgent threats, fake offers, fraudulent payment requests, and extracted URLs (using Google Gemini AI + optional Google Safe Browsing API).
2. **Email Screenshot Analysis** — Upload a PNG, JPG, or JPEG screenshot of an email. Google Gemini vision extracts visible sender/subject/body/URLs and flags suspicious indicators while clearly noting screenshot authenticity limitations.
3. **Risk Detection & Explanation** — Heuristic risk score (`0–29` SAFE, `30–69` SUSPICIOUS, `70–100` DANGEROUS), detailed red flags with severity badges, plain-language explanation, and practical next actions.
4. **Email Scam Reporting** — Save suspicious email reports inside the local SQLite database and access official reporting resources (Indian National Cyber Crime Reporting Portal, Helpline `1930`, Google Phishing Reporting, Gmail Phishing Guidance). Clearly separates saved-locally, portal-opened, and complaint-submitted states.

## Quick Start

1. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
2. Configure environment variables:
   ```powershell
   Copy-Item .env.example .env
   ```
   Open `.env` and add your `GEMINI_API_KEY` (and optionally `GOOGLE_SAFE_BROWSING_API_KEY`).
   For offline UI testing without a real API key, you can explicitly set `SCAMSHIELD_MOCK_AI=true` (all mock results are clearly labelled `MOCK_PROVIDER`).
3. Run the application from the project root:
   ```powershell
   python -m backend.app
   ```
   (Or `python backend/app.py`.)
4. Open `http://127.0.0.1:5000` in your browser.

## Running Tests

```powershell
pytest -v
```

## Project Structure

- `frontend/` — HTML5, CSS3, and vanilla JavaScript user interface (6 pages).
- `backend/` — Flask application, API route blueprints, AI/URL/risk services, and input validators.
- `database/` — SQLite schema (`schema.sql`) and parameterised data-access helpers (`database.py`).
- `uploads/` — Temporary staging directory for validated screenshots during analysis (deleted immediately after processing).
- `tests/` — Automated pytest suite covering email scanning, screenshot validation, risk normalization, URL checks, database integrity, and reporting.
- `docs/` — Architecture overview and REST API reference.

## Security Notes

- API keys stay exclusively on the backend in `.env` (git-ignored).
- Suspicious URLs are never opened, fetched, or visited.
- Submitted email content is treated as untrusted data with prompt-injection protections.
- Risk scores are heuristic classifications, not verified probabilities of fraud.
