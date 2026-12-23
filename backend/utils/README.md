# Utilities (`backend/utils/`)

Contains `validators.py`, responsible for strict server-side input validation across all ScamShield API endpoints.

## What It Validates

- **Email text requests:** Non-empty body, max body length (50,000 chars), max subject length (300 chars), optional sender email syntax (supporting both `user@example.com` and `Name <user@example.com>`).
- **URL inspection requests:** Non-empty URL string(s), max 20 URLs per request, max length 2,048 chars, no whitespace, valid domain shape.
- **Image uploads:** Allowed extensions (`.png`, `.jpg`, `.jpeg`), non-empty bytes, max upload size (default 5 MB), real file format and integrity verification using Pillow `Image.verify()`, and decompression-bomb pixel limit.
- **Scam report requests:** Required subject and reason, optional valid sender email, optional positive integer `scan_id`.

## How to Test

Invalid input cases are tested in `tests/test_email.py`, `tests/test_image.py`, and `tests/test_reports.py`.
