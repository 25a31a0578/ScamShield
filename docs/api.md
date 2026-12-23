# ScamShield REST API Reference

Base URL (local development): `http://127.0.0.1:5000`

All JSON endpoints return structured errors in the form:
```json
{
  "error": "error_code",
  "message": "Plain-language explanation"
}
```

## Endpoints

### `GET /api/health`
Reports service, SQLite database, Gemini configuration, mock mode, and Safe Browsing configuration status. Never exposes secret key values.

### `POST /api/analyze/email`
Analyse pasted email text.

**Request JSON:**
```json
{
  "sender_email": "alerts@example-verify.xyz",
  "email_subject": "Urgent verification required",
  "email_body": "Please verify your account within 24 hours..."
}
```
`sender_email` and `email_subject` are optional. `email_body` is required (max 50,000 chars).

**Responses:**
- `200 OK` — Full normalized risk analysis + `scan_id`.
- `400 Bad Request` — Invalid JSON, empty body, oversized content, or invalid sender email.
- `502 Bad Gateway` — Gemini API request error or unreadable JSON response.
- `503 Service Unavailable` — `GEMINI_API_KEY` is missing (when mock mode is disabled).

### `POST /api/analyze/email-image`
Analyse an uploaded email screenshot (`multipart/form-data` with field `image`).

Supported formats: PNG, JPG, JPEG (default max 5 MB). Verified via Pillow.

**Responses:**
- `200 OK` — Normalized analysis, `extracted_email`, `screenshot_disclaimer`, and `scan_id`.
- `400 Bad Request` — Missing file, unsupported extension, disguised non-image file, or empty upload.
- `413 Payload Too Large` — Exceeds configured upload limit.
- `502 Bad Gateway` / `503 Service Unavailable` — Gemini error or missing key.

### `POST /api/analyze/url`
Inspect one or more URLs safely without visiting them.

**Request JSON:** `{"url": "https://example.com"}` or `{"urls": ["https://a.example", "https://b.example"]}`.

### `GET /api/history?limit=25`
Returns database-backed dashboard counts (`stats`: `total`, `safe`, `suspicious`, `dangerous`, `reports`) and recent email scan records.

### `GET /api/history/<scan_id>`
Returns the full stored analysis for a single email scan (`404` if not found).

### `POST /api/reports`
Save a scam report in ScamShield's SQLite database (`report_status: "SAVED_IN_SCAMSHIELD"`). Does **not** submit an external complaint.

**Request JSON:**
```json
{
  "scan_id": 1,
  "sender_email": "alerts@example-verify.xyz",
  "email_subject": "Urgent verification required",
  "report_reason": "Asked for OTP and payment fee."
}
```
`email_subject` and `report_reason` are required. `scan_id` and `sender_email` are optional.

**Responses:** `201 Created`, `400 Bad Request`, `404 Not Found` (if provided `scan_id` does not exist).

### `GET /api/reports?limit=100`
Returns saved scam reports along with official external reporting resources.
