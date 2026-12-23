"""Input validation helpers for ScamShield API requests."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

from PIL import Image, UnidentifiedImageError

MAX_EMAIL_BODY_CHARS = 50_000
MAX_SUBJECT_CHARS = 300
MAX_EMAIL_ADDRESS_CHARS = 254
MAX_REASON_CHARS = 2_000
MAX_URL_CHARS = 2_048
MAX_URLS_PER_REQUEST = 20
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg"}
ALLOWED_PIL_FORMATS = {
    "PNG": ("image/png", ".png"),
    "JPEG": ("image/jpeg", ".jpg"),
}
MAX_IMAGE_PIXELS = 25_000_000

EMAIL_REGEX = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)
DISPLAY_EMAIL_REGEX = re.compile(r"<([^<>]+)>")


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def normalize_sender_email(raw_sender: Any) -> str:
    """Validate optional sender email. Accepts plain address or 'Name <addr@domain>'."""
    if raw_sender is None:
        return ""
    if not isinstance(raw_sender, str):
        raise ValidationError("Sender email must be text.")
    cleaned = raw_sender.strip()
    if not cleaned:
        return ""
    if len(cleaned) > MAX_EMAIL_ADDRESS_CHARS:
        raise ValidationError(
            f"Sender email address must not exceed {MAX_EMAIL_ADDRESS_CHARS} characters."
        )

    candidate = cleaned
    angle_match = DISPLAY_EMAIL_REGEX.search(cleaned)
    if angle_match:
        candidate = angle_match.group(1).strip()

    if not EMAIL_REGEX.match(candidate):
        raise ValidationError(
            "Sender email address does not look valid (example: alert@example.com)."
        )
    return cleaned


def validate_email_input(payload: Any) -> dict[str, str]:
    """Validate POST /api/analyze/email JSON body."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object.")

    raw_body = payload.get("body", payload.get("email_content", ""))
    raw_subject = payload.get("subject", payload.get("email_subject", ""))
    raw_sender = payload.get("sender_email", payload.get("sender", ""))

    if not isinstance(raw_body, str):
        raise ValidationError("Email body must be text.")
    if not isinstance(raw_subject, str):
        raise ValidationError("Email subject must be text.")

    email_body = raw_body.strip()
    email_subject = raw_subject.strip()
    sender_email = normalize_sender_email(raw_sender)

    if not email_body:
        raise ValidationError("Please paste the email content before scanning.")
    if len(email_body) > MAX_EMAIL_BODY_CHARS:
        raise ValidationError(
            f"Email body is too long. Maximum allowed length is {MAX_EMAIL_BODY_CHARS:,} characters."
        )
    if len(email_subject) > MAX_SUBJECT_CHARS:
        raise ValidationError(
            f"Email subject must not exceed {MAX_SUBJECT_CHARS} characters."
        )

    return {
        "sender_email": sender_email,
        "email_subject": email_subject,
        "email_body": email_body,
    }


def validate_url_input(payload: Any) -> list[str]:
    """Validate POST /api/analyze/url JSON body."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object.")

    urls: list[str] = []
    if "urls" in payload:
        raw_urls = payload["urls"]
        if not isinstance(raw_urls, list):
            raise ValidationError("'urls' must be a list of URL strings.")
        for item in raw_urls:
            if not isinstance(item, str):
                raise ValidationError("Each URL must be a string.")
            cleaned = item.strip()
            if cleaned:
                urls.append(cleaned)
    elif "url" in payload:
        raw_url = payload["url"]
        if not isinstance(raw_url, str):
            raise ValidationError("'url' must be a string.")
        cleaned = raw_url.strip()
        if cleaned:
            urls.append(cleaned)

    if not urls:
        raise ValidationError("Please provide at least one URL to inspect.")
    if len(urls) > MAX_URLS_PER_REQUEST:
        raise ValidationError(f"You can inspect at most {MAX_URLS_PER_REQUEST} URLs at once.")

    validated: list[str] = []
    for url in urls:
        if len(url) > MAX_URL_CHARS:
            raise ValidationError(f"URL exceeds maximum length of {MAX_URL_CHARS} characters.")
        if any(ch.isspace() for ch in url):
            raise ValidationError("URLs cannot contain spaces.")
        candidate = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
        if "." not in candidate and "localhost" not in candidate.lower():
            raise ValidationError(f"Invalid URL format: {url[:80]}")
        validated.append(candidate)

    return validated


def validate_report_input(payload: Any) -> dict[str, Any]:
    """Validate POST /api/reports JSON body."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object.")

    sender_email = normalize_sender_email(payload.get("sender_email", ""))

    raw_subject = payload.get("email_subject", payload.get("subject", ""))
    if not isinstance(raw_subject, str) or not raw_subject.strip():
        raise ValidationError("Email subject is required to save a scam report.")
    email_subject = raw_subject.strip()
    if len(email_subject) > MAX_SUBJECT_CHARS:
        raise ValidationError(
            f"Email subject must not exceed {MAX_SUBJECT_CHARS} characters."
        )

    raw_reason = payload.get("report_reason", payload.get("reason", ""))
    if not isinstance(raw_reason, str) or not raw_reason.strip():
        raise ValidationError("Please explain why you are reporting this email.")
    report_reason = raw_reason.strip()
    if len(report_reason) > MAX_REASON_CHARS:
        raise ValidationError(
            f"Report reason must not exceed {MAX_REASON_CHARS} characters."
        )

    raw_scan_id = payload.get("scan_id")
    scan_id: int | None = None
    if raw_scan_id is not None and raw_scan_id != "":
        if isinstance(raw_scan_id, bool):
            raise ValidationError("scan_id must be a positive integer.")
        try:
            scan_id = int(raw_scan_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("scan_id must be a positive integer.") from exc
        if scan_id <= 0:
            raise ValidationError("scan_id must be a positive integer.")

    return {
        "scan_id": scan_id,
        "sender_email": sender_email,
        "email_subject": email_subject,
        "report_reason": report_reason,
    }


def validate_image_upload(file_storage: Any, max_bytes: int) -> tuple[bytes, str, str]:
    """Validate an uploaded email screenshot and return (bytes, mime_type, ext)."""
    if file_storage is None or not getattr(file_storage, "filename", ""):
        raise ValidationError("Please upload a PNG, JPG, or JPEG email screenshot.")

    filename = Path(file_storage.filename).name
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise ValidationError(
            "Unsupported file type. Please upload a PNG, JPG, or JPEG image."
        )

    raw_bytes = file_storage.read(max_bytes + 1)
    if not raw_bytes:
        raise ValidationError("The uploaded image file is empty.")
    if len(raw_bytes) > max_bytes:
        max_mb = max_bytes / (1024 * 1024)
        raise ValidationError(
            f"Image file is too large. Maximum allowed size is {max_mb:.0f} MB."
        )

    try:
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        with Image.open(io.BytesIO(raw_bytes)) as img:
            actual_format = (img.format or "").upper()
            img.verify()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValidationError(
            "The uploaded file is not a valid or readable image."
        ) from exc

    if actual_format not in ALLOWED_PIL_FORMATS:
        raise ValidationError(
            "Unsupported image format detected. Please upload a real PNG or JPEG screenshot."
        )

    mime_type, canonical_ext = ALLOWED_PIL_FORMATS[actual_format]
    return raw_bytes, mime_type, canonical_ext
