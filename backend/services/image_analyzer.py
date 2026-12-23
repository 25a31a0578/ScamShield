"""Orchestrates email screenshot analysis using Gemini vision, URL checks, and SQLite."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from backend.services.gemini_service import analyze_email_image_with_gemini
from backend.services.risk_analyzer import normalize_analysis_result
from backend.services.url_checker import analyze_urls, extract_urls
from database.database import save_email_scan

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
UPLOADS_DIR = PROJECT_ROOT / "uploads"


def _normalize_extracted_email(raw_extracted: Any) -> dict[str, Any]:
    if not isinstance(raw_extracted, dict):
        return {
            "sender_email": "",
            "email_subject": "",
            "email_body": "",
            "visible_urls": [],
        }
    visible_urls = raw_extracted.get("visible_urls", [])
    if not isinstance(visible_urls, list):
        visible_urls = []
    cleaned_urls = [str(u).strip() for u in visible_urls if isinstance(u, str) and str(u).strip()][:20]
    return {
        "sender_email": str(raw_extracted.get("sender_email", "")).strip()[:254],
        "email_subject": str(raw_extracted.get("email_subject", "")).strip()[:300],
        "email_body": str(raw_extracted.get("email_body", "")).strip()[:20_000],
        "visible_urls": cleaned_urls,
    }


def run_email_image_analysis(
    *,
    image_bytes: bytes,
    mime_type: str,
    file_ext: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Temporarily stage validated image, run Gemini analysis, clean up, and save scan."""
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    temp_path = UPLOADS_DIR / f"scan_{uuid.uuid4().hex}{file_ext}"

    try:
        temp_path.write_bytes(image_bytes)
        raw_ai, source_label, is_mock = analyze_email_image_with_gemini(
            image_bytes=image_bytes,
            mime_type=mime_type,
        )
    finally:
        # Remove temporary uploaded screenshots immediately after processing for user privacy.
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

    extracted = _normalize_extracted_email(raw_ai.get("extracted_email"))

    # Inspect any URLs visible in the extracted text or explicit list without visiting them.
    combined_urls = list(extracted["visible_urls"])
    combined_urls.extend(extract_urls(f"{extracted['email_subject']}\n{extracted['email_body']}"))
    normalized_urls = [
        u if u.lower().startswith(("http://", "https://")) else f"http://{u}"
        for u in combined_urls
        if u
    ]
    url_analysis = analyze_urls(normalized_urls)

    normalized = normalize_analysis_result(
        raw_ai,
        input_type="image",
        url_analysis=url_analysis,
        analysis_source=source_label,
        is_mock=is_mock,
        extracted_email=extracted,
    )

    stored_content = extracted["email_body"] or "[Email screenshot analysed — no body text extracted]"
    saved = save_email_scan(
        sender_email=extracted["sender_email"],
        email_subject=extracted["email_subject"],
        input_type="image",
        email_content=stored_content,
        risk_score=normalized["risk_score"],
        risk_level=normalized["risk_level"],
        explanation=normalized["explanation"],
        analysis_data=normalized,
        db_path=db_path,
    )

    return {
        "scan_id": saved["id"],
        "created_at": saved["created_at"],
        "sender_email": extracted["sender_email"],
        "email_subject": extracted["email_subject"],
        "input_type": "image",
        **normalized,
    }
