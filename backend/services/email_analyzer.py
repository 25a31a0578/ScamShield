"""Orchestrates email text analysis: URL inspection, Gemini AI, normalization, and persistence."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.services.gemini_service import analyze_email_with_gemini
from backend.services.risk_analyzer import normalize_analysis_result
from backend.services.url_checker import analyze_urls, extract_urls
from database.database import save_email_scan


def run_email_text_analysis(
    *,
    sender_email: str,
    email_subject: str,
    email_body: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run full email text scan and save the result to SQLite."""
    extracted_urls = extract_urls(f"{email_subject}\n{email_body}")
    url_analysis = analyze_urls(extracted_urls)

    raw_ai, source_label, is_mock = analyze_email_with_gemini(
        sender_email=sender_email,
        email_subject=email_subject,
        email_body=email_body,
        url_analysis=url_analysis,
    )

    normalized = normalize_analysis_result(
        raw_ai,
        input_type="text",
        url_analysis=url_analysis,
        analysis_source=source_label,
        is_mock=is_mock,
    )

    saved = save_email_scan(
        sender_email=sender_email,
        email_subject=email_subject,
        input_type="text",
        email_content=email_body,
        risk_score=normalized["risk_score"],
        risk_level=normalized["risk_level"],
        explanation=normalized["explanation"],
        analysis_data=normalized,
        db_path=db_path,
    )

    return {
        "scan_id": saved["id"],
        "created_at": saved["created_at"],
        "sender_email": sender_email,
        "email_subject": email_subject,
        "input_type": "text",
        **normalized,
    }
