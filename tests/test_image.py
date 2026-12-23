"""Tests for email screenshot upload validation and Gemini vision analysis."""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from backend.services.gemini_service import AIServiceError
from backend.services.image_analyzer import UPLOADS_DIR


def test_image_upload_valid_png_with_mocked_gemini(client, sample_png_bytes):
    fake_vision = (
        {
            "risk_score": 76,
            "risk_level": "DANGEROUS",
            "summary": "Screenshot shows a suspicious payment request impersonating a bank.",
            "extracted_email": {
                "sender_email": "billing@fake-bank-alert.xyz",
                "email_subject": "Immediate Fee Required",
                "email_body": "Pay now at http://fake-bank-alert.xyz/pay to unlock your account.",
                "visible_urls": ["http://fake-bank-alert.xyz/pay"],
            },
            "red_flags": [
                {
                    "title": "Suspicious payment demand",
                    "description": "Demands an immediate payment via an unverified domain.",
                    "severity": "HIGH",
                }
            ],
            "explanation": "Screenshot contains phishing cues. Note: a screenshot cannot prove sender authenticity.",
            "recommendation": "Do not pay or visit the link.",
        },
        "GEMINI:gemini-2.5-flash",
        False,
    )

    with patch(
        "backend.services.image_analyzer.analyze_email_image_with_gemini",
        return_value=fake_vision,
    ):
        resp = client.post(
            "/api/analyze/email-image",
            data={"image": (io.BytesIO(sample_png_bytes), "phishing_email.png")},
            content_type="multipart/form-data",
        )

    assert resp.status_code == 200
    data = resp.get_json()
    assert data["input_type"] == "image"
    assert data["risk_level"] == "DANGEROUS"
    assert data["risk_score"] == 76
    assert "screenshot_disclaimer" in data
    assert data["extracted_email"]["sender_email"] == "billing@fake-bank-alert.xyz"
    assert data["url_analysis"]["url_count"] == 1

    # Confirm temporary upload file was cleaned up after analysis.
    leftover = [p for p in Path(UPLOADS_DIR).iterdir() if p.name != "README.md"]
    assert leftover == []


def test_image_upload_rejects_unsupported_extension(client):
    resp = client.post(
        "/api/analyze/email-image",
        data={"image": (io.BytesIO(b"hello text"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert "Unsupported file type" in resp.get_json()["message"]


def test_image_upload_rejects_disguised_invalid_image(client):
    resp = client.post(
        "/api/analyze/email-image",
        data={"image": (io.BytesIO(b"not really a png"), "fake.png")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert "not a valid" in resp.get_json()["message"].lower()


def test_image_upload_missing_file(client):
    resp = client.post("/api/analyze/email-image", data={}, content_type="multipart/form-data")
    assert resp.status_code == 400


def test_image_upload_oversized_file(client):
    big_bytes = b"0" * (2 * 1024 * 1024 + 1024)
    resp = client.post(
        "/api/analyze/email-image",
        data={"image": (io.BytesIO(big_bytes), "huge.png")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413


def test_image_upload_handles_gemini_failure(client, sample_png_bytes):
    with patch(
        "backend.services.image_analyzer.analyze_email_image_with_gemini",
        side_effect=AIServiceError("Gemini vision error.", status_code=502, error_code="gemini_request_failed"),
    ):
        resp = client.post(
            "/api/analyze/email-image",
            data={"image": (io.BytesIO(sample_png_bytes), "shot.png")},
            content_type="multipart/form-data",
        )
    assert resp.status_code == 502
    assert resp.get_json()["error"] == "gemini_request_failed"
