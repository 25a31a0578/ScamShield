"""Tests for email text analysis, URL checking, risk normalization, and history."""

from __future__ import annotations

from unittest.mock import patch

from backend.services.gemini_service import AIServiceError
from backend.services.risk_analyzer import classify_score, extract_json_object, normalize_analysis_result
from backend.services.url_checker import extract_urls, inspect_url_static


def test_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["database"]["status"] == "ok"
    assert data["integrations"]["gemini_configured"] is False


def test_email_analysis_requires_api_key_when_mock_disabled(client):
    resp = client.post(
        "/api/analyze/email",
        json={"email_body": "Hello, this is a test email."},
    )
    assert resp.status_code == 503
    assert resp.get_json()["error"] == "missing_api_key"


def test_email_analysis_phishing_with_mocked_gemini(client):
    fake_gemini_response = (
        {
            "risk_score": 89,
            "risk_level": "DANGEROUS",
            "summary": "Multiple phishing indicators detected.",
            "red_flags": [
                {
                    "title": "Urgent threat",
                    "description": "Threatens account closure in 24 hours.",
                    "severity": "HIGH",
                },
                {
                    "title": "OTP request",
                    "description": "Requests password and one-time password.",
                    "severity": "HIGH",
                },
            ],
            "explanation": "Strong signs of credential phishing.",
            "recommendation": "Do not click the link or share your OTP.",
        },
        "GEMINI:gemini-2.5-flash",
        False,
    )

    with patch(
        "backend.services.email_analyzer.analyze_email_with_gemini",
        return_value=fake_gemini_response,
    ):
        resp = client.post(
            "/api/analyze/email",
            json={
                "sender_email": "alerts@verify-bank-notice.xyz",
                "email_subject": "URGENT: Account suspended",
                "email_body": "Share your OTP at http://verify-bank-notice.xyz/login immediately.",
            },
        )

    assert resp.status_code == 200
    data = resp.get_json()
    assert data["scan_id"] >= 1
    assert data["risk_score"] == 89
    assert data["risk_level"] == "DANGEROUS"
    assert data["is_mock"] is False
    assert data["url_analysis"]["url_count"] == 1
    assert data["url_analysis"]["urls"][0]["heuristic_risk"] in {"MEDIUM", "HIGH"}

    # Verify history & stats reflect the real saved scan.
    hist_resp = client.get("/api/history")
    assert hist_resp.status_code == 200
    hist = hist_resp.get_json()
    assert hist["stats"]["total"] == 1
    assert hist["stats"]["dangerous"] == 1

    # Verify detail lookup works for results.html.
    detail_resp = client.get(f"/api/history/{data['scan_id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.get_json()["risk_level"] == "DANGEROUS"


def test_email_analysis_legitimate_with_mock_provider(client, monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_MOCK_AI", "true")
    resp = client.post(
        "/api/analyze/email",
        json={
            "sender_email": "faculty@university.edu",
            "email_subject": "Friday SQL lab schedule",
            "email_body": "Hi class, please bring your laptops to Room 204 for our SQL lab session.",
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["risk_level"] == "SAFE"
    assert data["risk_score"] <= 29
    assert data["is_mock"] is True
    assert data["analysis_source"] == "MOCK_PROVIDER"


def test_email_analysis_validation_errors(client):
    # Empty body
    r1 = client.post("/api/analyze/email", json={"email_body": "   "})
    assert r1.status_code == 400
    assert r1.get_json()["error"] == "validation_error"

    # Invalid sender email
    r2 = client.post(
        "/api/analyze/email",
        json={"sender_email": "not-an-email", "email_body": "Hello there."},
    )
    assert r2.status_code == 400

    # Oversized body
    r3 = client.post(
        "/api/analyze/email",
        json={"email_body": "a" * 50_001},
    )
    assert r3.status_code == 400

    # Malformed / missing JSON body
    r4 = client.post("/api/analyze/email", data="not json", content_type="application/json")
    assert r4.status_code == 400


def test_email_analysis_handles_ai_failure(client):
    with patch(
        "backend.services.email_analyzer.analyze_email_with_gemini",
        side_effect=AIServiceError("Gemini timed out.", status_code=502, error_code="gemini_request_failed"),
    ):
        resp = client.post(
            "/api/analyze/email",
            json={"email_body": "Verify your account now."},
        )
    assert resp.status_code == 502
    assert resp.get_json()["error"] == "gemini_request_failed"


def test_url_extraction_and_static_checks(client):
    text = "Visit https://example.com and http://192.168.1.5/login or www.bit.ly/abc123."
    urls = extract_urls(text)
    assert len(urls) == 3

    ip_check = inspect_url_static("http://192.168.1.5/login")
    assert ip_check["heuristic_risk"] == "HIGH"
    assert any("IP address" in f for f in ip_check["static_flags"])

    resp = client.post(
        "/api/analyze/url",
        json={"urls": ["https://example.com", "http://192.168.1.5/login"]},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["url_count"] == 2
    assert data["safe_browsing_overall_status"] == "NOT_CONFIGURED"


def test_url_safe_browsing_flagged_boosts_score(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "dummy-key")
    url_analysis = {
        "url_count": 1,
        "safe_browsing_overall_status": "FLAGGED",
        "urls": [
            {
                "url": "http://bad.example/login",
                "domain": "bad.example",
                "safe_browsing_status": "FLAGGED",
                "safe_browsing_threats": ["SOCIAL_ENGINEERING"],
            }
        ],
    }
    normalized = normalize_analysis_result(
        {"risk_score": 40, "risk_level": "SUSPICIOUS", "summary": "Test", "red_flags": []},
        input_type="text",
        url_analysis=url_analysis,
        analysis_source="TEST",
    )
    assert normalized["risk_score"] >= 85
    assert normalized["risk_level"] == "DANGEROUS"
    assert any("Safe Browsing" in f["title"] for f in normalized["red_flags"])


def test_risk_helpers():
    assert classify_score(0) == "SAFE"
    assert classify_score(29) == "SAFE"
    assert classify_score(30) == "SUSPICIOUS"
    assert classify_score(69) == "SUSPICIOUS"
    assert classify_score(70) == "DANGEROUS"
    assert classify_score(100) == "DANGEROUS"

    fenced = '```json\n{"risk_score": 55, "risk_level": "SUSPICIOUS"}\n```'
    parsed = extract_json_object(fenced)
    assert parsed["risk_score"] == 55


def test_frontend_pages_served(client):
    for page in [
        "/",
        "/index.html",
        "/dashboard.html",
        "/email-scanner.html",
        "/image-scanner.html",
        "/results.html",
        "/reports.html",
        "/css/style.css",
        "/js/app.js",
    ]:
        resp = client.get(page)
        assert resp.status_code == 200, f"Failed to serve {page}"
