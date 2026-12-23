"""Tests for SQLite schema, foreign keys, and email scam reporting endpoints."""

from __future__ import annotations

from unittest.mock import patch

from database.database import check_db_health


def test_database_tables_initialized(app):
    health = check_db_health(app.config["DATABASE_PATH"])
    assert health["status"] == "ok"
    assert set(health["tables"]) == {"email_scans", "email_reports"}


def test_create_and_list_reports_linked_to_scan(client):
    fake_ai = (
        {
            "risk_score": 82,
            "risk_level": "DANGEROUS",
            "summary": "Suspicious reward scam.",
            "red_flags": [],
            "explanation": "Fake prize claim asking for fees.",
            "recommendation": "Ignore and report.",
        },
        "GEMINI:gemini-2.5-flash",
        False,
    )
    with patch("backend.services.email_analyzer.analyze_email_with_gemini", return_value=fake_ai):
        scan_resp = client.post(
            "/api/analyze/email",
            json={
                "sender_email": "winner@fake-prize.xyz",
                "email_subject": "You won a prize!",
                "email_body": "Pay processing fee to claim reward.",
            },
        )
    assert scan_resp.status_code == 200
    scan_id = scan_resp.get_json()["scan_id"]

    report_resp = client.post(
        "/api/reports",
        json={
            "scan_id": scan_id,
            "sender_email": "winner@fake-prize.xyz",
            "email_subject": "You won a prize!",
            "report_reason": "Demanded a fee for a fake lottery reward.",
        },
    )
    assert report_resp.status_code == 201
    created = report_resp.get_json()
    assert created["report"]["report_status"] == "SAVED_IN_SCAMSHIELD"
    assert created["official_submission_status"] == "NOT_SUBMITTED"
    assert created["report"]["scan_id"] == scan_id

    list_resp = client.get("/api/reports")
    assert list_resp.status_code == 200
    data = list_resp.get_json()
    assert data["count"] == 1
    assert data["reports"][0]["risk_level"] == "DANGEROUS"
    assert data["reports"][0]["risk_score"] == 82
    assert len(data["official_resources"]) == 4


def test_report_rejects_nonexistent_scan_id(client):
    resp = client.post(
        "/api/reports",
        json={
            "scan_id": 9999,
            "email_subject": "Suspicious email",
            "report_reason": "Looked like phishing.",
        },
    )
    assert resp.status_code == 404
    assert resp.get_json()["error"] == "not_found"


def test_report_validation_errors(client):
    # Missing subject
    r1 = client.post("/api/reports", json={"report_reason": "Fake bank link."})
    assert r1.status_code == 400

    # Missing reason
    r2 = client.post("/api/reports", json={"email_subject": "Fake bank alert"})
    assert r2.status_code == 400

    # Invalid sender email
    r3 = client.post(
        "/api/reports",
        json={
            "sender_email": "invalid-sender",
            "email_subject": "Fake bank alert",
            "report_reason": "Suspicious link.",
        },
    )
    assert r3.status_code == 400

    # Negative scan_id
    r4 = client.post(
        "/api/reports",
        json={
            "scan_id": -5,
            "email_subject": "Fake bank alert",
            "report_reason": "Suspicious link.",
        },
    )
    assert r4.status_code == 400
