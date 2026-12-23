"""Routes for saving and listing email scam reports inside ScamShield."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from backend.utils.validators import ValidationError, validate_report_input
from database.database import DatabaseError, get_email_reports, save_email_report

report_bp = Blueprint("report_routes", __name__, url_prefix="/api")

OFFICIAL_REPORTING_RESOURCES = [
    {
        "name": "Indian National Cyber Crime Reporting Portal",
        "url": "https://cybercrime.gov.in/",
        "description": "Official Government of India portal to lodge a formal cybercrime complaint.",
        "type": "portal",
    },
    {
        "name": "Indian Cyber Fraud Helpline",
        "phone": "1930",
        "url": None,
        "description": "National helpline for reporting immediate financial cyber fraud in India.",
        "type": "helpline",
    },
    {
        "name": "Google Phishing Reporting",
        "url": "https://safebrowsing.google.com/safebrowsing/report_phish/",
        "description": "Report suspicious phishing URLs directly to Google Safe Browsing.",
        "type": "portal",
    },
    {
        "name": "Gmail Phishing Guidance",
        "url": "https://support.google.com/mail/answer/8253",
        "description": "Official Gmail instructions for reporting phishing and protecting your account.",
        "type": "guide",
    },
]


@report_bp.route("/reports", methods=["POST"])
def create_report():
    """Save a user-submitted email scam report inside the local ScamShield database."""
    payload = request.get_json(silent=True)
    if payload is None:
        return (
            jsonify(
                {
                    "error": "invalid_json",
                    "message": "Request body must be valid JSON.",
                }
            ),
            400,
        )

    try:
        cleaned = validate_report_input(payload)
    except ValidationError as exc:
        return jsonify({"error": "validation_error", "message": str(exc)}), 400

    db_path = current_app.config.get("DATABASE_PATH")
    try:
        saved = save_email_report(
            scan_id=cleaned["scan_id"],
            sender_email=cleaned["sender_email"],
            email_subject=cleaned["email_subject"],
            report_reason=cleaned["report_reason"],
            report_status="SAVED_IN_SCAMSHIELD",
            db_path=db_path,
        )
    except LookupError as exc:
        return jsonify({"error": "not_found", "message": str(exc)}), 404
    except DatabaseError:
        return (
            jsonify(
                {
                    "error": "database_error",
                    "message": "Unable to save your report right now. Please try again.",
                }
            ),
            500,
        )

    return (
        jsonify(
            {
                "report": saved,
                "message": (
                    "Report saved inside ScamShield only. "
                    "To file an official external complaint, use one of the official reporting portals."
                ),
                "official_submission_status": "NOT_SUBMITTED",
            }
        ),
        201,
    )


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    """Return saved email scam reports alongside official external reporting links."""
    raw_limit = request.args.get("limit", "100")
    try:
        limit = int(raw_limit)
    except ValueError:
        return (
            jsonify(
                {
                    "error": "validation_error",
                    "message": "Query parameter 'limit' must be an integer.",
                }
            ),
            400,
        )

    db_path = current_app.config.get("DATABASE_PATH")
    try:
        reports = get_email_reports(limit=limit, db_path=db_path)
    except DatabaseError:
        return (
            jsonify(
                {
                    "error": "database_error",
                    "message": "Unable to load saved reports from the database.",
                }
            ),
            500,
        )

    return (
        jsonify(
            {
                "count": len(reports),
                "reports": reports,
                "official_resources": OFFICIAL_REPORTING_RESOURCES,
            }
        ),
        200,
    )
