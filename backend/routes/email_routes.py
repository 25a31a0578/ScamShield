"""Routes for email text scanning, URL inspection, and scan history."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from backend.services.email_analyzer import run_email_text_analysis
from backend.services.gemini_service import AIServiceError
from backend.services.url_checker import analyze_urls
from backend.utils.validators import ValidationError, validate_email_input, validate_url_input
from database.database import (
    DatabaseError,
    get_dashboard_stats,
    get_scan_by_id,
    get_scan_history,
)

email_bp = Blueprint("email_routes", __name__, url_prefix="/api")


@email_bp.route("/analyze/email", methods=["POST"])
def analyze_email():
    """Analyse pasted email text for scam and phishing indicators."""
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
        cleaned = validate_email_input(payload)
    except ValidationError as exc:
        return jsonify({"error": "validation_error", "message": str(exc)}), 400

    db_path = current_app.config.get("DATABASE_PATH")
    try:
        result = run_email_text_analysis(
            sender_email=cleaned["sender_email"],
            email_subject=cleaned["email_subject"],
            email_body=cleaned["email_body"],
            db_path=db_path,
        )
    except AIServiceError as exc:
        return (
            jsonify({"error": exc.error_code, "message": str(exc)}),
            exc.status_code,
        )
    except DatabaseError:
        return (
            jsonify(
                {
                    "error": "database_error",
                    "message": "The analysis could not be saved right now. Please try again.",
                }
            ),
            500,
        )
    except ValueError as exc:
        return jsonify({"error": "invalid_ai_response", "message": str(exc)}), 502

    return jsonify(result), 200


@email_bp.route("/analyze/url", methods=["POST"])
def analyze_url():
    """Inspect URL(s) safely using static heuristics and optional Google Safe Browsing."""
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
        urls = validate_url_input(payload)
    except ValidationError as exc:
        return jsonify({"error": "validation_error", "message": str(exc)}), 400

    result = analyze_urls(urls)
    return jsonify(result), 200


@email_bp.route("/history", methods=["GET"])
def history():
    """Return database-backed scan statistics and recent email scan history."""
    raw_limit = request.args.get("limit", "25")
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
        scans = get_scan_history(limit=limit, db_path=db_path)
        stats = get_dashboard_stats(db_path=db_path)
    except DatabaseError:
        return (
            jsonify(
                {
                    "error": "database_error",
                    "message": "Unable to load scan history from the database.",
                }
            ),
            500,
        )

    return (
        jsonify(
            {
                "stats": stats,
                "count": len(scans),
                "scans": scans,
            }
        ),
        200,
    )


@email_bp.route("/history/<int:scan_id>", methods=["GET"])
def history_detail(scan_id: int):
    """Return a single saved email scan by ID for displaying full results."""
    if scan_id <= 0:
        return (
            jsonify({"error": "validation_error", "message": "Invalid scan ID."}),
            400,
        )

    db_path = current_app.config.get("DATABASE_PATH")
    try:
        scan = get_scan_by_id(scan_id, db_path=db_path)
    except DatabaseError:
        return (
            jsonify(
                {
                    "error": "database_error",
                    "message": "Unable to retrieve the requested scan.",
                }
            ),
            500,
        )

    if scan is None:
        return (
            jsonify({"error": "not_found", "message": "Email scan not found."}),
            404,
        )

    analysis = scan.get("analysis") or {}
    response = {
        "scan_id": scan["id"],
        "sender_email": scan["sender_email"],
        "email_subject": scan["email_subject"],
        "input_type": scan["input_type"],
        "email_content": scan["email_content"],
        "created_at": scan["created_at"],
        "risk_score": scan["risk_score"],
        "risk_level": scan["risk_level"],
        "explanation": scan["explanation"],
        "summary": analysis.get("summary", ""),
        "red_flags": analysis.get("red_flags", []),
        "recommendation": analysis.get("recommendation", ""),
        "url_analysis": analysis.get("url_analysis", {"url_count": 0, "urls": []}),
        "analysis_source": analysis.get("analysis_source", "UNKNOWN"),
        "is_mock": bool(analysis.get("is_mock", False)),
        "heuristic_disclaimer": analysis.get("heuristic_disclaimer", ""),
    }
    if scan["input_type"] == "image":
        response["screenshot_disclaimer"] = analysis.get("screenshot_disclaimer", "")
        response["extracted_email"] = analysis.get("extracted_email", {})
    return jsonify(response), 200
