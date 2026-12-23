"""Routes for email screenshot upload and Gemini vision analysis."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from backend.services.gemini_service import AIServiceError
from backend.services.image_analyzer import run_email_image_analysis
from backend.utils.validators import ValidationError, validate_image_upload
from database.database import DatabaseError

image_bp = Blueprint("image_routes", __name__, url_prefix="/api")


@image_bp.route("/analyze/email-image", methods=["POST"])
def analyze_email_image():
    """Analyse an uploaded PNG/JPG/JPEG screenshot of a suspicious email."""
    if "image" not in request.files and "file" not in request.files:
        return (
            jsonify(
                {
                    "error": "validation_error",
                    "message": "Please attach an email screenshot using the 'image' field.",
                }
            ),
            400,
        )

    uploaded = request.files.get("image") or request.files.get("file")
    max_bytes = int(current_app.config.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024))

    try:
        image_bytes, mime_type, canonical_ext = validate_image_upload(uploaded, max_bytes)
    except ValidationError as exc:
        return jsonify({"error": "validation_error", "message": str(exc)}), 400

    db_path = current_app.config.get("DATABASE_PATH")
    try:
        result = run_email_image_analysis(
            image_bytes=image_bytes,
            mime_type=mime_type,
            file_ext=canonical_ext,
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
                    "message": "The screenshot analysis could not be saved right now. Please try again.",
                }
            ),
            500,
        )
    except ValueError as exc:
        return jsonify({"error": "invalid_ai_response", "message": str(exc)}), 502

    return jsonify(result), 200
