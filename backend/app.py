"""ScamShield Flask application entrypoint.

Run from the project root directory with either:
    python -m backend.app
or:
    python backend/app.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, send_from_directory

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.routes.email_routes import email_bp
from backend.routes.image_routes import image_bp
from backend.routes.report_routes import report_bp
from backend.services.gemini_service import (
    get_gemini_model,
    is_gemini_configured,
    is_mock_mode_enabled,
)
from database.database import check_db_health, init_db, resolve_db_path

FRONTEND_DIR = PROJECT_ROOT / "frontend"


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    load_dotenv(PROJECT_ROOT / ".env")

    app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")

    max_upload_mb_raw = os.getenv("MAX_UPLOAD_SIZE_MB", "5").strip()
    try:
        max_upload_mb = max(1, min(20, int(max_upload_mb_raw)))
    except ValueError:
        max_upload_mb = 5

    app.config.from_mapping(
        DATABASE_PATH=str(resolve_db_path()),
        MAX_CONTENT_LENGTH=max_upload_mb * 1024 * 1024,
        JSON_SORT_KEYS=False,
    )

    if test_config:
        app.config.update(test_config)

    # Ensure SQLite schema exists on startup.
    init_db(app.config["DATABASE_PATH"])

    # Register API blueprints.
    app.register_blueprint(email_bp)
    app.register_blueprint(image_bp)
    app.register_blueprint(report_bp)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.route("/api/health", methods=["GET"])
    def health_check():
        db_status = check_db_health(app.config["DATABASE_PATH"])
        gemini_ready = is_gemini_configured()
        mock_mode = is_mock_mode_enabled() and not gemini_ready
        safe_browsing_ready = bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip())

        overall = "ok" if db_status["status"] == "ok" else "degraded"
        return (
            jsonify(
                {
                    "status": overall,
                    "service": "ScamShield Email Security API",
                    "database": db_status,
                    "integrations": {
                        "gemini_configured": gemini_ready,
                        "gemini_model": get_gemini_model() if gemini_ready else None,
                        "mock_ai_active": mock_mode,
                        "safe_browsing_configured": safe_browsing_ready,
                    },
                }
            ),
            200 if overall == "ok" else 503,
        )

    @app.route("/")
    def index_page():
        return send_from_directory(str(FRONTEND_DIR), "index.html")

    @app.route("/<path:filename>")
    def serve_frontend(filename: str):
        if filename.startswith("api/"):
            return jsonify({"error": "not_found", "message": "API endpoint not found."}), 404
        target = (FRONTEND_DIR / filename).resolve()
        try:
            target.relative_to(FRONTEND_DIR.resolve())
        except ValueError:
            return jsonify({"error": "not_found", "message": "Resource not found."}), 404
        if target.is_file():
            return send_from_directory(str(FRONTEND_DIR), filename)
        return send_from_directory(str(FRONTEND_DIR), "index.html"), 404

    @app.errorhandler(413)
    def handle_file_too_large(_exc):
        max_mb = app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024)
        return (
            jsonify(
                {
                    "error": "file_too_large",
                    "message": f"Uploaded file exceeds the maximum allowed size of {max_mb:.0f} MB.",
                }
            ),
            413,
        )

    @app.errorhandler(404)
    def handle_not_found(_exc):
        return jsonify({"error": "not_found", "message": "Requested resource was not found."}), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_exc):
        return (
            jsonify(
                {
                    "error": "method_not_allowed",
                    "message": "HTTP method is not allowed for this endpoint.",
                }
            ),
            405,
        )

    @app.errorhandler(500)
    def handle_internal_error(_exc):
        return (
            jsonify(
                {
                    "error": "internal_error",
                    "message": "An unexpected server error occurred. Please try again.",
                }
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").strip().lower() in {"1", "true", "yes"}
    app.run(host="127.0.0.1", port=port, debug=debug)
