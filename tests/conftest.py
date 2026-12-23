"""Shared pytest fixtures for ScamShield tests."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest
from PIL import Image

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import create_app


@pytest.fixture()
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a Flask app connected to an isolated temporary SQLite database."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.setenv("SCAMSHIELD_MOCK_AI", "false")

    db_file = tmp_path / "test_scamshield.db"
    flask_app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_file),
            "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
        }
    )
    return flask_app


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture()
def sample_png_bytes() -> bytes:
    """Generate a valid small PNG image in memory."""
    img = Image.new("RGB", (320, 180), color=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
