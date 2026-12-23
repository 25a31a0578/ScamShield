# Backend (`backend/`)

Contains the modular Flask server responsible for serving the frontend, validating incoming requests, calling Google Gemini and Safe Browsing APIs safely, normalizing risk explanations, and persisting results to SQLite.

## Structure

- `app.py` — Flask app factory (`create_app`), `.env` loading, automatic database initialization, `/api/health`, security headers, JSON error handlers, and static frontend serving.
- `routes/` — HTTP route handlers separated into clean blueprints (`email_routes.py`, `image_routes.py`, `report_routes.py`).
- `services/` — Core business logic (`gemini_service.py`, `email_analyzer.py`, `image_analyzer.py`, `risk_analyzer.py`, `url_checker.py`).
- `utils/` — Input validation helpers (`validators.py`).

## Running

From the project root directory:
```powershell
python -m backend.app
```

## How to Test

Run `pytest -v` from the project root to verify all endpoints, validators, and service layers.
