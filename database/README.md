# Database (`database/`)

Manages ScamShield's SQLite persistence layer. No separate database server is required.

## Files

- `schema.sql` — Defines the two tables:
  - `email_scans`: stores scan metadata, input type (`text` or `image`), content, heuristic `risk_score` (0–100), `risk_level` (`SAFE`, `SUSPICIOUS`, `DANGEROUS`), explanation, full normalized `analysis_json`, and UTC timestamp.
  - `email_reports`: stores user-saved scam reports with `FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE SET NULL`, `report_status` (`SAVED_IN_SCAMSHIELD`), and timestamp.
- `database.py` — Provides connection management (`PRAGMA foreign_keys = ON`), automatic initialization (`init_db`), health check, and parameterised CRUD helpers for scans, dashboard counts, and reports.

## Security Notes

- Every SQL query is parameterised to prevent SQL injection.
- API keys and user passwords are never stored in SQLite.

## How to Test

Database initialization, foreign key validation, scan insertion, history retrieval, and report queries are verified in `tests/test_reports.py` and `tests/test_email.py` using isolated temporary SQLite databases.
