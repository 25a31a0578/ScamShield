"""SQLite database management for ScamShield.

Uses parameterised SQL queries, foreign key enforcement, and automatic schema
initialization on startup. Does not store API keys or user credentials.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "database" / "scamshield.db"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


class DatabaseError(RuntimeError):
    """Raised when a SQLite operation fails."""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve database path from explicit argument, environment, or default."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("DATABASE_PATH", "").strip()
    if env_path:
        candidate = Path(env_path)
        return candidate if candidate.is_absolute() else PROJECT_ROOT / candidate
    return DEFAULT_DB_PATH


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_connection(db_path: str | Path | None = None) -> Generator[sqlite3.Connection, None, None]:
    """Yield a SQLite connection with foreign keys enabled and dict-like rows."""
    target = resolve_db_path(db_path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(target), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
    except sqlite3.Error as exc:
        raise DatabaseError(f"Unable to connect to the database: {exc}") from exc

    try:
        yield conn
        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        raise DatabaseError(f"Database operation failed: {exc}") from exc
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> Path:
    """Initialize SQLite tables from schema.sql if they do not yet exist."""
    target = resolve_db_path(db_path)
    if not SCHEMA_PATH.exists():
        raise DatabaseError("Database schema file is missing.")
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    try:
        with get_connection(target) as conn:
            conn.executescript(schema_sql)
    except sqlite3.Error as exc:
        raise DatabaseError(f"Database initialization failed: {exc}") from exc
    return target


def check_db_health(db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify database connectivity and required tables."""
    try:
        with get_connection(db_path) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('email_scans', 'email_reports')"
            ).fetchall()
            tables = {row["name"] for row in rows}
            healthy = {"email_scans", "email_reports"}.issubset(tables)
            return {"status": "ok" if healthy else "degraded", "tables": sorted(tables)}
    except DatabaseError:
        return {"status": "error", "tables": []}


def save_email_scan(
    *,
    sender_email: str,
    email_subject: str,
    input_type: str,
    email_content: str,
    risk_score: int,
    risk_level: str,
    explanation: str,
    analysis_data: dict[str, Any],
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert a completed email scan and return its stored metadata."""
    created_at = _utc_now_iso()
    analysis_json = json.dumps(analysis_data, ensure_ascii=False)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO email_scans (
                sender_email,
                email_subject,
                input_type,
                email_content,
                risk_score,
                risk_level,
                explanation,
                analysis_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender_email,
                email_subject,
                input_type,
                email_content,
                int(risk_score),
                risk_level,
                explanation,
                analysis_json,
                created_at,
            ),
        )
        scan_id = int(cursor.lastrowid)
    return {"id": scan_id, "created_at": created_at}


def _serialize_scan_row(row: sqlite3.Row, include_analysis: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": row["id"],
        "sender_email": row["sender_email"],
        "email_subject": row["email_subject"],
        "input_type": row["input_type"],
        "email_content": row["email_content"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "explanation": row["explanation"],
        "created_at": row["created_at"],
    }
    if include_analysis:
        try:
            data["analysis"] = json.loads(row["analysis_json"])
        except (TypeError, json.JSONDecodeError):
            data["analysis"] = {}
    return data


def get_scan_by_id(scan_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Return a single email scan by ID, or None if not found."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, sender_email, email_subject, input_type, email_content,
                   risk_score, risk_level, explanation, analysis_json, created_at
            FROM email_scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
    if row is None:
        return None
    return _serialize_scan_row(row, include_analysis=True)


def get_scan_history(limit: int = 25, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return most recent email scans."""
    safe_limit = max(1, min(int(limit), 200))
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, sender_email, email_subject, input_type, email_content,
                   risk_score, risk_level, explanation, analysis_json, created_at
            FROM email_scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [_serialize_scan_row(row, include_analysis=True) for row in rows]


def get_dashboard_stats(db_path: str | Path | None = None) -> dict[str, int]:
    """Return database-backed counts of total, safe, suspicious, and dangerous scans."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_level = 'SAFE' THEN 1 ELSE 0 END) AS safe,
                SUM(CASE WHEN risk_level = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN risk_level = 'DANGEROUS' THEN 1 ELSE 0 END) AS dangerous
            FROM email_scans
            """
        ).fetchone()
        report_row = conn.execute("SELECT COUNT(*) AS reports FROM email_reports").fetchone()
    return {
        "total": int(row["total"] or 0),
        "safe": int(row["safe"] or 0),
        "suspicious": int(row["suspicious"] or 0),
        "dangerous": int(row["dangerous"] or 0),
        "reports": int(report_row["reports"] or 0),
    }


def save_email_report(
    *,
    scan_id: int | None,
    sender_email: str,
    email_subject: str,
    report_reason: str,
    report_status: str = "SAVED_IN_SCAMSHIELD",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert a scam report. Validates foreign key existence when scan_id is provided."""
    created_at = _utc_now_iso()
    with get_connection(db_path) as conn:
        if scan_id is not None:
            existing = conn.execute(
                "SELECT id FROM email_scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
            if existing is None:
                raise LookupError(f"Scan ID {scan_id} does not exist.")
        cursor = conn.execute(
            """
            INSERT INTO email_reports (
                scan_id,
                sender_email,
                email_subject,
                report_reason,
                report_status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                sender_email,
                email_subject,
                report_reason,
                report_status,
                created_at,
            ),
        )
        report_id = int(cursor.lastrowid)
    return {
        "id": report_id,
        "scan_id": scan_id,
        "sender_email": sender_email,
        "email_subject": email_subject,
        "report_reason": report_reason,
        "report_status": report_status,
        "created_at": created_at,
    }


def get_email_reports(limit: int = 100, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return saved email scam reports joined with optional scan classification."""
    safe_limit = max(1, min(int(limit), 200))
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                r.id,
                r.scan_id,
                r.sender_email,
                r.email_subject,
                r.report_reason,
                r.report_status,
                r.created_at,
                s.risk_level,
                s.risk_score,
                s.input_type
            FROM email_reports r
            LEFT JOIN email_scans s ON r.scan_id = s.id
            ORDER BY r.id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "sender_email": row["sender_email"],
            "email_subject": row["email_subject"],
            "report_reason": row["report_reason"],
            "report_status": row["report_status"],
            "created_at": row["created_at"],
            "risk_level": row["risk_level"],
            "risk_score": row["risk_score"],
            "input_type": row["input_type"],
        }
        for row in rows
    ]
