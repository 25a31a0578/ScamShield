-- ScamShield SQLite Schema
-- Exclusively stores email scam analysis results and user-saved email scam reports.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS email_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_email TEXT DEFAULT '',
    email_subject TEXT DEFAULT '',
    input_type TEXT NOT NULL CHECK (input_type IN ('text', 'image')),
    email_content TEXT NOT NULL DEFAULT '',
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level TEXT NOT NULL CHECK (risk_level IN ('SAFE', 'SUSPICIOUS', 'DANGEROUS')),
    explanation TEXT NOT NULL,
    analysis_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    sender_email TEXT DEFAULT '',
    email_subject TEXT NOT NULL,
    report_reason TEXT NOT NULL,
    report_status TEXT NOT NULL DEFAULT 'SAVED_IN_SCAMSHIELD',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES email_scans(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_email_scans_created_at ON email_scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_scans_risk_level ON email_scans(risk_level);
CREATE INDEX IF NOT EXISTS idx_email_reports_created_at ON email_reports(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_reports_scan_id ON email_reports(scan_id);
