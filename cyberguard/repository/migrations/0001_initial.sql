-- CyberGuard schema, version 1.
-- Timestamps are UTC ISO-8601 text (for example 2026-12-22T03:00:00Z).
-- Additions to the suggested tables in the development guide, approved by the project owner:
--   findings.confidence, findings.limitations, assessments.is_demo.

CREATE TABLE assessments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_type TEXT NOT NULL CHECK (length(assessment_type) > 0),
    target_label    TEXT,
    started_at      TEXT NOT NULL,
    completed_at    TEXT,
    status          TEXT NOT NULL DEFAULT 'Running'
                    CHECK (status IN ('Running', 'Completed', 'Partial', 'Failed', 'Cancelled')),
    summary         TEXT,
    is_demo         INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0, 1))
);

CREATE TABLE findings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    module         TEXT NOT NULL CHECK (length(module) > 0),
    title          TEXT NOT NULL CHECK (length(title) > 0),
    description    TEXT,
    severity       TEXT NOT NULL CHECK (severity IN ('Info', 'Low', 'Medium', 'High', 'Critical')),
    evidence       TEXT,
    recommendation TEXT,
    status         TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'Acknowledged', 'Resolved')),
    detected_at    TEXT NOT NULL,
    confidence     TEXT NOT NULL DEFAULT 'Medium' CHECK (confidence IN ('Low', 'Medium', 'High')),
    limitations    TEXT
);

CREATE TABLE network_scans (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id      INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    target             TEXT NOT NULL,
    selected_ports     TEXT,
    scan_started_at    TEXT NOT NULL,
    scan_completed_at  TEXT,
    result_summary     TEXT
);

CREATE TABLE network_observations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES network_scans(id) ON DELETE CASCADE,
    address       TEXT NOT NULL,
    port          INTEGER CHECK (port IS NULL OR (port BETWEEN 0 AND 65535)),
    protocol      TEXT,
    state         TEXT,
    process_name  TEXT,
    observation   TEXT
);

CREATE TABLE system_snapshots (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    captured_at    TEXT NOT NULL,
    cpu_percent    REAL,
    memory_total   INTEGER,
    memory_used    INTEGER,
    storage_summary TEXT,
    health_status  TEXT NOT NULL CHECK (health_status IN ('Healthy', 'Warning', 'Critical', 'Unavailable'))
);

CREATE TABLE process_observations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    captured_at    TEXT NOT NULL,
    pid            INTEGER NOT NULL,
    process_name   TEXT,
    cpu_percent    REAL,
    memory_bytes   INTEGER
);

CREATE TABLE log_imports (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id     INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    file_size         INTEGER NOT NULL CHECK (file_size >= 0),
    imported_at       TEXT NOT NULL,
    parse_status      TEXT NOT NULL CHECK (parse_status IN ('Parsed', 'Partial', 'Failed')),
    entry_count       INTEGER NOT NULL DEFAULT 0 CHECK (entry_count >= 0)
);

CREATE TABLE log_entries (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    log_import_id     INTEGER NOT NULL REFERENCES log_imports(id) ON DELETE CASCADE,
    event_time        TEXT,
    source            TEXT,
    level             TEXT,
    event_code        TEXT,
    sanitized_excerpt TEXT
);

CREATE TABLE audit_results (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    check_name     TEXT NOT NULL CHECK (length(check_name) > 0),
    result         TEXT NOT NULL CHECK (result IN ('Pass', 'Fail', 'Warning', 'Unavailable', 'Permission required', 'Not applicable')),
    severity       TEXT NOT NULL CHECK (severity IN ('Info', 'Low', 'Medium', 'High', 'Critical')),
    evidence       TEXT,
    recommendation TEXT,
    checked_at     TEXT NOT NULL
);

CREATE TABLE activity_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    action            TEXT NOT NULL CHECK (length(action) > 0),
    module            TEXT NOT NULL CHECK (length(module) > 0),
    outcome           TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'cancelled', 'skipped', 'info')),
    timestamp         TEXT NOT NULL,
    details_sanitized TEXT
);

CREATE TABLE app_settings (
    setting_key   TEXT PRIMARY KEY CHECK (length(setting_key) > 0),
    setting_value TEXT,
    updated_at    TEXT NOT NULL
);

CREATE INDEX idx_assessments_started        ON assessments(started_at);
CREATE INDEX idx_findings_assessment        ON findings(assessment_id);
CREATE INDEX idx_findings_severity_status   ON findings(severity, status);
CREATE INDEX idx_network_scans_assessment   ON network_scans(assessment_id);
CREATE INDEX idx_network_obs_scan           ON network_observations(scan_id);
CREATE INDEX idx_system_snapshots_assess    ON system_snapshots(assessment_id);
CREATE INDEX idx_process_obs_assessment     ON process_observations(assessment_id);
CREATE INDEX idx_log_imports_assessment     ON log_imports(assessment_id);
CREATE INDEX idx_log_entries_import_time    ON log_entries(log_import_id, event_time);
CREATE INDEX idx_audit_results_assessment   ON audit_results(assessment_id);
CREATE INDEX idx_activity_timestamp         ON activity_logs(timestamp);
