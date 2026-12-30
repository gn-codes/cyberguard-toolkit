# Database (schema version 1)

File: `%LOCALAPPDATA%\CyberGuard\cyberguard.db`. Timestamps are UTC ISO-8601 text (`2026-12-22T03:00:00Z`) and shown in local time.

Tables: `assessments`, `findings`, `network_scans`, `network_observations`, `system_snapshots`, `process_observations`,
`log_imports`, `log_entries`, `audit_results`, `activity_logs`, `app_settings`.

Additions to the development guide's suggested schema:

| Column | Purpose |
|---|---|
| `findings.confidence` (Low/Medium/High) | How reliable a finding is, so heuristics are never presented as certain. |
| `findings.limitations` | What the check could not see. |
| `assessments.is_demo` (0/1) | Marks clearly labelled sample data. |

Other design points: CHECK constraints on every enumerated column, foreign keys with `ON DELETE CASCADE`, indexes on common lookups.
`audit_results.result` includes `Unavailable` and `Permission required` so a check never has to invent a result.
Log files are never copied into the database; only sanitized excerpts are stored.
Secrets in text are masked before storage (`core/redaction.py`). The settings table accepts only an allow-list of keys.

## Security Configuration

Posture checks and startup entries are stored as `audit_results` rows (`check_name` "Startup entry" for startup rows, with
`location | name | command` in `evidence`); findings use `findings`; the assessment type is "Security Configuration".

## Security Audit

One `assessments` row per audit (`assessment_type = 'Security Audit'`, `target_label` = `This computer` or `Entered policy`),
`audit_results` rows for the checks (name, result, severity, evidence, recommendation) and `findings` rows (module `Security Audit`,
with confidence and limitations). Only policy numbers and rule wording are stored; there is no field that could hold a password.

## Log Analyzer

An import is one `assessments` row (type "Log Analysis", `target_label` = file name), one `log_imports` row (`entry_count` = lines read) and up to
5000 `log_entries` rows. `sanitized_excerpt` is stored as `[line N] <text>` (at most 300 characters of text, secrets masked) so the line number
survives without a new column. Findings use `findings`. The imported file is never stored. See [LOGS.md](LOGS.md) for what is retained.

## Reports & History

Uses `findings.status` (Open / Acknowledged / Resolved, your own note), `assessments.is_demo` (demo rows) and
`activity_logs`. Demo rows use the same tables, flagged `is_demo = 1`, and are deleted with `DELETE FROM assessments WHERE is_demo = 1`
(their findings follow through the foreign key).
