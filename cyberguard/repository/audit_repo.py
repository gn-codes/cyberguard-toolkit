"""Stores and reads Security Audit assessments (no schema change).

One assessment per audit, `audit_results` rows for the checks and `findings` for the ones to review. Only policy numbers and
yes/no answers are stored: there is no place for a password, and none is ever collected.
"""
from __future__ import annotations

from dataclasses import dataclass

from cyberguard.repository.config_repo import StoredCheck
from cyberguard.repository.database import Database
from cyberguard.repository.health_repo import StoredFinding

ASSESSMENT_TYPE = "Security Audit"
SOURCE_LOCAL, SOURCE_ENTERED = "This computer", "Entered policy"


@dataclass(frozen=True)
class StoredAudit:
    assessment_id: int
    started_at: str
    completed_at: str | None
    status: str
    source: str
    summary: str
    checks: list[StoredCheck]
    findings: list[StoredFinding]


@dataclass(frozen=True)
class AuditHistoryRow:
    assessment_id: int
    started_at: str
    status: str
    source: str
    summary: str


class AuditRepository:
    def __init__(self, db: Database):
        self._db = db

    def save_run(self, *, started_at: str, completed_at: str, status: str, source: str, summary: str, checked_at: str,
                 checks: list[tuple], findings: list[tuple]) -> int:
        """checks: (name, result, severity, evidence, recommendation). findings: (module, title, description, severity, evidence,
        recommendation, detected_at, confidence, limitations)."""
        with self._db.connect() as conn:  # one transaction: all or nothing
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)", (ASSESSMENT_TYPE, source, started_at, completed_at, status, summary)).lastrowid
            conn.executemany(
                "INSERT INTO audit_results (assessment_id, check_name, result, severity, evidence, recommendation, checked_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", [(aid, *c, checked_at) for c in checks])
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)", [(aid, *f) for f in findings])
            return int(aid)

    def latest(self) -> StoredAudit | None:
        with self._db.connect() as conn:
            a = conn.execute("SELECT id, started_at, completed_at, status, COALESCE(target_label,'') AS source, COALESCE(summary,'') AS summary "
                             "FROM assessments WHERE assessment_type = ? ORDER BY started_at DESC, id DESC LIMIT 1", (ASSESSMENT_TYPE,)).fetchone()
            if a is None:
                return None
            checks = [StoredCheck(r["check_name"], r["result"], r["severity"], r["evidence"], r["rec"]) for r in conn.execute(
                "SELECT check_name, result, severity, COALESCE(evidence,'') AS evidence, COALESCE(recommendation,'') AS rec "
                "FROM audit_results WHERE assessment_id = ? ORDER BY id", (a["id"],))]
            finds = [StoredFinding(r["severity"], r["title"], r["evidence"] or "", r["recommendation"] or "", r["confidence"], r["limitations"] or "")
                     for r in conn.execute(
                         "SELECT severity, title, evidence, recommendation, confidence, limitations FROM findings WHERE assessment_id = ? "
                         "ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, id",
                         (a["id"],))]
        return StoredAudit(a["id"], a["started_at"], a["completed_at"], a["status"], a["source"], a["summary"], checks, finds)

    def history(self, limit: int = 10) -> list[AuditHistoryRow]:
        with self._db.connect() as conn:
            rows = conn.execute("SELECT id, started_at, status, COALESCE(target_label,'') AS source, COALESCE(summary,'') AS summary FROM assessments "
                                "WHERE assessment_type = ? ORDER BY started_at DESC, id DESC LIMIT ?", (ASSESSMENT_TYPE, int(limit))).fetchall()
        return [AuditHistoryRow(r["id"], r["started_at"], r["status"], r["source"], r["summary"]) for r in rows]
