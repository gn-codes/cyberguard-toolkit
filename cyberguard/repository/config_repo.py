"""Stores and reads Security Configuration assessments (no schema change).

Check results and startup entries are both rows of `audit_results`; startup entries use the fixed check name
"Startup entry" and keep location, name and command in `evidence` as "location | name | command". Findings go to
`findings`. One assessment is written in a single transaction.
"""
from __future__ import annotations

from dataclasses import dataclass

from cyberguard.analyzers.security_config import STARTUP_CHECK_NAME
from cyberguard.repository.database import Database
from cyberguard.repository.health_repo import StoredFinding

ASSESSMENT_TYPE = "Security Configuration"
_SEP = " | "


def pack_startup(location: str, name: str, command: str) -> str:
    return _SEP.join(p.replace(_SEP, " / ") for p in (location, name, command))


def unpack_startup(evidence: str) -> tuple[str, str, str]:
    parts = (evidence or "").split(_SEP, 2)
    parts += [""] * (3 - len(parts))
    return parts[0], parts[1], parts[2]


@dataclass(frozen=True)
class StoredCheck:
    name: str
    result: str
    severity: str
    evidence: str
    recommendation: str


@dataclass(frozen=True)
class StoredStartup:
    location: str
    name: str
    command: str
    note: str
    severity: str


@dataclass(frozen=True)
class StoredConfig:
    assessment_id: int
    started_at: str
    completed_at: str | None
    status: str
    summary: str
    checks: list[StoredCheck]
    startup: list[StoredStartup]
    findings: list[StoredFinding]


@dataclass(frozen=True)
class ConfigHistoryRow:
    assessment_id: int
    started_at: str
    status: str
    summary: str


class ConfigRepository:
    def __init__(self, db: Database):
        self._db = db

    def save_run(self, *, started_at: str, completed_at: str, status: str, summary: str, checked_at: str,
                 checks: list[tuple], startup: list[tuple], findings: list[tuple]) -> int:
        """checks: (name, result, severity, evidence, recommendation). startup: (evidence, result, severity, note).
        findings: (module, title, description, severity, evidence, recommendation, detected_at, confidence, limitations)."""
        with self._db.connect() as conn:  # one transaction: all or nothing
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES (?, 'This computer', ?, ?, ?, ?, 0)", (ASSESSMENT_TYPE, started_at, completed_at, status, summary)).lastrowid
            conn.executemany(
                "INSERT INTO audit_results (assessment_id, check_name, result, severity, evidence, recommendation, checked_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", [(aid, *c, checked_at) for c in checks])
            conn.executemany(
                "INSERT INTO audit_results (assessment_id, check_name, result, severity, evidence, recommendation, checked_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", [(aid, STARTUP_CHECK_NAME, s[1], s[2], s[0], s[3], checked_at) for s in startup])
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)", [(aid, *f) for f in findings])
            return int(aid)

    def _latest_id(self, conn) -> int | None:
        row = conn.execute("SELECT id FROM assessments WHERE assessment_type = ? ORDER BY started_at DESC, id DESC LIMIT 1",
                           (ASSESSMENT_TYPE,)).fetchone()
        return int(row["id"]) if row else None

    def latest_startup_keys(self) -> set[tuple[str, str, str]] | None:
        """(location, name, command) of every startup entry in the latest check, or None if there is no earlier check."""
        with self._db.connect() as conn:
            aid = self._latest_id(conn)
            if aid is None:
                return None
            rows = conn.execute("SELECT evidence FROM audit_results WHERE assessment_id = ? AND check_name = ?", (aid, STARTUP_CHECK_NAME)).fetchall()
        return {unpack_startup(r["evidence"]) for r in rows}

    def latest(self) -> StoredConfig | None:
        with self._db.connect() as conn:
            aid = self._latest_id(conn)
            if aid is None:
                return None
            a = conn.execute("SELECT started_at, completed_at, status, COALESCE(summary,'') AS summary FROM assessments WHERE id = ?", (aid,)).fetchone()
            checks, startup = [], []
            for r in conn.execute("SELECT check_name, result, severity, COALESCE(evidence,'') AS evidence, COALESCE(recommendation,'') AS rec "
                                  "FROM audit_results WHERE assessment_id = ? ORDER BY id", (aid,)):
                if r["check_name"] == STARTUP_CHECK_NAME:
                    loc, name, cmd = unpack_startup(r["evidence"])
                    startup.append(StoredStartup(loc, name, cmd, r["rec"], r["severity"]))
                else:
                    checks.append(StoredCheck(r["check_name"], r["result"], r["severity"], r["evidence"], r["rec"]))
            finds = [StoredFinding(r["severity"], r["title"], r["evidence"] or "", r["recommendation"] or "", r["confidence"], r["limitations"] or "")
                     for r in conn.execute(
                         "SELECT severity, title, evidence, recommendation, confidence, limitations FROM findings WHERE assessment_id = ? "
                         "ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, id",
                         (aid,))]
        return StoredConfig(aid, a["started_at"], a["completed_at"], a["status"], a["summary"], checks, startup, finds)

    def history(self, limit: int = 10) -> list[ConfigHistoryRow]:
        with self._db.connect() as conn:
            rows = conn.execute("SELECT id, started_at, status, COALESCE(summary,'') AS summary FROM assessments WHERE assessment_type = ? "
                                "ORDER BY started_at DESC, id DESC LIMIT ?", (ASSESSMENT_TYPE, int(limit))).fetchall()
        return [ConfigHistoryRow(r["id"], r["started_at"], r["status"], r["summary"]) for r in rows]
