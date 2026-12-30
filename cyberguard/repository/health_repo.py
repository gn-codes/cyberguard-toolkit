"""Stores and reads System Health assessments. One assessment is written in a single transaction."""
from __future__ import annotations

import json
from dataclasses import dataclass

from cyberguard.repository.database import Database


@dataclass(frozen=True)
class StoredFinding:
    severity: str
    title: str
    evidence: str
    recommendation: str
    confidence: str
    limitations: str


@dataclass(frozen=True)
class StoredProcess:
    pid: int
    name: str
    cpu_percent: float | None
    memory_bytes: int | None


@dataclass(frozen=True)
class StoredHealth:
    assessment_id: int
    started_at: str
    completed_at: str | None
    status: str
    summary: str
    captured_at: str
    cpu_percent: float | None
    memory_total: int | None
    memory_used: int | None
    volumes: list[dict]
    health_status: str
    processes: list[StoredProcess]
    findings: list[StoredFinding]


@dataclass(frozen=True)
class HealthHistoryRow:
    assessment_id: int
    captured_at: str
    health_status: str
    cpu_percent: float | None
    memory_percent: float | None


class HealthRepository:
    def __init__(self, db: Database):
        self._db = db

    def save_run(self, *, started_at: str, completed_at: str, status: str, summary: str, captured_at: str,
                 cpu_percent: float | None, memory_total: int | None, memory_used: int | None, volumes: list[dict],
                 health_status: str, processes: list[tuple], findings: list[tuple]) -> int:
        """processes: (pid, name, cpu, mem) tuples. findings: (module, title, description, severity, evidence,
        recommendation, detected_at, confidence, limitations) tuples."""
        with self._db.connect() as conn:  # commits on success, rolls everything back on error
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES ('System Health', 'This computer', ?, ?, ?, ?, 0)",
                (started_at, completed_at, status, summary),
            ).lastrowid
            conn.execute(
                "INSERT INTO system_snapshots (assessment_id, captured_at, cpu_percent, memory_total, memory_used, storage_summary, health_status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (aid, captured_at, cpu_percent, memory_total, memory_used, json.dumps(volumes, separators=(",", ":")), health_status),
            )
            conn.executemany(
                "INSERT INTO process_observations (assessment_id, captured_at, pid, process_name, cpu_percent, memory_bytes) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(aid, captured_at, p[0], p[1], p[2], p[3]) for p in processes],
            )
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)",
                [(aid, *f) for f in findings],
            )
            return int(aid)

    def latest(self) -> StoredHealth | None:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT a.id, a.started_at, a.completed_at, a.status, COALESCE(a.summary,'') AS summary, s.captured_at, s.cpu_percent, "
                "s.memory_total, s.memory_used, COALESCE(s.storage_summary,'[]') AS storage, s.health_status "
                "FROM assessments a JOIN system_snapshots s ON s.assessment_id = a.id "
                "WHERE a.assessment_type = 'System Health' ORDER BY a.started_at DESC, a.id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            aid = row["id"]
            procs = [StoredProcess(r["pid"], r["process_name"] or "", r["cpu_percent"], r["memory_bytes"]) for r in conn.execute(
                "SELECT pid, process_name, cpu_percent, memory_bytes FROM process_observations WHERE assessment_id=? "
                "ORDER BY memory_bytes DESC", (aid,))]
            finds = [StoredFinding(r["severity"], r["title"], r["evidence"] or "", r["recommendation"] or "", r["confidence"],
                                   r["limitations"] or "") for r in conn.execute(
                "SELECT severity, title, evidence, recommendation, confidence, limitations FROM findings WHERE assessment_id=? "
                "ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, id",
                (aid,))]
        try:
            volumes = json.loads(row["storage"])
        except ValueError:
            volumes = []
        return StoredHealth(aid, row["started_at"], row["completed_at"], row["status"], row["summary"], row["captured_at"],
                            row["cpu_percent"], row["memory_total"], row["memory_used"], volumes, row["health_status"], procs, finds)

    def history(self, limit: int = 10) -> list[HealthHistoryRow]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT a.id, s.captured_at, s.health_status, s.cpu_percent, s.memory_total, s.memory_used "
                "FROM assessments a JOIN system_snapshots s ON s.assessment_id = a.id "
                "WHERE a.assessment_type = 'System Health' ORDER BY a.started_at DESC, a.id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        out = []
        for r in rows:
            mem = round(100.0 * r["memory_used"] / r["memory_total"], 1) if r["memory_total"] else None
            out.append(HealthHistoryRow(r["id"], r["captured_at"], r["health_status"], r["cpu_percent"], mem))
        return out
