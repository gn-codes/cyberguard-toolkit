"""Read-only queries that feed the dashboard."""
from __future__ import annotations

from dataclasses import dataclass

from cyberguard.core.models import SEVERITY_ORDER
from cyberguard.repository.database import Database
from cyberguard.repository.scope import CURRENT_PARAMS, CURRENT_SQL


@dataclass(frozen=True)
class LatestAssessment:
    id: int
    assessment_type: str
    target_label: str
    started_at: str
    completed_at: str | None
    status: str
    summary: str
    is_demo: bool


class SummaryRepository:
    def __init__(self, db: Database):
        self._db = db

    def latest_assessment(self) -> LatestAssessment | None:
        with self._db.connect() as conn:
            r = conn.execute(
                "SELECT id, assessment_type, COALESCE(target_label, '') AS target_label, started_at, completed_at, status, "
                "COALESCE(summary, '') AS summary, is_demo FROM assessments ORDER BY started_at DESC, id DESC LIMIT 1"
            ).fetchone()
        if r is None:
            return None
        return LatestAssessment(r["id"], r["assessment_type"], r["target_label"], r["started_at"], r["completed_at"],
                                r["status"], r["summary"], bool(r["is_demo"]))

    def open_findings_by_severity(self) -> dict[str, int]:
        """Findings that are not resolved, counted per severity (every severity is present, possibly 0).

        Only **current** findings are counted (see repository/scope.py): the latest assessment of each kind, never demo data and never a
        what-if policy that was only entered in the Security Audit.
        """
        counts = {s.value: 0 for s in SEVERITY_ORDER}
        with self._db.connect() as conn:
            for r in conn.execute(
                "SELECT f.severity AS severity, COUNT(*) AS n FROM findings f JOIN assessments a ON a.id = f.assessment_id "
                f"WHERE f.status != 'Resolved' AND {CURRENT_SQL} GROUP BY f.severity", CURRENT_PARAMS):
                counts[r["severity"]] = int(r["n"])
        return counts

    def latest_health(self) -> dict | None:
        """Most recent System Health snapshot, or None."""
        with self._db.connect() as conn:
            r = conn.execute(
                "SELECT s.captured_at, s.cpu_percent, s.memory_total, s.memory_used, s.health_status FROM system_snapshots s "
                "JOIN assessments a ON a.id = s.assessment_id ORDER BY s.captured_at DESC, s.id DESC LIMIT 1"
            ).fetchone()
        if r is None:
            return None
        mem = round(100.0 * r["memory_used"] / r["memory_total"], 1) if r["memory_total"] and r["memory_used"] is not None else None
        return {"captured_at": r["captured_at"], "cpu_percent": r["cpu_percent"], "memory_percent": mem, "status": r["health_status"]}
