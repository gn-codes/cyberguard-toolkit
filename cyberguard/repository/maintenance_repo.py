"""Deleting the user's own stored assessment data (never anything outside CyberGuard's database)."""
from __future__ import annotations

from cyberguard.repository.database import Database


class MaintenanceRepository:
    def __init__(self, db: Database):
        self._db = db

    def count_assessments(self) -> int:
        with self._db.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0])

    def clear_assessments(self) -> int:
        """Delete every assessment; findings, snapshots, process/network/log/audit rows go with them (ON DELETE CASCADE).
        The activity log and the settings are kept. One transaction: all or nothing. Returns how many assessments were removed."""
        with self._db.connect() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0])
            conn.execute("DELETE FROM assessments")
            return count
