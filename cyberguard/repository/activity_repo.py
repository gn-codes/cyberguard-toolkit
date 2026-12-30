from __future__ import annotations

from dataclasses import dataclass

from cyberguard.repository.database import Database


@dataclass(frozen=True)
class ActivityEntry:
    id: int
    timestamp: str
    module: str
    action: str
    outcome: str
    details: str


class ActivityRepository:
    def __init__(self, db: Database):
        self._db = db

    def add(self, action: str, module: str, outcome: str, timestamp: str, details: str) -> int:
        with self._db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO activity_logs (action, module, outcome, timestamp, details_sanitized) VALUES (?, ?, ?, ?, ?)",
                (action, module, outcome, timestamp, details),
            )
            return int(cur.lastrowid)

    def recent(self, limit: int = 10) -> list[ActivityEntry]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, module, action, outcome, COALESCE(details_sanitized, '') AS details "
                "FROM activity_logs ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [ActivityEntry(r["id"], r["timestamp"], r["module"], r["action"], r["outcome"], r["details"]) for r in rows]

    def count(self) -> int:
        with self._db.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM activity_logs").fetchone()[0])
