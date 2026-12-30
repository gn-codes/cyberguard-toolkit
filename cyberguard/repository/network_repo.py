"""Stores Network Assessments (connection snapshots) and Port Scans. Each is saved in a single transaction."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from cyberguard.repository.database import Database

TYPE_ASSESSMENT = "Network Assessment"
TYPE_SCAN = "Port Scan"
MAX_STORED_CONNECTIONS = 500


@dataclass(frozen=True)
class StoredFinding:
    severity: str
    title: str
    evidence: str
    recommendation: str
    confidence: str
    limitations: str


@dataclass(frozen=True)
class StoredConnection:
    protocol: str
    state: str
    local: str
    remote: str
    process: str
    note: str


@dataclass(frozen=True)
class StoredNetwork:
    assessment_id: int
    captured_at: str
    status: str
    summary: str
    connections: list[StoredConnection]
    findings: list[StoredFinding]


@dataclass(frozen=True)
class StoredPort:
    port: int
    state: str
    service: str


@dataclass(frozen=True)
class StoredScan:
    assessment_id: int
    target: str
    ports_text: str
    started_at: str
    completed_at: str | None
    summary: str
    results: list[StoredPort]
    findings: list[StoredFinding] = field(default_factory=list)


@dataclass(frozen=True)
class NetworkHistoryRow:
    assessment_id: int
    kind: str
    when: str
    description: str
    status: str


def _findings(conn, aid: int) -> list[StoredFinding]:
    return [StoredFinding(r["severity"], r["title"], r["evidence"] or "", r["recommendation"] or "", r["confidence"], r["limitations"] or "")
            for r in conn.execute(
                "SELECT severity, title, evidence, recommendation, confidence, limitations FROM findings WHERE assessment_id=? "
                "ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, id", (aid,))]


class NetworkRepository:
    def __init__(self, db: Database):
        self._db = db

    def save_assessment(self, *, started_at: str, completed_at: str, status: str, summary: str, captured_at: str,
                        connections: list[dict], findings: list[tuple]) -> int:
        """connections: dicts with proto, state, laddr, lport, raddr, rport, process, note. findings: see HealthRepository."""
        with self._db.connect() as conn:
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES (?, 'This computer', ?, ?, ?, ?, 0)", (TYPE_ASSESSMENT, started_at, completed_at, status, summary)).lastrowid
            scan_id = conn.execute(
                "INSERT INTO network_scans (assessment_id, target, selected_ports, scan_started_at, scan_completed_at, result_summary) "
                "VALUES (?, 'This computer', NULL, ?, ?, ?)", (aid, started_at, completed_at, summary)).lastrowid
            flagged_first = sorted(connections, key=lambda c: 0 if c["note"] else 1)[:MAX_STORED_CONNECTIONS]
            conn.executemany(
                "INSERT INTO network_observations (scan_id, address, port, protocol, state, process_name, observation) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(scan_id, c["raddr"] or c["laddr"], c["rport"] if c["raddr"] else c["lport"], c["proto"], c["state"], c["process"],
                  json.dumps({"l": f"{c['laddr']}:{c['lport']}", "n": c["note"]}, separators=(",", ":"))) for c in flagged_first])
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)", [(aid, *f) for f in findings])
            return int(aid)

    def save_scan(self, *, target: str, ports_text: str, started_at: str, completed_at: str, status: str, summary: str,
                  results: list[tuple], findings: list[tuple]) -> int:
        """results: (port, state, service) tuples."""
        with self._db.connect() as conn:
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)", (TYPE_SCAN, target, started_at, completed_at, status, summary)).lastrowid
            scan_id = conn.execute(
                "INSERT INTO network_scans (assessment_id, target, selected_ports, scan_started_at, scan_completed_at, result_summary) "
                "VALUES (?, ?, ?, ?, ?, ?)", (aid, target, ports_text, started_at, completed_at, summary)).lastrowid
            conn.executemany(
                "INSERT INTO network_observations (scan_id, address, port, protocol, state, process_name, observation) VALUES (?, ?, ?, 'TCP', ?, NULL, ?)",
                [(scan_id, target, r[0], r[1], r[2]) for r in results])
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)", [(aid, *f) for f in findings])
            return int(aid)

    def latest_assessment(self) -> StoredNetwork | None:
        with self._db.connect() as conn:
            a = conn.execute("SELECT id, started_at, completed_at, status, COALESCE(summary,'') AS summary FROM assessments "
                             "WHERE assessment_type=? ORDER BY started_at DESC, id DESC LIMIT 1", (TYPE_ASSESSMENT,)).fetchone()
            if a is None:
                return None
            conns = []
            for r in conn.execute(
                    "SELECT o.address, o.port, o.protocol, o.state, COALESCE(o.process_name,'') AS process_name, COALESCE(o.observation,'{}') AS obs "
                    "FROM network_observations o JOIN network_scans s ON s.id=o.scan_id WHERE s.assessment_id=? ORDER BY o.id", (a["id"],)):
                try:
                    obs = json.loads(r["obs"])
                except ValueError:
                    obs = {}
                remote = f"{r['address']}:{r['port']}"
                local = obs.get("l", "")
                conns.append(StoredConnection(r["protocol"] or "", r["state"] or "", local, remote if r["state"] not in ("Listening", "UDP") else "", r["process_name"], obs.get("n", "")))
            return StoredNetwork(a["id"], a["completed_at"] or a["started_at"], a["status"], a["summary"], conns, _findings(conn, a["id"]))

    def latest_scan(self) -> StoredScan | None:
        with self._db.connect() as conn:
            a = conn.execute("SELECT a.id, a.completed_at, COALESCE(a.summary,'') AS summary, s.id AS scan_id, s.target, "
                             "COALESCE(s.selected_ports,'') AS ports, s.scan_started_at, s.scan_completed_at "
                             "FROM assessments a JOIN network_scans s ON s.assessment_id=a.id WHERE a.assessment_type=? "
                             "ORDER BY a.started_at DESC, a.id DESC LIMIT 1", (TYPE_SCAN,)).fetchone()
            if a is None:
                return None
            results = [StoredPort(r["port"], r["state"] or "", r["observation"] or "") for r in conn.execute(
                "SELECT port, state, observation FROM network_observations WHERE scan_id=? ORDER BY port", (a["scan_id"],))]
            return StoredScan(a["id"], a["target"], a["ports"], a["scan_started_at"], a["scan_completed_at"], a["summary"], results, _findings(conn, a["id"]))

    def history(self, limit: int = 10) -> list[NetworkHistoryRow]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT id, assessment_type, COALESCE(completed_at, started_at) AS t, COALESCE(target_label,'') AS target, status, "
                "COALESCE(summary,'') AS summary FROM assessments WHERE assessment_type IN (?, ?) ORDER BY started_at DESC, id DESC LIMIT ?",
                (TYPE_ASSESSMENT, TYPE_SCAN, int(limit))).fetchall()
        return [NetworkHistoryRow(r["id"], r["assessment_type"], r["t"], r["target"] if r["assessment_type"] == TYPE_SCAN else "This computer", r["status"]) for r in rows]
