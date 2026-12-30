"""Reads findings, assessments and the activity log for Reports & History, and changes only the *status note* of a finding.

Everything here is a parameterized query on CyberGuard's own database. The only write besides the demo data is
`set_status`, which records the owner's own tracking note (Open / Acknowledged / Resolved); it never touches Windows.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cyberguard.core.models import SEVERITY_ORDER
from cyberguard.repository.activity_repo import ActivityEntry
from cyberguard.repository.database import Database
from cyberguard.repository.network_repo import TYPE_ASSESSMENT as NETWORK_CHECK, TYPE_SCAN as NETWORK_SCAN
from cyberguard.repository.scope import CURRENT_PARAMS, CURRENT_SQL, WHAT_IF_TARGET

STATUSES = ("Open", "Acknowledged", "Resolved")
SCOPE_CURRENT, SCOPE_ALL = "current", "all"
SEVERITY_RANK_SQL = "CASE f.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END"

# The five modules whose assessments the risk summary looks for: (module label, assessment types that count as "has been run")
COVERAGE = (
    ("System Health", ("System Health",)),
    ("Network Security", (NETWORK_CHECK, NETWORK_SCAN)),
    ("Security Configuration", ("Security Configuration",)),
    ("Log Analyzer", ("Log Analysis",)),
    ("Security Audit", ("Security Audit",)),
)


@dataclass(frozen=True)
class FindingFilter:
    scope: str = SCOPE_CURRENT
    severity: str | None = None
    module: str | None = None
    status: str | None = None


@dataclass(frozen=True)
class FindingRow:
    id: int
    assessment_id: int
    module: str
    severity: str
    title: str
    status: str
    detected_at: str
    confidence: str
    evidence: str
    recommendation: str
    limitations: str
    source: str  # target of the assessment ("This computer", a log file name, "Entered policy", ...)
    kind: str  # assessment type
    is_demo: bool
    is_current: bool


@dataclass(frozen=True)
class AssessmentRow:
    id: int
    kind: str
    source: str
    started_at: str
    completed_at: str | None
    status: str
    summary: str
    finding_count: int
    is_demo: bool


@dataclass
class RiskSummary:
    by_severity: dict[str, int] = field(default_factory=dict)  # current, not resolved
    by_module: dict[str, int] = field(default_factory=dict)
    highest: str | None = None
    open_total: int = 0
    acknowledged: int = 0
    partial_assessments: int = 0
    not_run: list[str] = field(default_factory=list)
    demo_present: bool = False
    stored_assessments: int = 0


class ReportRepository:
    def __init__(self, db: Database):
        self._db = db

    # -- findings --------------------------------------------------------------------------------------------------
    def _finding_where(self, flt: FindingFilter) -> tuple[str, list]:
        where, params = ["1 = 1"], []
        if flt.scope == SCOPE_CURRENT:
            where.append(CURRENT_SQL)
            params += list(CURRENT_PARAMS)
        if flt.severity:
            where.append("f.severity = ?")
            params.append(flt.severity)
        if flt.module:
            where.append("f.module = ?")
            params.append(flt.module)
        if flt.status:
            where.append("f.status = ?")
            params.append(flt.status)
        return " AND ".join(where), params

    def count_findings(self, flt: FindingFilter) -> int:
        where, params = self._finding_where(flt)
        with self._db.connect() as conn:
            return int(conn.execute(
                f"SELECT COUNT(*) FROM findings f JOIN assessments a ON a.id = f.assessment_id WHERE {where}", params).fetchone()[0])

    def findings(self, flt: FindingFilter, limit: int = 100, offset: int = 0) -> list[FindingRow]:
        where, params = self._finding_where(flt)
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT f.id, f.assessment_id, f.module, f.severity, f.title, f.status, f.detected_at, f.confidence, "
                "COALESCE(f.evidence,'') AS evidence, COALESCE(f.recommendation,'') AS recommendation, COALESCE(f.limitations,'') AS limitations, "
                "COALESCE(a.target_label,'') AS source, a.assessment_type AS kind, a.is_demo AS is_demo, "
                f"CASE WHEN {CURRENT_SQL} THEN 1 ELSE 0 END AS is_current "
                f"FROM findings f JOIN assessments a ON a.id = f.assessment_id WHERE {where} "
                f"ORDER BY {SEVERITY_RANK_SQL} DESC, f.detected_at DESC, f.id DESC LIMIT ? OFFSET ?",
                [*CURRENT_PARAMS, *params, int(limit), int(offset)]).fetchall()
        return [FindingRow(r["id"], r["assessment_id"], r["module"], r["severity"], r["title"], r["status"], r["detected_at"], r["confidence"],
                           r["evidence"], r["recommendation"], r["limitations"], r["source"], r["kind"], bool(r["is_demo"]), bool(r["is_current"]))
                for r in rows]

    def modules_with_findings(self) -> list[str]:
        with self._db.connect() as conn:
            return [r[0] for r in conn.execute("SELECT DISTINCT module FROM findings ORDER BY module")]

    def set_status(self, finding_id: int, status: str) -> bool:
        """Record the owner's own tracking note on a finding. Returns False when there is no such finding."""
        if status not in STATUSES:
            raise ValueError("unknown finding status")
        with self._db.connect() as conn:
            return conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, int(finding_id))).rowcount > 0

    # -- assessments -----------------------------------------------------------------------------------------------
    def count_assessments(self) -> int:
        with self._db.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0])

    def assessments(self, limit: int = 100, offset: int = 0) -> list[AssessmentRow]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT a.id, a.assessment_type AS kind, COALESCE(a.target_label,'') AS source, a.started_at, a.completed_at, a.status, "
                "COALESCE(a.summary,'') AS summary, a.is_demo, (SELECT COUNT(*) FROM findings f WHERE f.assessment_id = a.id) AS n "
                "FROM assessments a ORDER BY a.started_at DESC, a.id DESC LIMIT ? OFFSET ?", (int(limit), int(offset))).fetchall()
        return [AssessmentRow(r["id"], r["kind"], r["source"], r["started_at"], r["completed_at"], r["status"], r["summary"], int(r["n"]),
                              bool(r["is_demo"])) for r in rows]

    # -- activity log ----------------------------------------------------------------------------------------------
    def count_activity(self, module: str | None = None) -> int:
        with self._db.connect() as conn:
            if module:
                return int(conn.execute("SELECT COUNT(*) FROM activity_logs WHERE module = ?", (module,)).fetchone()[0])
            return int(conn.execute("SELECT COUNT(*) FROM activity_logs").fetchone()[0])

    def activity(self, limit: int = 200, offset: int = 0, module: str | None = None) -> list[ActivityEntry]:
        sql = "SELECT id, timestamp, module, action, outcome, COALESCE(details_sanitized,'') AS details FROM activity_logs"
        params: list = []
        if module:
            sql += " WHERE module = ?"
            params.append(module)
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        with self._db.connect() as conn:
            rows = conn.execute(sql, [*params, int(limit), int(offset)]).fetchall()
        return [ActivityEntry(r["id"], r["timestamp"], r["module"], r["action"], r["outcome"], r["details"]) for r in rows]

    def activity_modules(self) -> list[str]:
        with self._db.connect() as conn:
            return [r[0] for r in conn.execute("SELECT DISTINCT module FROM activity_logs ORDER BY module")]

    # -- risk summary ----------------------------------------------------------------------------------------------
    def risk_summary(self) -> RiskSummary:
        summary = RiskSummary(by_severity={s.value: 0 for s in SEVERITY_ORDER})
        with self._db.connect() as conn:
            base = "FROM findings f JOIN assessments a ON a.id = f.assessment_id WHERE f.status != 'Resolved' AND " + CURRENT_SQL
            for r in conn.execute(f"SELECT f.severity AS k, COUNT(*) AS n {base} GROUP BY f.severity", CURRENT_PARAMS):
                summary.by_severity[r["k"]] = int(r["n"])
            for r in conn.execute(f"SELECT f.module AS k, COUNT(*) AS n {base} GROUP BY f.module ORDER BY n DESC, f.module", CURRENT_PARAMS):
                summary.by_module[r["k"]] = int(r["n"])
            summary.acknowledged = int(conn.execute(
                "SELECT COUNT(*) FROM findings f JOIN assessments a ON a.id = f.assessment_id WHERE f.status = 'Acknowledged' AND " + CURRENT_SQL,
                CURRENT_PARAMS).fetchone()[0])
            summary.partial_assessments = int(conn.execute(
                "SELECT COUNT(*) FROM assessments a WHERE a.status = 'Partial' AND " + CURRENT_SQL, CURRENT_PARAMS).fetchone()[0])
            have = {r[0] for r in conn.execute(
                "SELECT DISTINCT a.assessment_type FROM assessments a WHERE a.is_demo = 0 AND COALESCE(a.target_label,'') != ?", (WHAT_IF_TARGET,))}
            summary.demo_present = conn.execute("SELECT 1 FROM assessments WHERE is_demo = 1 LIMIT 1").fetchone() is not None
            summary.stored_assessments = int(conn.execute("SELECT COUNT(*) FROM assessments WHERE is_demo = 0").fetchone()[0])  # real ones only
        summary.open_total = sum(summary.by_severity.values())
        for sev in reversed(SEVERITY_ORDER):
            if summary.by_severity.get(sev.value):
                summary.highest = sev.value
                break
        summary.not_run = [label for label, kinds in COVERAGE if not have.intersection(kinds)]
        return summary

    # -- synthetic demo data (always flagged is_demo = 1) ------------------------------------------------------------
    def has_demo(self) -> bool:
        with self._db.connect() as conn:
            return conn.execute("SELECT 1 FROM assessments WHERE is_demo = 1 LIMIT 1").fetchone() is not None

    def add_demo(self, records: list[dict]) -> int:
        """records: {kind, source, started_at, status, summary, findings: [(module, title, severity, status, evidence, recommendation,
        confidence, limitations)]}. One transaction. Returns how many findings were added."""
        added = 0
        with self._db.connect() as conn:
            for rec in records:
                aid = conn.execute(
                    "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1)", (rec["kind"], rec["source"], rec["started_at"], rec["started_at"], rec["status"], rec["summary"])).lastrowid
                for module, title, severity, status, evidence, recommendation, confidence, limitations in rec["findings"]:
                    conn.execute(
                        "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, detected_at, "
                        "confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (aid, module, title, evidence, severity, evidence, recommendation, status, rec["started_at"], confidence, limitations))
                    added += 1
        return added

    def remove_demo(self) -> int:
        """Delete only the rows flagged as demo (their findings go with them). Returns how many assessments were removed."""
        with self._db.connect() as conn:
            return conn.execute("DELETE FROM assessments WHERE is_demo = 1").rowcount
