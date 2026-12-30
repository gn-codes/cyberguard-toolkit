"""Reports & History: lists, finding status notes, CSV / PDF exports and labelled demo data.

Read-only with respect to Windows. The only things written are CyberGuard's own database (a finding's status note, demo rows, the
activity log) and the one file the person chose in a save dialog.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cyberguard.core.errors import InputError
from cyberguard.core.models import Module, Outcome
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.reports import csv_export
from cyberguard.reports.demo_data import demo_records
from cyberguard.reports.pdf_export import MAX_FINDINGS, ReportData, build_pdf
from cyberguard.reports.safe_output import write_file
from cyberguard.repository.report_repo import (SCOPE_CURRENT, STATUSES, FindingFilter, FindingRow, ReportRepository,
                                               RiskSummary)
from cyberguard.services.activity_service import ActivityService

MAX_CSV_ROWS = 5000
EXPORTS = {  # kind -> (file extension, what the person sees in the dialog)
    "findings_csv": (".csv", "Findings (CSV)"),
    "assessments_csv": (".csv", "Assessments (CSV)"),
    "activity_csv": (".csv", "Activity log (CSV)"),
    "pdf": (".pdf", "PDF report"),
}


@dataclass(frozen=True)
class ExportResult:
    path: Path
    name: str
    items: int
    size: int
    truncated: bool


def describe_filter(flt: FindingFilter) -> str:
    scope = "Current findings (latest assessment of each kind)" if flt.scope == SCOPE_CURRENT else "All stored findings"
    parts = [scope] + [f"{label} {value}" for label, value in (("severity", flt.severity), ("module", flt.module), ("status", flt.status)) if value]
    return "; ".join(parts) + "."


class ReportService:
    def __init__(self, repo: ReportRepository, activity: ActivityService, version: str):
        self.repo = repo
        self._activity = activity
        self._version = version

    # -- lists -----------------------------------------------------------------------------------------------------
    def findings(self, flt: FindingFilter, limit: int = 100, offset: int = 0) -> tuple[list[FindingRow], int]:
        return self.repo.findings(flt, limit, offset), self.repo.count_findings(flt)

    def risk_summary(self) -> RiskSummary:
        return self.repo.risk_summary()

    def set_status(self, finding_id: int, status: str) -> None:
        """The owner's own tracking note on a finding. It changes nothing on this computer."""
        if status not in STATUSES:
            raise InputError("Choose Open, Acknowledged or Resolved.")
        if not self.repo.set_status(finding_id, status):
            raise InputError("That finding is no longer stored.")
        self._activity.log("finding_status_changed", Module.REPORTING, Outcome.SUCCESS, f"finding {int(finding_id)} marked {status}")

    # -- demo data -------------------------------------------------------------------------------------------------
    def add_demo(self) -> int:
        if self.repo.has_demo():
            raise InputError("Demo data is already present. Remove it first if you want to add it again.")
        added = self.repo.add_demo(demo_records())
        self._activity.log("demo_data_added", Module.REPORTING, Outcome.SUCCESS, f"{added} synthetic finding(s) added, flagged as demo")
        return added

    def remove_demo(self) -> int:
        removed = self.repo.remove_demo()
        self._activity.log("demo_data_removed", Module.REPORTING, Outcome.SUCCESS, f"{removed} demo assessment(s) removed")
        return removed

    # -- exports ---------------------------------------------------------------------------------------------------
    def export(self, kind: str, path: str, flt: FindingFilter | None = None) -> ExportResult:
        if kind not in EXPORTS:
            raise InputError("Unknown export type.")
        flt = flt or FindingFilter()
        extension = EXPORTS[kind][0]
        try:
            data, items, truncated = self._build(kind, flt)
            target = write_file(path, data, extension)
        except InputError as exc:
            self._activity.log("report_export_failed", Module.REPORTING, Outcome.FAILURE, sanitize_text(f"{kind}: {exc}", 200))
            raise
        except Exception as exc:
            self._activity.log("report_export_failed", Module.REPORTING, Outcome.FAILURE, f"{kind}: {type(exc).__name__}")
            raise
        # only the file name is logged, never the folder it was saved in
        self._activity.log("report_exported", Module.REPORTING, Outcome.SUCCESS, sanitize_text(f"{kind}; {target.name}; {items} item(s)", 200))
        return ExportResult(target, target.name, items, len(data), truncated)

    def _build(self, kind: str, flt: FindingFilter) -> tuple[bytes, int, bool]:
        if kind == "findings_csv":
            rows = self.repo.findings(flt, MAX_CSV_ROWS, 0)
            total = self.repo.count_findings(flt)
            return csv_export.findings_csv(rows), len(rows), total > len(rows)
        if kind == "assessments_csv":
            rows = self.repo.assessments(MAX_CSV_ROWS, 0)
            return csv_export.assessments_csv(rows), len(rows), self.repo.count_assessments() > len(rows)
        if kind == "activity_csv":
            rows = self.repo.activity(MAX_CSV_ROWS, 0)
            return csv_export.activity_csv(rows), len(rows), self.repo.count_activity() > len(rows)
        findings = self.repo.findings(flt, MAX_FINDINGS, 0)
        total = self.repo.count_findings(flt)
        notes = []
        if any(f.is_demo for f in findings) or self.repo.has_demo():
            notes.append("This report may include synthetic DEMO records. They are invented, are marked DEMO, and are not about this computer.")
        report = ReportData(utc_now_iso(), self._version, self.repo.risk_summary(), findings, total, describe_filter(flt),
                            self.repo.assessments(25, 0), self.repo.count_assessments(), self.repo.activity(50, 0), notes)
        return build_pdf(report), len(findings), total > len(findings)
