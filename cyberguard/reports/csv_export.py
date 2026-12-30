"""CSV exports. UTF-8 with a byte-order mark so Excel shows accents correctly; every cell goes through `csv_safe`."""
from __future__ import annotations

import csv
import io
from typing import Iterable

from cyberguard.reports.safe_output import csv_safe
from cyberguard.repository.activity_repo import ActivityEntry
from cyberguard.repository.report_repo import AssessmentRow, FindingRow

FINDING_HEADERS = ["Severity", "Module", "Finding", "Status", "Confidence", "Detected (UTC)", "Assessment", "Source", "Current", "Demo",
                   "Evidence", "Recommendation", "Limitations"]
ASSESSMENT_HEADERS = ["Started (UTC)", "Completed (UTC)", "Kind", "Source", "Status", "Findings", "Demo", "Summary"]
ACTIVITY_HEADERS = ["Time (UTC)", "Module", "Action", "Outcome", "Details"]


def _build(headers: list[str], rows: Iterable[list[object]]) -> bytes:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(headers)  # fixed header text, not user data
    for row in rows:
        writer.writerow([csv_safe(v) for v in row])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def findings_csv(rows: Iterable[FindingRow]) -> bytes:
    return _build(FINDING_HEADERS, ([r.severity, r.module, r.title, r.status, r.confidence, r.detected_at, r.kind, r.source,
                                     "Yes" if r.is_current else "No", "Yes" if r.is_demo else "No", r.evidence, r.recommendation, r.limitations]
                                    for r in rows))


def assessments_csv(rows: Iterable[AssessmentRow]) -> bytes:
    return _build(ASSESSMENT_HEADERS, ([r.started_at, r.completed_at or "", r.kind, r.source, r.status, r.finding_count,
                                        "Yes" if r.is_demo else "No", r.summary] for r in rows))


def activity_csv(rows: Iterable[ActivityEntry]) -> bytes:
    return _build(ACTIVITY_HEADERS, ([r.timestamp, r.module, r.action, r.outcome, r.details] for r in rows))
