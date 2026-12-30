"""Runs one Log Analyzer import: validate and read -> parse and analyse -> store -> log. Read-only: the chosen file is only read,
never copied, changed or kept, and nothing is sent anywhere.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cyberguard.analyzers.health import FindingDraft
from cyberguard.analyzers.log_analysis import EXCERPT_CHARS, LogAnalyzer, LogEvaluation
from cyberguard.analyzers.log_parser import iter_entries
from cyberguard.collectors.log_reader import LoadedLog, load_log
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import AssessmentStatus, Module, Outcome
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.log_repo import LogRepository, StoredEntry, pack_excerpt
from cyberguard.services.activity_service import ActivityService


@dataclass(frozen=True)
class LogRun:
    assessment_id: int
    started_at: str
    status: str
    summary: str
    filename: str
    file_size: int
    encoding: str
    line_count: int
    evaluation: LogEvaluation
    entries: tuple[StoredEntry, ...]  # exactly what was stored (sanitized)


def _kb(size: int) -> str:
    return f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / (1024 * 1024):.1f} MB"


def build_summary(loaded: LoadedLog, ev: LogEvaluation, stored: int) -> str:
    levels = ", ".join(f"{k} {v}" for k, v in ev.level_counts.items()) or "none"
    parts = [f"{loaded.filename} ({_kb(loaded.size)}, {loaded.encoding}). {ev.total_lines} line(s) read, {stored} kept for review, "
             f"{ev.flagged_lines} flagged. Levels: {levels}."]
    if ev.first_time:
        parts.append(f"Times in the log (as written): {ev.first_time} to {ev.last_time}.")
    else:
        parts.append("No readable times were found, so there is no timeline order.")
    parts.append(f"{len(ev.findings)} finding(s).")
    parts.extend(ev.notes)
    return sanitize_text(" ".join(parts), 900)


class LogService:
    def __init__(self, repo: LogRepository, activity: ActivityService, reader: Callable[..., LoadedLog] = load_log):
        self.repo = repo
        self._activity = activity
        self._reader = reader

    def run(self, path: str, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> LogRun:
        started = utc_now_iso()
        name = sanitize_text(Path(path).name, 120)
        self._activity.log("log_analysis_started", Module.LOGS, Outcome.INFO, name)
        try:
            progress("Checking and reading the file...")
            loaded = self._reader(path, token)
            progress("Analysing...")
            parse_notes: list[str] = []
            analyzer = LogAnalyzer()
            for i, entry in enumerate(iter_entries(loaded.text, loaded.extension, parse_notes)):
                if i % 2000 == 0:
                    token.raise_if_cancelled()
                    if i:
                        progress(f"Analysed {i} lines...")
                analyzer.feed(entry)
            token.raise_if_cancelled()
            info_notes = list(loaded.notes)
            ev = analyzer.result(info_notes)
            if ev.total_lines == 0:
                raise InputError("The file has no readable lines to analyse.")
            ev.notes[:] = info_notes + parse_notes
            status = AssessmentStatus.PARTIAL.value if parse_notes else AssessmentStatus.COMPLETED.value
            stored = tuple(StoredEntry(e.line_no, e.event_time, e.level, sanitize_text(e.source, 60), sanitize_text(e.event_code, 8),
                                       sanitize_text(e.text, EXCERPT_CHARS)) for e in ev.entries)
            summary = build_summary(loaded, ev, len(stored))
            aid = self._store(started, status, summary, loaded, ev, stored)
        except JobCancelled:
            self._activity.log("log_analysis_cancelled", Module.LOGS, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except InputError as exc:
            self._activity.log("log_import_refused", Module.LOGS, Outcome.SKIPPED, f"{name}: {exc.user_message}")
            raise
        except Exception as exc:
            self._activity.log("log_analysis_failed", Module.LOGS, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("log_analysis_completed", Module.LOGS, Outcome.SUCCESS,
                           f"{name}; {ev.total_lines} lines; {len(ev.findings)} finding(s); {status}")
        return LogRun(aid, started, status, summary, loaded.filename, loaded.size, loaded.encoding, ev.total_lines, ev, stored)

    def _store(self, started: str, status: str, summary: str, loaded: LoadedLog, ev: LogEvaluation, stored: tuple[StoredEntry, ...]) -> int:
        detected = utc_now_iso()
        entries = [(e.event_time, e.source, e.level, e.event_code, pack_excerpt(e.line_no, e.text)) for e in stored]
        findings = [self._finding_row(f, detected) for f in ev.findings]
        return self.repo.save_import(started_at=started, completed_at=utc_now_iso(), status=status, summary=summary,
                                     filename=sanitize_text(loaded.filename, 200), file_size=loaded.size,
                                     parse_status="Partial" if status == AssessmentStatus.PARTIAL.value else "Parsed",
                                     line_count=ev.total_lines, entries=entries, findings=findings)

    @staticmethod
    def _finding_row(f: FindingDraft, detected_at: str) -> tuple:
        return (f.module, sanitize_text(f.title, 200), sanitize_text(f.description, 500), f.severity.value, sanitize_text(f.evidence, 500),
                sanitize_text(f.recommendation, 800), detected_at, f.confidence.value, sanitize_text(f.limitations, 500))
