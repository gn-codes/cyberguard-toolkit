"""Stores and reads Log Analyzer results (no schema change).

What is kept about an imported file (documented in docs/LOGS.md): the file NAME (not the folder), its size, when it was imported,
how many lines were read, up to 5000 selected entries as sanitized excerpts of at most 300 characters (secrets masked), and the
findings. The file itself is never copied or kept. One import is written in a single transaction.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from cyberguard.repository.database import Database
from cyberguard.repository.health_repo import StoredFinding

ASSESSMENT_TYPE = "Log Analysis"
_LINE_PREFIX = re.compile(r"^\[line (\d+)\] ")


def pack_excerpt(line_no: int, text: str) -> str:
    return f"[line {line_no}] {text}"


def unpack_excerpt(excerpt: str) -> tuple[int, str]:
    m = _LINE_PREFIX.match(excerpt or "")
    return (int(m.group(1)), excerpt[m.end():]) if m else (0, excerpt or "")


@dataclass(frozen=True)
class StoredEntry:
    line_no: int
    event_time: str | None
    level: str
    source: str
    event_code: str
    text: str  # sanitized


@dataclass(frozen=True)
class StoredLog:
    assessment_id: int
    started_at: str
    completed_at: str | None
    status: str
    summary: str
    filename: str
    file_size: int
    imported_at: str
    parse_status: str
    line_count: int
    entries: list[StoredEntry]
    findings: list[StoredFinding]


@dataclass(frozen=True)
class LogHistoryRow:
    assessment_id: int
    started_at: str
    filename: str
    file_size: int
    status: str
    line_count: int


class LogRepository:
    def __init__(self, db: Database):
        self._db = db

    def save_import(self, *, started_at: str, completed_at: str, status: str, summary: str, filename: str, file_size: int,
                    parse_status: str, line_count: int, entries: list[tuple], findings: list[tuple]) -> int:
        """entries: (event_time, source, level, event_code, sanitized_excerpt). findings: the usual 9-tuple."""
        with self._db.connect() as conn:  # one transaction: all or nothing
            aid = conn.execute(
                "INSERT INTO assessments (assessment_type, target_label, started_at, completed_at, status, summary, is_demo) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)", (ASSESSMENT_TYPE, filename, started_at, completed_at, status, summary)).lastrowid
            imp = conn.execute(
                "INSERT INTO log_imports (assessment_id, original_filename, file_size, imported_at, parse_status, entry_count) "
                "VALUES (?, ?, ?, ?, ?, ?)", (aid, filename, file_size, started_at, parse_status, line_count)).lastrowid
            conn.executemany(
                "INSERT INTO log_entries (log_import_id, event_time, source, level, event_code, sanitized_excerpt) VALUES (?, ?, ?, ?, ?, ?)",
                [(imp, *e) for e in entries])
            conn.executemany(
                "INSERT INTO findings (assessment_id, module, title, description, severity, evidence, recommendation, status, "
                "detected_at, confidence, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)", [(aid, *f) for f in findings])
            return int(aid)

    def latest(self) -> StoredLog | None:
        with self._db.connect() as conn:
            a = conn.execute(
                "SELECT a.id, a.started_at, a.completed_at, a.status, COALESCE(a.summary,'') AS summary, i.id AS imp, i.original_filename, "
                "i.file_size, i.imported_at, i.parse_status, i.entry_count FROM assessments a JOIN log_imports i ON i.assessment_id = a.id "
                "WHERE a.assessment_type = ? ORDER BY a.started_at DESC, a.id DESC LIMIT 1", (ASSESSMENT_TYPE,)).fetchone()
            if a is None:
                return None
            entries = []
            for r in conn.execute("SELECT event_time, COALESCE(source,'') AS source, COALESCE(level,'') AS level, COALESCE(event_code,'') AS code, "
                                  "COALESCE(sanitized_excerpt,'') AS ex FROM log_entries WHERE log_import_id = ? ORDER BY id", (a["imp"],)):
                line_no, text = unpack_excerpt(r["ex"])
                entries.append(StoredEntry(line_no, r["event_time"], r["level"], r["source"], r["code"], text))
            finds = [StoredFinding(r["severity"], r["title"], r["evidence"] or "", r["recommendation"] or "", r["confidence"], r["limitations"] or "")
                     for r in conn.execute(
                         "SELECT severity, title, evidence, recommendation, confidence, limitations FROM findings WHERE assessment_id = ? "
                         "ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, id",
                         (a["id"],))]
        return StoredLog(a["id"], a["started_at"], a["completed_at"], a["status"], a["summary"], a["original_filename"], a["file_size"],
                         a["imported_at"], a["parse_status"], a["entry_count"], entries, finds)

    def history(self, limit: int = 10) -> list[LogHistoryRow]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT a.id, a.started_at, i.original_filename, i.file_size, a.status, i.entry_count FROM assessments a "
                "JOIN log_imports i ON i.assessment_id = a.id WHERE a.assessment_type = ? ORDER BY a.started_at DESC, a.id DESC LIMIT ?",
                (ASSESSMENT_TYPE, int(limit))).fetchall()
        return [LogHistoryRow(r["id"], r["started_at"], r["original_filename"], r["file_size"], r["status"], r["entry_count"]) for r in rows]
