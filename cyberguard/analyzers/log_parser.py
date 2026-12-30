"""Turns log text into entries: time, level, source, event code and the line's text. Pure functions, no file access.

Understood (best effort, nothing is invented): ISO-style and YYYY/MM/DD times, Apache/nginx "common log" lines, syslog-style
`name[pid]:` sources, `Event ID: nnnn` codes, and CSV files with recognisable column names (for example an Event Viewer export).
A line with no readable time keeps `event_time = None`: its time is never guessed (syslog lines without a year are one example).
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator

MAX_LINE_CHARS = 4000  # longer lines are cut before analysis (also protects the pattern matching)
LEVELS = ("Critical", "Error", "Warning", "Info", "Debug", "Unknown")
_LEVEL_WORDS = {
    "critical": "Critical", "fatal": "Critical", "severe": "Critical", "emerg": "Critical", "alert": "Critical", "crit": "Critical",
    "error": "Error", "err": "Error", "failure": "Error",
    "warning": "Warning", "warn": "Warning",
    "info": "Info", "information": "Info", "informational": "Info", "notice": "Info", "success": "Info",
    "debug": "Debug", "trace": "Debug", "verbose": "Debug",
}


@dataclass(slots=True)
class Entry:
    line_no: int
    event_time: str | None
    level: str
    source: str
    event_code: str
    text: str


# -- times ----------------------------------------------------------------------------------------------------------------
_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d{1,6})?[ ]?(Z|[+-]\d{2}:?\d{2})?")
_SLASH = re.compile(r"(\d{4})/(\d{2})/(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
_CLF_TIME = re.compile(r"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def _tz(text: str | None):
    if not text:
        return None
    if text == "Z":
        return timezone.utc
    sign = 1 if text[0] == "+" else -1
    digits = text[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))


def _format(year, month, day, hour, minute, second, tz) -> str | None:
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=tz)
    except ValueError:
        return None
    if tz is not None:
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # one clock when the log says which
    return moment.strftime("%Y-%m-%dT%H:%M:%S")  # as written; the time zone of the log is unknown


def parse_time(text: str) -> str | None:
    head = text[:200]
    m = _CLF_TIME.search(head)
    if m:
        month = _MONTHS.get(m.group(2).lower())
        if month:
            return _format(int(m.group(3)), month, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)), _tz(m.group(7)))
    m = _ISO.search(head)
    if m:
        try:
            tz = _tz(m.group(7))
        except ValueError:
            tz = None
        return _format(*(int(m.group(i)) for i in range(1, 7)), tz)
    m = _SLASH.search(head)
    if m:
        return _format(*(int(m.group(i)) for i in range(1, 7)), None)
    return None


def to_naive_utc(event_time: str | None) -> datetime | None:
    """For comparing times inside one file: 'Z' times are UTC, the others are taken as written."""
    if not event_time:
        return None
    try:
        return datetime.fromisoformat(event_time.rstrip("Z"))
    except ValueError:
        return None


# -- plain lines ----------------------------------------------------------------------------------------------------------
_LEVEL = re.compile(r"\b(CRITICAL|FATAL|SEVERE|EMERG|ALERT|ERROR|ERR|WARNING|WARN|NOTICE|INFORMATION|INFO|DEBUG|TRACE|VERBOSE)\b", re.I)
_EVENT_ID = re.compile(r"(?i)\bevent[ _-]?id\b\W{0,3}(\d{1,5})")
_SYSLOG_PID_SOURCE = re.compile(r"\s([A-Za-z][\w./-]{1,30})\[\d+\]:\s")
_SYSLOG_SOURCE = re.compile(r"\s([A-Za-z][\w./-]{1,30}):\s")
_BRACKET_SOURCE = re.compile(r"\[([A-Za-z][\w. -]{1,30})\]")
_CLF_LINE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]{1,40}\] "([A-Z]{3,10}) [^"]{0,600}?" (\d{3}) ')


def normalize_level(value: str) -> str:
    key = (value or "").strip().lower()
    if key in _LEVEL_WORDS:
        return _LEVEL_WORDS[key]
    if key.startswith("audit failure"):
        return "Warning"
    if key.startswith("audit success"):
        return "Info"
    return "Unknown"


def parse_plain(line: str, line_no: int) -> Entry:
    clf = _CLF_LINE.match(line)
    if clf:
        status = clf.group(3)
        level = "Error" if status.startswith("5") else "Warning" if status.startswith("4") else "Info"
        return Entry(line_no, parse_time(line), level, "web-access", status, line)
    level_match = _LEVEL.search(line[:160])
    level = normalize_level(level_match.group(1)) if level_match else "Unknown"
    code_match = _EVENT_ID.search(line)
    code = code_match.group(1) if code_match else ""
    source = ""
    head = line[:200]
    pid = _SYSLOG_PID_SOURCE.search(head)  # "sshd[811]:" is the most reliable form
    if pid and pid.group(1).lower() not in _LEVEL_WORDS:
        source = pid.group(1)
    else:
        for b in _BRACKET_SOURCE.finditer(head):
            if b.group(1).lower() not in _LEVEL_WORDS:
                source = b.group(1)
                break
        else:
            plain = _SYSLOG_SOURCE.search(head)
            if plain and plain.group(1).lower() not in _LEVEL_WORDS and plain.group(1).lower() not in ("id", "event", "error", "warning"):
                source = plain.group(1)
    return Entry(line_no, parse_time(line), level, source, code, line)


# -- CSV --------------------------------------------------------------------------------------------------------------------
_CSV_COLUMNS = {
    "time": {"time", "timestamp", "date", "datetime", "date and time", "time created", "timecreated", "created"},
    "level": {"level", "severity", "levelname", "loglevel", "type", "levels"},
    "source": {"source", "provider", "providername", "channel", "component", "logger", "service", "application"},
    "code": {"eventid", "event id", "event_id", "id", "code"},
}


def _csv_mapping(header: list[str]) -> dict[str, int] | None:
    names = [h.strip().lower() for h in header]
    mapping: dict[str, int] = {}
    for kind, words in _CSV_COLUMNS.items():
        for i, n in enumerate(names):
            if n in words and kind not in mapping:
                mapping[kind] = i
    return mapping if len(mapping) >= 2 else None  # at least two recognised columns, otherwise it is just text


def _csv_entries(lines: list[str], notes: list[str]) -> Iterator[Entry]:
    csv.field_size_limit(MAX_LINE_CHARS * 4)
    source = iter(line + "\n" for line in lines)  # the line breaks are put back so a quoted field can span lines
    reader = csv.reader(source)
    try:
        header = next(reader)
    except (StopIteration, csv.Error):
        header = []
    mapping = _csv_mapping(header) if header else None
    if mapping is None:
        notes.append("The CSV file has no recognisable column names (such as time, level, source, event id), so each row was read as text.")
        yield from _plain_entries(lines, 1, notes)
        return
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            def cell(kind: str) -> str:
                i = mapping.get(kind)
                return row[i].strip() if i is not None and i < len(row) else ""
            text = " ".join(c.strip() for c in row if c.strip())[:MAX_LINE_CHARS]
            event_time = parse_time(cell("time")) if cell("time") else None
            code = re.sub(r"\D", "", cell("code"))[:6]
            yield Entry(reader.line_num, event_time, normalize_level(cell("level")), cell("source")[:60], code, text)
    except csv.Error:
        notes.append(f"The CSV file is damaged after line {reader.line_num}; the remaining lines were read as plain text.")
        rest = [line.rstrip("\n") for line in source]
        yield from _plain_entries(rest, reader.line_num + 1, notes)


def _plain_entries(lines, first_no: int, notes: list[str]) -> Iterator[Entry]:
    cut = 0
    for offset, raw in enumerate(lines):
        if not raw.strip():
            continue
        if len(raw) > MAX_LINE_CHARS:
            raw, cut = raw[:MAX_LINE_CHARS], cut + 1
        yield parse_plain(raw, first_no + offset)
    if cut:
        notes.append(f"{cut} very long line(s) were cut to {MAX_LINE_CHARS} characters before analysis.")


_SPLIT = re.compile(r"\r\n|\n|\r")


def iter_entries(text: str, extension: str, notes: list[str]) -> Iterator[Entry]:
    """Yield one entry per non-empty line (or CSV row). `notes` collects honest remarks about what could not be understood."""
    lines = _SPLIT.split(text)
    if extension == ".csv":
        yield from _csv_entries(lines, notes)
    else:
        yield from _plain_entries(lines, 1, notes)
