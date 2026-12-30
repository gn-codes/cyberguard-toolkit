"""Feeds parsed entries through the rules and builds the findings, the stored subset of entries and the numbers shown to the
user. Streaming: the whole file is never held as a list of entries; only the flagged, notable and first few lines are kept.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from cyberguard.analyzers.health import FindingDraft
from cyberguard.analyzers.log_parser import LEVELS, Entry, to_naive_utc
from cyberguard.analyzers.log_rules import RULES, RULES_BY_ID, is_login_success, line_flags, login_key
from cyberguard.core.models import Confidence, Severity
from cyberguard.core.redaction import sanitize_text

MODULE = "Log Analyzer"
MAX_FLAGGED, MAX_NOTABLE, MAX_PLAIN = 2000, 1000, 2000  # stored entries: at most 5000 in total
MAX_STORED = MAX_FLAGGED + MAX_NOTABLE + MAX_PLAIN
EXCERPT_CHARS = 300
FAIL_THRESHOLD, FAIL_HIGH, FAIL_WINDOW = 5, 20, timedelta(minutes=10)
ERROR_BURST_PER_MINUTE = 50
MAX_TRACKED_EVENTS = 20000
MAX_KEYS_REPORTED = 5
_LOGIN_LIMIT = ("Counts sign-in failures found in this file. It cannot tell a forgotten password from an attack, and it only sees what this "
                "file contains (a log may be incomplete or already filtered).")


@dataclass
class LogEvaluation:
    findings: list[FindingDraft] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)  # the stored subset, in line order
    total_lines: int = 0
    level_counts: dict[str, int] = field(default_factory=dict)
    flagged_lines: int = 0
    rule_counts: dict[str, int] = field(default_factory=dict)
    first_time: str | None = None
    last_time: str | None = None
    notes: list[str] = field(default_factory=list)


class LogAnalyzer:
    def __init__(self) -> None:
        self._levels: Counter[str] = Counter()
        self._rule_lines: dict[str, list[int]] = defaultdict(list)
        self._rule_first: dict[str, str] = {}
        self._rule_count: Counter[str] = Counter()
        self._flagged: list[Entry] = []
        self._notable: list[Entry] = []
        self._plain: list[Entry] = []
        self._fail: dict[str, list[tuple[object, int]]] = defaultdict(list)
        self._success: dict[str, list[int]] = defaultdict(list)
        self._tracked = 0
        self._errors_per_minute: Counter[str] = Counter()
        self._times: list[str] = []
        self._lines = 0
        self._flagged_lines = 0
        self._first = self._last = None

    def feed(self, e: Entry) -> None:
        self._lines += 1
        self._levels[e.level] += 1
        if e.event_time:
            if self._first is None or e.event_time < self._first:
                self._first = e.event_time
            if self._last is None or e.event_time > self._last:
                self._last = e.event_time
        flags = line_flags(e.text, e.event_code)
        for f in flags:
            self._rule_count[f] += 1
            if len(self._rule_lines[f]) < 5:
                self._rule_lines[f].append(e.line_no)
                if f not in self._rule_first:
                    self._rule_first[f] = sanitize_text(e.text, 150)
        if flags:
            self._flagged_lines += 1
        if "failed_login" in flags and self._tracked < MAX_TRACKED_EVENTS:
            self._fail[login_key(e.text)].append((to_naive_utc(e.event_time), e.line_no))
            self._tracked += 1
        elif is_login_success(e.text, e.event_code) and self._tracked < MAX_TRACKED_EVENTS:
            self._success[login_key(e.text)].append(e.line_no)
            self._tracked += 1
        if e.level in ("Error", "Critical") and e.event_time:
            self._errors_per_minute[e.event_time[:16]] += 1
        if flags:
            if len(self._flagged) < MAX_FLAGGED:
                self._flagged.append(e)
        elif e.level in ("Error", "Critical"):
            if len(self._notable) < MAX_NOTABLE:
                self._notable.append(e)
        elif len(self._plain) < MAX_PLAIN:
            self._plain.append(e)

    # -- findings ----------------------------------------------------------------------------------------------------
    def _rule_findings(self) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for rule in RULES:
            n = self._rule_count.get(rule.id, 0)
            if not n or rule.id == "failed_login":
                continue  # single failed sign-ins are only counted; patterns are judged below
            lines = ", ".join(str(x) for x in self._rule_lines[rule.id])
            more = " (first lines shown)" if n > len(self._rule_lines[rule.id]) else ""
            out.append(FindingDraft(
                MODULE, f"{rule.title} ({n} line{'s' if n != 1 else ''})", f"{n} line(s) matched the rule \"{rule.label}\".", rule.severity,
                f"{n} matching line(s); lines {lines}{more}. First match: {self._rule_first.get(rule.id, '')}", rule.advice, rule.confidence,
                rule.limitations))
        return out

    def _qualified_sources(self) -> list[tuple[str, int, str, Confidence, list]]:
        qualified = []
        for key, events in self._fail.items():
            events.sort(key=lambda ev: ev[1])
            timed = sorted(t for t, _ in events if t is not None)
            if len(timed) >= FAIL_THRESHOLD:  # the busiest 10-minute window
                best, j = 0, 0
                for i in range(len(timed)):
                    while timed[i] - timed[j] > FAIL_WINDOW:
                        j += 1
                    best = max(best, i - j + 1)
                count, window, confidence = best, "within 10 minutes", Confidence.MEDIUM
            else:
                count, window, confidence = len(events), "in the file (the lines do not all have readable times)", Confidence.LOW
            if count >= FAIL_THRESHOLD:
                qualified.append((key, count, window, confidence, events))
        qualified.sort(key=lambda q: (-q[1], q[0]))
        return qualified

    def _login_findings(self) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        qualified = self._qualified_sources()
        for key, count, window, confidence, events in qualified[:MAX_KEYS_REPORTED]:
            severity = Severity.HIGH if count >= FAIL_HIGH else Severity.MEDIUM
            first, last = events[0][1], events[-1][1]
            out.append(FindingDraft(
                MODULE, f"Potential repeated failed sign-ins from {key} ({count})", f"{count} failed sign-ins {window}.", severity,
                f"{key}: {count} failed sign-ins {window}; lines {first} to {last}.",
                "If this was not you, check that the account has a strong password and that the service is not exposed to the internet "
                "unnecessarily. CyberGuard does not block anything.", confidence, _LOGIN_LIMIT))
            fifth = events[FAIL_THRESHOLD - 1][1]
            later = [ln for ln in self._success.get(key, []) if ln > fifth]
            if later:
                out.append(FindingDraft(
                    MODULE, f"Potential successful sign-in after repeated failures: {key}", "A successful sign-in follows at least five failures.",
                    Severity.MEDIUM, f"{key}: success at line {later[0]} after failures from line {first}.",
                    "Check whether this was you. If not, change the password and review recent activity on the account.", Confidence.LOW,
                    "The file may mix several people behind one address, and the success may be a legitimate user who first mistyped."))
        others = len(qualified) - MAX_KEYS_REPORTED
        if others > 0:
            out.append(FindingDraft(MODULE, f"{others} more source(s) with repeated failed sign-ins", "Only the busiest sources are listed.",
                                    Severity.INFO, f"{others} more source(s) reached {FAIL_THRESHOLD} failures.",
                                    "Review the Entries tab filtered to flagged lines.", Confidence.MEDIUM, _LOGIN_LIMIT))
        return out

    def _burst_findings(self) -> list[FindingDraft]:
        if not self._errors_per_minute:
            return []
        minute, peak = self._errors_per_minute.most_common(1)[0]
        if peak < ERROR_BURST_PER_MINUTE:
            return []
        return [FindingDraft(
            MODULE, f"Potential burst of errors ({peak} in one minute)", "Many error lines were written in a very short time.", Severity.LOW,
            f"{peak} error lines in the minute starting {minute}.", "Look at what happened at that time on the Timeline tab.", Confidence.LOW,
            "A burst can be a harmless crash loop or a sign of unusual activity; the log alone cannot tell.")]

    def result(self, notes: list[str]) -> LogEvaluation:
        findings = self._rule_findings() + self._login_findings() + self._burst_findings()
        findings.sort(key=lambda f: -f.severity.rank)
        stored = sorted(self._flagged + self._notable + self._plain, key=lambda e: e.line_no)
        counts = {lvl: self._levels.get(lvl, 0) for lvl in LEVELS if self._levels.get(lvl, 0)}
        if self._flagged_lines > MAX_FLAGGED:
            notes.append(f"Only the first {MAX_FLAGGED} flagged lines are stored ({self._flagged_lines} were flagged).")
        return LogEvaluation(findings, stored, self._lines, counts, self._flagged_lines, dict(self._rule_count), self._first, self._last, notes)


def label_for(rule_id: str) -> str:
    rule = RULES_BY_ID.get(rule_id)
    return rule.label if rule else rule_id
