from datetime import datetime, timedelta

from cyberguard.analyzers import log_analysis as la
from cyberguard.analyzers.log_parser import Entry
from cyberguard.core.models import Confidence, Severity


def e(n, text, level="Info", t=None, code=""):
    return Entry(n, t, level, "", code, text)


def stamp(base, minutes=0, seconds=0):
    return (base + timedelta(minutes=minutes, seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")


BASE = datetime(2026, 3, 10, 9, 0, 0)


def run(entries):
    a = la.LogAnalyzer()
    for x in entries:
        a.feed(x)
    return a.result([])


def fails(count, key="203.0.113.9", step=20, start=1, minutes_apart=0):
    return [e(start + i, f"Failed password for admin from {key} port 22", t=stamp(BASE, minutes_apart * i, step * i)) for i in range(count)]


def titles(ev):
    return [f.title for f in ev.findings]


def test_four_failures_are_not_a_finding_five_in_ten_minutes_are():
    assert run(fails(4)).findings == []
    ev = run(fails(5))
    f = ev.findings[0]
    assert f.severity == Severity.MEDIUM and f.confidence == Confidence.MEDIUM and "203.0.113.9" in f.title and "within 10 minutes" in f.evidence
    assert f.title.startswith("Potential") and "cannot tell a forgotten password" in f.limitations


def test_twenty_failures_are_high():
    assert run(fails(20)).findings[0].severity == Severity.HIGH


def test_failures_spread_over_hours_are_not_a_burst():
    assert run(fails(8, minutes_apart=90, step=0)).findings == []


def test_without_readable_times_the_total_counts_with_low_confidence():
    ev = run([e(i, "Failed password for admin from 203.0.113.9") for i in range(1, 7)])
    assert ev.findings[0].confidence == Confidence.LOW and "readable times" in ev.findings[0].evidence


def test_each_source_is_counted_separately():
    ev = run(fails(5, "203.0.113.1") + fails(3, "203.0.113.2", start=100))
    assert len([t for t in titles(ev) if "repeated failed sign-ins" in t]) == 1


def test_success_after_repeated_failures_is_a_separate_low_confidence_finding():
    entries = fails(6) + [e(50, "Accepted password for admin from 203.0.113.9 port 22", t=stamp(BASE, 10))]
    ev = run(entries)
    s = [f for f in ev.findings if "successful sign-in after" in f.title]
    assert len(s) == 1 and s[0].confidence == Confidence.LOW and "line 50" in s[0].evidence
    assert not [f for f in run(fails(6)).findings if "successful" in f.title]
    early = [e(1, "Accepted password for admin from 203.0.113.9")] + fails(6, start=2)
    assert not [f for f in run(early).findings if "successful" in f.title]


def test_only_the_busiest_five_sources_are_listed_and_the_rest_counted():
    entries = []
    for k in range(8):
        entries += fails(5 + k, f"203.0.113.{k + 1}", start=1000 * (k + 1))
    ev = run(entries)
    assert len([t for t in titles(ev) if "repeated failed sign-ins from" in t]) == 5
    assert any(t.startswith("3 more source(s)") for t in titles(ev))
    assert "203.0.113.8" in titles(ev)[0] or "203.0.113.8" in " ".join(titles(ev))


def test_error_burst_threshold():
    burst = lambda n: [e(i, f"timeout {i}", "Error", stamp(BASE, 0, i % 60)) for i in range(n)]  # noqa: E731
    assert not [f for f in run(burst(49)).findings if "burst" in f.title]
    f = [f for f in run(burst(50)).findings if "burst" in f.title]
    assert len(f) == 1 and f[0].severity == Severity.LOW and "50 error lines" in f[0].evidence


def test_rule_findings_count_lines_and_show_the_first_lines():
    ev = run([e(i, "The audit log was cleared.") for i in range(1, 8)])
    f = ev.findings[0]
    assert "(7 lines)" in f.title and f.severity == Severity.HIGH and "lines 1, 2, 3, 4, 5" in f.evidence and "first lines shown" in f.evidence
    assert ev.rule_counts == {"cleared_log": 7} and ev.flagged_lines == 7


def test_single_failed_signins_are_counted_but_not_a_finding():
    ev = run([e(1, "Failed password for admin from 203.0.113.9")])
    assert ev.findings == [] and ev.rule_counts == {"failed_login": 1}


def test_findings_are_most_severe_first():
    ev = run([e(1, "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A"), e(2, "mimikatz sekurlsa"), e(3, "new user account created")])
    sev = [f.severity.rank for f in ev.findings]
    assert sev == sorted(sev, reverse=True) and ev.findings[0].severity == Severity.HIGH


def test_numbers_and_time_range():
    ev = run([e(1, "a", "Info", "2026-03-10T10:00:00"), e(2, "b", "Error", "2026-03-10T09:00:00"), e(3, "c", "Warning", None)])
    assert ev.total_lines == 3 and ev.level_counts == {"Error": 1, "Warning": 1, "Info": 1}
    assert (ev.first_time, ev.last_time) == ("2026-03-10T09:00:00", "2026-03-10T10:00:00")


def test_stored_entries_are_a_bounded_selection_in_line_order():
    entries = [e(i, f"plain line {i}") for i in range(1, 6001)]
    entries += [e(10000 + i, "The audit log was cleared.") for i in range(3000)]
    entries += [e(20000 + i, f"timeout {i}", "Error") for i in range(1500)]
    ev = run(entries)
    stored = ev.entries
    assert len(stored) == la.MAX_STORED == 5000
    assert [x.line_no for x in stored] == sorted(x.line_no for x in stored)
    assert sum(1 for x in stored if x.text.startswith("The audit")) == la.MAX_FLAGGED
    assert sum(1 for x in stored if x.text.startswith("timeout")) == la.MAX_NOTABLE
    assert sum(1 for x in stored if x.text.startswith("plain")) == la.MAX_PLAIN
    assert min(x.line_no for x in stored if x.text.startswith("plain")) == 1  # the FIRST plain lines
    assert any("flagged lines are stored" in n for n in ev.notes) and ev.flagged_lines == 3000 and ev.total_lines == 10500


def test_small_files_are_kept_completely():
    ev = run([e(i, f"line {i}") for i in range(1, 51)])
    assert len(ev.entries) == 50 and ev.notes == []


def test_first_match_evidence_masks_secrets_even_when_cut_long():
    long_line = "2026-03-10 12:07:00 WARN cfg " + "x" * 120 + " password=DemoOnly-NotARealSecret-123 trailing"
    ev = run([e(1, "loaded settings password=DemoOnly-NotARealSecret-123"), e(2, long_line)])
    shown = " ".join(f.evidence for f in ev.findings)
    assert "DemoOnly" not in shown and "NotARealSecret" not in shown
    assert "[REDACTED]" in shown
