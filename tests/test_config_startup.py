"""Startup entries: what is listed, what is flagged and why, and the comparison with the previous check."""
from cyberguard.analyzers.security_config import evaluate
from cyberguard.collectors import security_config_collector as c
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import Severity
from tests.fakes_config import DENY, FAIL_READ, RUN_ALL, RUN_USER, make_collector

import pytest


def collect(lists=None, scanner=None, folders=None):
    coll, reg, _ = make_collector(lists=lists, scanner=scanner, folders=folders)
    return coll.collect(CancelToken()), reg


def rows(ev):
    return {r.name: r for r in ev.startup}


def test_registry_and_folder_entries_are_listed_with_their_location():
    sample, _ = collect({RUN_USER: [("OneDrive", r'"C:\Apps\OneDrive.exe" /background')], RUN_ALL: [("Sec", "sec.exe")]},
                        scanner=lambda p: ("ok", ["Notes.lnk"]) if p == "U" else ("missing", []))
    names = {(e.location, e.name) for e in sample.startup.entries}
    assert names == {(c.RUN_KEYS[0][0], "OneDrive"), (c.RUN_KEYS[2][0], "Sec"), (c.FOLDER_USER, "Notes.lnk")}
    assert not sample.startup.unreadable


def test_missing_key_is_not_a_problem_but_denied_or_error_is_reported():
    sample, _ = collect({RUN_USER: DENY, RUN_ALL: FAIL_READ})
    assert len(sample.startup.unreadable) == 2 and all("could not" in u or "did not allow" in u for u in sample.startup.unreadable)
    ev = evaluate(sample)
    assert ev.partial and any("could not be read" in n for n in ev.notes)
    clean, _ = collect({})
    assert clean.startup.unreadable == () and clean.startup.entries == ()


def test_folder_scan_failures_are_reported():
    sample, _ = collect(scanner=lambda p: ("denied", []) if p == "U" else ("error", []))
    assert len(sample.startup.unreadable) == 2


def test_entries_are_capped_and_the_cut_is_reported():
    many = [(f"app{i}", "x.exe") for i in range(250)]
    sample, _ = collect({RUN_USER: many})
    assert len(sample.startup.entries) == c.MAX_STARTUP_ENTRIES and sample.startup.truncated
    assert any("cut off" in n for n in evaluate(sample).notes)


def test_ordinary_entries_are_not_flagged():
    sample, _ = collect({RUN_USER: [("Teams", r'"C:\Program Files\Teams\Teams.exe" --background'), ("Edge", r"C:\Program Files\Edge\edge.exe /auto")]})
    ev = evaluate(sample)
    assert all(r.severity == Severity.INFO and r.note == "" for r in ev.startup) and ev.findings == []


def test_encoded_powershell_is_medium():
    sample, _ = collect({RUN_USER: [("Upd", "powershell.exe -NoProfile -enc SQBFAFgA")]})
    r = rows(evaluate(sample))["Upd"]
    assert r.severity == Severity.MEDIUM and "encoded" in r.note


def test_script_host_with_url_is_medium_and_without_url_is_low():
    sample, _ = collect({RUN_USER: [("a", "mshta http://example.invalid/x.hta"), ("b", r"wscript.exe C:\scripts\run.vbs")]})
    r = rows(evaluate(sample))
    assert r["a"].severity == Severity.MEDIUM and r["b"].severity == Severity.LOW


def test_temp_download_public_folders_are_low():
    sample, _ = collect({RUN_USER: [("a", r"C:\Users\x\AppData\Local\Temp\a.exe"), ("b", r"C:\Users\Public\b.exe"), ("c", r"C:\Users\x\Downloads\c.exe")]})
    assert all(r.severity == Severity.LOW for r in evaluate(sample).startup)


def test_flagged_entries_become_potential_findings_with_limitations():
    sample, _ = collect({RUN_USER: [("Upd", "powershell -e AAAA")]})
    f = evaluate(sample).findings[0]
    assert f.title.startswith("Potential unusual startup entry") and "does not open or scan" in f.limitations and f.confidence.value == "Low"
    assert "does not remove" in f.recommendation


def test_folder_entries_are_not_flagged_by_location_rules():
    sample, _ = collect(scanner=lambda p: ("ok", ["Tool.lnk"]) if p == "U" else ("missing", []))
    assert evaluate(sample).startup[0].severity == Severity.INFO


def test_runonce_gets_an_explanatory_note_but_stays_info():
    sample, _ = collect({(c.RUN_KEYS[1][1], c.RUN_KEYS[1][2]): [("once", "setup.exe")]})
    r = evaluate(sample).startup[0]
    assert "run one time" in r.note and r.severity == Severity.INFO


def test_first_check_has_no_baseline_and_claims_nothing_is_new():
    sample, _ = collect({RUN_USER: [("a", "a.exe")]})
    ev = evaluate(sample, None)
    assert not ev.baseline_known and not any(r.is_new for r in ev.startup) and ev.findings == []


def test_new_entries_since_previous_check_are_marked_and_reported_once():
    sample, _ = collect({RUN_USER: [("a", "a.exe"), ("b", "b.exe")]})
    baseline = {(c.RUN_KEYS[0][0], "a", "a.exe")}
    ev = evaluate(sample, baseline)
    r = rows(ev)
    assert ev.baseline_known and r["b"].is_new and not r["a"].is_new and "new since the previous check" in r["b"].note
    new = [f for f in ev.findings if "new since the previous check" in f.title]
    assert len(new) == 1 and new[0].severity == Severity.INFO and "1 startup entry is new" in new[0].title


def test_an_entry_whose_command_changed_counts_as_new():
    sample, _ = collect({RUN_USER: [("a", "other.exe")]})
    ev = evaluate(sample, {(c.RUN_KEYS[0][0], "a", "a.exe")})
    assert ev.startup[0].is_new


def test_at_most_twenty_unusual_entry_findings():
    sample, _ = collect({RUN_USER: [(f"t{i}", rf"C:\Users\x\Downloads\t{i}.exe") for i in range(40)]})
    unusual = [f for f in evaluate(sample).findings if f.title.startswith("Potential unusual")]
    assert len(unusual) == 20


def test_cancel_stops_collecting():
    coll, _, _ = make_collector()
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        coll.collect(token)
