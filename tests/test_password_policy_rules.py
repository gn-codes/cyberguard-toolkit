import pytest

from cyberguard.analyzers import password_policy as pp
from cyberguard.analyzers.security_config import FAIL, NOT_APPLICABLE, PASS, PERMISSION, UNAVAILABLE, WARNING
from cyberguard.collectors.password_policy_collector import PolicyReading, PolicyValues
from cyberguard.core.models import Severity

V = PolicyValues


def check(values, key, mode="entered"):
    ev = pp.evaluate_entered(values) if mode == "entered" else pp.evaluate_local(PolicyReading("ok", values, "", "t"))
    return next(c for c in ev.checks if c.name == pp.NAMES[key])


@pytest.mark.parametrize("n,result,severity", [
    (0, FAIL, Severity.HIGH), (7, FAIL, Severity.HIGH), (8, WARNING, Severity.MEDIUM), (14, WARNING, Severity.MEDIUM),
    (15, PASS, Severity.INFO), (64, PASS, Severity.INFO)])
def test_minimum_length_boundaries(n, result, severity):
    c = check(V(min_length=n), "length")
    assert (c.result, c.severity) == (result, severity)


def test_with_a_second_factor_eight_characters_are_enough_but_seven_are_not():
    assert check(V(min_length=8, mfa=True), "length").result == PASS
    assert check(V(min_length=14, mfa=True), "length").result == PASS
    assert check(V(min_length=7, mfa=True), "length").result == FAIL
    assert check(V(min_length=8, mfa=False), "length").result == WARNING


def test_zero_length_says_there_is_no_minimum():
    assert "No minimum length" in check(V(min_length=0), "length").evidence


def test_complexity_is_information_never_a_failure():
    assert check(V(complexity=True), "complexity").result == PASS
    assert check(V(complexity=False), "complexity").result == PASS and check(V(complexity=False), "complexity").severity == Severity.INFO


@pytest.mark.parametrize("days,result", [(0, PASS), (1, WARNING), (29, WARNING), (30, PASS), (42, PASS), (365, PASS), (999, PASS)])
def test_maximum_age(days, result):
    assert check(V(max_age_days=days), "max_age").result == result


def test_never_expiring_passwords_are_not_called_a_weakness():
    c = check(V(max_age_days=0), "max_age")
    assert c.result == PASS and "never expire" in c.evidence


@pytest.mark.parametrize("history,max_age,result", [(0, 42, WARNING), (4, 42, WARNING), (5, 42, PASS), (24, 42, PASS), (0, 0, NOT_APPLICABLE)])
def test_history(history, max_age, result):
    assert check(V(history_count=history, max_age_days=max_age), "history").result == result


@pytest.mark.parametrize("min_age,history,max_age,result", [
    (0, 5, 42, WARNING), (1, 5, 42, PASS), (0, 5, 0, NOT_APPLICABLE), (0, 0, 42, NOT_APPLICABLE), (0, None, 42, NOT_APPLICABLE)])
def test_minimum_age(min_age, history, max_age, result):
    assert check(V(min_age_days=min_age, history_count=history, max_age_days=max_age), "min_age").result == result


@pytest.mark.parametrize("n,result,severity", [
    (0, FAIL, Severity.MEDIUM), (1, WARNING, Severity.LOW), (2, WARNING, Severity.LOW), (3, PASS, Severity.INFO), (10, PASS, Severity.INFO),
    (11, WARNING, Severity.LOW), (100, WARNING, Severity.LOW), (101, FAIL, Severity.MEDIUM)])
def test_lockout_threshold(n, result, severity):
    c = check(V(lockout_threshold=n), "threshold")
    assert (c.result, c.severity) == (result, severity)


@pytest.mark.parametrize("threshold,minutes,result", [
    (5, 0, PASS), (5, 14, WARNING), (5, 15, PASS), (5, 30, PASS), (0, 10, NOT_APPLICABLE), (0, None, NOT_APPLICABLE), (5, None, UNAVAILABLE)])
def test_lockout_duration(threshold, minutes, result):
    assert check(V(lockout_threshold=threshold, lockout_minutes=minutes), "duration").result == result


@pytest.mark.parametrize("n,result", [(0, PASS), (20, WARNING), (63, WARNING), (64, PASS), (128, PASS)])
def test_longest_password_allowed(n, result):
    assert check(V(max_length_allowed=n), "max_length").result == result


def test_yes_no_answers():
    assert check(V(mfa=True), "mfa").result == PASS and check(V(mfa=False), "mfa").result == WARNING
    assert check(V(blocklist=True), "blocklist").result == PASS and check(V(blocklist=False), "blocklist").result == WARNING
    assert check(V(mfa=False), "mfa").severity == Severity.MEDIUM


def test_nothing_unknown_is_ever_called_good_or_bad():
    ev = pp.evaluate_entered(V())
    assert {c.result for c in ev.checks} <= {UNAVAILABLE, NOT_APPLICABLE} and ev.findings == [] and ev.partial
    assert all("Not entered" in c.evidence for c in ev.checks if c.result == UNAVAILABLE)


def test_entered_policy_covers_every_rule_in_a_fixed_order():
    assert [c.name for c in pp.evaluate_entered(V()).checks] == [pp.NAMES[k] for k in pp.ORDER]


def test_weak_policy_gives_findings_most_severe_first_with_limitations():
    ev = pp.evaluate_entered(V(min_length=6, lockout_threshold=0, max_age_days=10, mfa=False, blocklist=False))
    sev = [f.severity.rank for f in ev.findings]
    assert sev == sorted(sev, reverse=True) and ev.findings[0].severity == Severity.HIGH
    assert all(f.module == "Security Audit" and f.limitations and f.recommendation and f.evidence for f in ev.findings)
    assert {f.title.split(":")[0] for f in ev.findings} == {pp.NAMES[k] for k in ("length", "threshold", "max_age", "mfa", "blocklist")}


def test_good_policy_has_no_findings():
    ev = pp.evaluate_entered(V(min_length=16, complexity=False, max_age_days=0, min_age_days=0, history_count=0, lockout_threshold=5,
                               lockout_minutes=30, max_length_allowed=128, mfa=True, blocklist=True))
    assert ev.findings == [] and not ev.partial and ev.count(FAIL, WARNING) == 0


def test_info_only_results_never_become_findings():
    ev = pp.evaluate_entered(V(min_length=8, mfa=True, max_age_days=42))
    assert all(f.severity.rank >= Severity.LOW.rank for f in ev.findings)


# -- the policy of this computer -------------------------------------------------------------------------------------
def test_local_policy_shows_only_windows_rules_and_marks_complexity_unavailable():
    ev = pp.evaluate_local(PolicyReading("ok", V(min_length=0, min_age_days=0, max_age_days=42, history_count=0, lockout_threshold=0, lockout_minutes=10), "", "t"))
    assert [c.name for c in ev.checks] == [pp.NAMES[k] for k in pp.LOCAL_KEYS]
    comp = next(c for c in ev.checks if c.name == pp.NAMES["complexity"])
    assert comp.result == UNAVAILABLE and "secpol.msc" in comp.evidence
    assert not ev.partial  # complexity is known not to be readable; that alone does not make the run partial
    assert any("organization or a domain" in n for n in ev.notes)


def test_local_policy_with_a_value_windows_did_not_report_is_partial():
    ev = pp.evaluate_local(PolicyReading("ok", V(min_length=12, lockout_threshold=5), "", "t"))
    assert ev.partial and next(c for c in ev.checks if c.name == pp.NAMES["max_age"]).result == UNAVAILABLE


@pytest.mark.parametrize("state,expected", [("unavailable", UNAVAILABLE), ("timeout", UNAVAILABLE), ("denied", PERMISSION)])
def test_local_policy_that_cannot_be_read_is_reported_not_assumed(state, expected):
    ev = pp.evaluate_local(PolicyReading(state, V(), "Windows said no.", "t"))
    assert [c.result for c in ev.checks] == [expected] and ev.partial and ev.findings == [] and "Windows said no." in ev.checks[0].evidence


def test_local_single_factor_wording_does_not_claim_to_know_about_mfa():
    c = check(V(min_length=10), "length", mode="local")
    assert c.result == WARNING and "cannot see whether another factor" in c.evidence


def test_every_check_has_a_limitation_text():
    assert set(pp.CHECK_LIMITATIONS) == set(pp.NAMES.values())
