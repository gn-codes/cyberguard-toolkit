import pytest

from cyberguard.collectors.password_policy_collector import PasswordPolicyCollector, PolicyValues
from cyberguard.collectors import windows_commands as wc
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from tests.fakes_audit import NET_ACCOUNTS_DEFAULT, NET_ACCOUNTS_STRONG, FakeNetRunner


@pytest.fixture
def svc(ctx):
    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner())
    return ctx.audit


def actions(ctx):
    with ctx.db.connect() as c:
        return [r["action"] for r in c.execute("SELECT action FROM activity_logs ORDER BY id")]


def test_local_run_is_stored_with_findings_and_logged(ctx, svc):
    run = svc.run_local(CancelToken())
    assert run.source == "This computer" and run.status == "Completed" and run.evaluation.count("Fail") == 2
    stored = ctx.audit_repo.latest()
    assert stored.assessment_id == run.assessment_id and stored.source == "This computer" and len(stored.checks) == 7
    assert [f.severity for f in stored.findings][0] == "High" and all(f.limitations for f in stored.findings)
    assert "audit_started" in actions(ctx) and "audit_completed" in actions(ctx)


def test_findings_are_saved_as_open_with_confidence_and_limitations(ctx, svc):
    svc.run_local(CancelToken())
    with ctx.db.connect() as c:
        rows = c.execute("SELECT module, status, confidence, limitations, detected_at FROM findings").fetchall()
        demo = c.execute("SELECT is_demo FROM assessments").fetchone()[0]
    assert rows and all(r["module"] == "Security Audit" and r["status"] == "Open" and r["confidence"] and r["limitations"] and r["detected_at"].endswith("Z") for r in rows)
    assert demo == 0


def test_strong_local_policy_has_no_findings(ctx):
    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner(NET_ACCOUNTS_STRONG))
    run = ctx.audit.run_local(CancelToken())
    assert run.evaluation.findings == [] and ctx.audit_repo.latest().findings == []


@pytest.mark.parametrize("state", [wc.UNAVAILABLE, wc.TIMEOUT, wc.DENIED])
def test_unreadable_policy_is_stored_as_partial_with_an_honest_row(ctx, state):
    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner(result=wc.CommandResult(state, None, "Windows said no.")))
    run = ctx.audit.run_local(CancelToken())
    stored = ctx.audit_repo.latest()
    assert run.status == "Partial" and len(stored.checks) == 1 and stored.checks[0].result in ("Unavailable", "Permission required")
    assert stored.findings == []


def test_cancel_saves_nothing_and_is_logged(ctx, svc):
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        svc.run_local(token)
    assert ctx.audit_repo.latest() is None and "audit_cancelled" in actions(ctx)


def test_unexpected_failure_is_logged_with_the_class_name_only(ctx):
    class Boom:
        def run(self):
            raise RuntimeError("secret detail")

    ctx.audit.collector = PasswordPolicyCollector(Boom())
    with pytest.raises(RuntimeError):
        ctx.audit.run_local(CancelToken())
    with ctx.db.connect() as c:
        detail = c.execute("SELECT details_sanitized FROM activity_logs WHERE action = 'audit_failed'").fetchone()[0]
    assert detail == "RuntimeError" and ctx.audit_repo.latest() is None


def test_entered_policy_is_assessed_and_stored(ctx, svc):
    run = svc.assess_entered(PolicyValues(min_length=6, mfa=False, lockout_threshold=0))
    stored = ctx.audit_repo.latest()
    assert run.source == "Entered policy" and stored.source == "Entered policy" and run.status == "Partial"
    assert {f.title.split(":")[0] for f in stored.findings} == {"Minimum password length", "Account lockout threshold", "Multi-factor authentication"}
    assert "audit_completed" in actions(ctx)


@pytest.mark.parametrize("values,message", [
    (PolicyValues(), "at least one value"),
    (PolicyValues(min_length=500), "Minimum password length must be between 0 and 128"),
    (PolicyValues(lockout_threshold=5000), "Account lockout threshold must be between 0 and 999"),
    (PolicyValues(max_age_days=-5), "Maximum password age must be between 0 and 999"),
])
def test_nonsense_values_are_refused_with_a_clear_message_and_nothing_is_saved(ctx, svc, values, message):
    with pytest.raises(InputError, match=message):
        svc.assess_entered(values)
    assert ctx.audit_repo.latest() is None


def test_history_lists_both_kinds_newest_first(ctx, svc):
    svc.run_local(CancelToken())
    svc.assess_entered(PolicyValues(min_length=20))
    rows = ctx.audit_repo.history(10)
    assert [r.source for r in rows] == ["Entered policy", "This computer"] and ctx.audit_repo.history(1)[0].source == "Entered policy"


def test_only_policy_numbers_reach_the_database_no_password_anywhere(ctx, svc):
    svc.run_local(CancelToken())
    svc.assess_entered(PolicyValues(min_length=12, complexity=True, mfa=True))
    with ctx.db.connect() as c:
        everything = " ".join(str(v) for t in ("assessments", "audit_results", "findings", "activity_logs") for r in c.execute(f"SELECT * FROM {t}") for v in r)
    assert "[REDACTED]" not in everything  # nothing secret-looking was even present
    assert "DefaultPassword" not in everything


def test_config_context_reads_the_latest_stored_check_without_checking_again(ctx, svc):
    assert svc.config_context().available is False
    ctx.config_repo.save_run(started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:05Z", status="Completed", summary="s",
                             checked_at="2026-01-01T00:00:05Z",
                             checks=[("Windows Firewall: Public profile", "Fail", "High", "off", "turn on"), ("UAC", "Pass", "Info", "on", ""),
                                     ("Smart App Control", "Warning", "Info", "off", "")], startup=[], findings=[])
    c = svc.config_context()
    assert c.available and c.total == 3 and c.attention == (("Windows Firewall: Public profile", "Fail"), ("Smart App Control", "Warning"))


def test_clear_history_removes_audits_but_keeps_the_activity_log(ctx, svc):
    svc.run_local(CancelToken())
    ctx.maintenance.clear_history()
    assert ctx.audit_repo.latest() is None and ctx.audit_repo.history() == [] and "audit_completed" in actions(ctx)


def test_dashboard_counts_only_the_latest_assessment_of_each_kind(ctx, svc):
    """An older run must not keep adding to today's picture."""
    svc.run_local(CancelToken())  # fake default policy: length High, lockout Medium, history Low
    assert ctx.summary.open_findings_by_severity() == {"Info": 0, "Low": 1, "Medium": 1, "High": 1, "Critical": 0}
    svc.run_local(CancelToken())  # a second run of the same kind replaces the first in the count
    assert ctx.summary.open_findings_by_severity()["High"] == 1
    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner(NET_ACCOUNTS_STRONG))
    svc.run_local(CancelToken())  # the newest run is clean, so nothing is open any more
    assert sum(ctx.summary.open_findings_by_severity().values()) == 0


def test_a_what_if_policy_is_never_counted_as_a_finding_about_this_computer(ctx, svc):
    svc.assess_entered(PolicyValues(min_length=3, lockout_threshold=0, mfa=False))
    assert ctx.audit_repo.latest().findings  # still shown on the Security Audit page
    assert sum(ctx.summary.open_findings_by_severity().values()) == 0
    svc.run_local(CancelToken())
    svc.assess_entered(PolicyValues(min_length=2))  # a later what-if does not hide this computer's own result
    assert ctx.summary.open_findings_by_severity()["High"] == 1
