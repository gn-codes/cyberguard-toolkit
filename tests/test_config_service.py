"""Run -> store -> reload; baseline comparison between runs; cancel and failure; privacy of what is stored."""
import pytest

from cyberguard.analyzers.security_config import FAIL, WARNING
from cyberguard.collectors import security_config_collector as c
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.repository.config_repo import ConfigRepository, pack_startup, unpack_startup
from cyberguard.services.config_service import ConfigService
from tests.fakes_config import DENY, RUN_USER, good_values, make_collector


def service(ctx, **kw):
    coll, reg, cmd = make_collector(**kw)
    return ConfigService(coll, ctx.config_repo, ctx.activity), coll, reg


def test_completed_run_is_stored_and_reloaded(ctx):
    svc, *_ = service(ctx, lists={RUN_USER: [("Teams", "teams.exe")]})
    run = svc.run(CancelToken())
    assert run.status == "Completed" and run.assessment_id > 0 and "passed" in run.summary
    stored = ctx.config_repo.latest()
    assert stored.assessment_id == run.assessment_id and stored.status == "Completed"
    assert len(stored.checks) == len(run.evaluation.checks) and [s.name for s in stored.startup] == ["Teams"]
    assert stored.startup[0].location == c.RUN_KEYS[0][0] and stored.startup[0].command == "teams.exe"


def test_findings_and_checks_are_stored_and_counted_on_the_dashboard(ctx):
    values = good_values()
    values[("HKLM", c._SMB_SERVER, "SMB1")] = 1
    svc, *_ = service(ctx, values=values)
    run = svc.run(CancelToken())
    stored = ctx.config_repo.latest()
    assert any(f.title == "SMBv1 is enabled" and f.severity == "High" and f.limitations for f in stored.findings)
    assert ctx.summary.open_findings_by_severity()["High"] == 1
    assert ctx.summary.latest_assessment().assessment_type == "Security Configuration"
    assert run.evaluation.count(FAIL, WARNING) == 1


def test_unreadable_values_make_the_run_partial_and_are_stored_as_such(ctx):
    values = good_values()
    values[("HKLM", c._SMB_SERVER, "SMB1")] = DENY
    svc, *_ = service(ctx, values=values)
    run = svc.run(CancelToken())
    assert run.status == "Partial"
    smb = next(x for x in ctx.config_repo.latest().checks if x.name == "SMBv1")
    assert smb.result == "Permission required"


def test_second_run_compares_with_the_first(ctx):
    svc, coll, reg = service(ctx, lists={RUN_USER: [("a", "a.exe")]})
    first = svc.run(CancelToken())
    assert "First check" in first.summary and not first.evaluation.baseline_known
    reg.lists[RUN_USER] = [("a", "a.exe"), ("b", "b.exe")]
    second = svc.run(CancelToken())
    assert second.evaluation.baseline_known
    assert [r.name for r in second.evaluation.startup if r.is_new] == ["b"]
    assert any("new since the previous check" in f.title for f in ctx.config_repo.latest().findings)
    assert [h.status for h in ctx.config_repo.history()] == ["Completed", "Completed"]


def test_cancel_saves_nothing_and_is_logged(ctx):
    svc, *_ = service(ctx)
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        svc.run(token)
    assert ctx.config_repo.latest() is None
    assert any(e.action == "config_assessment_cancelled" for e in ctx.activity.recent(10))


def test_failure_is_logged_with_the_class_name_only(ctx):
    svc, coll, reg = service(ctx)

    def boom(*a, **k):
        raise RuntimeError("secret detail")

    coll.collect = boom
    with pytest.raises(RuntimeError):
        svc.run(CancelToken())
    entry = next(e for e in ctx.activity.recent(10) if e.action == "config_assessment_failed")
    assert "RuntimeError" in entry.details and "secret detail" not in entry.details
    assert ctx.config_repo.latest() is None


def test_activity_log_has_started_and_completed(ctx):
    service(ctx)[0].run(CancelToken())
    actions = [e.action for e in ctx.activity.recent(10)]
    assert "config_assessment_started" in actions and "config_assessment_completed" in actions


def test_secrets_in_startup_commands_are_masked_before_storage(ctx):
    svc, *_ = service(ctx, lists={RUN_USER: [("Sync", "sync.exe --token=ABCDEF123456 --password notarealpwxyz")]})
    svc.run(CancelToken())
    row = ctx.config_repo.latest().startup[0]
    assert "ABCDEF123456" not in row.command and "[REDACTED]" in row.command
    with ctx.db.connect() as conn:
        dump = " ".join(str(v) for r in conn.execute("SELECT evidence, recommendation FROM audit_results") for v in r)
        dump += " ".join(str(v) for r in conn.execute("SELECT evidence, description FROM findings") for v in r)
    assert "ABCDEF123456" not in dump


def test_the_same_secret_command_is_not_reported_as_new_next_time(ctx):
    svc, *_ = service(ctx, lists={RUN_USER: [("Sync", "sync.exe --token=ABCDEF123456")]})
    svc.run(CancelToken())
    second = svc.run(CancelToken())
    assert not any(r.is_new for r in second.evaluation.startup)


def test_pack_and_unpack_survive_separator_characters():
    packed = pack_startup("loc", "na | me", "c | d")
    assert unpack_startup(packed) == ("loc", "na / me", "c / d")
    assert unpack_startup("only") == ("only", "", "")


def test_clear_history_removes_config_data_but_keeps_the_activity_log(ctx):
    svc, *_ = service(ctx, lists={RUN_USER: [("a", "a.exe")]})
    svc.run(CancelToken())
    assert ctx.maintenance.clear_history() == 1
    assert ctx.config_repo.latest() is None and ctx.config_repo.latest_startup_keys() is None
    with ctx.db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_results").fetchone()[0] == 0
    assert any(e.action == "config_assessment_completed" for e in ctx.activity.recent(20))


def test_repository_without_data(ctx):
    repo = ConfigRepository(ctx.db)
    assert repo.latest() is None and repo.history() == [] and repo.latest_startup_keys() is None
