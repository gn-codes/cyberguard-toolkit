import pytest

from cyberguard.core.models import Module, Outcome


def test_bootstrap_logs_start_and_creates_db(ctx):
    actions = [e.action for e in ctx.activity.recent(10)]
    assert "database_created" in actions and "app_started" in actions
    assert ctx.paths.db_file.exists() and ctx.paths.log_dir.is_dir()
    assert ctx.settings.get("first_run_at") and ctx.settings.get("last_version")


def test_second_start_does_not_recreate(tmp_path, ctx):
    from cyberguard.bootstrap import build_context

    first = ctx.settings.get("first_run_at")
    again = build_context(tmp_path / "data", console_log=False)
    assert again.settings.get("first_run_at") == first
    assert [e.action for e in again.activity.recent(10)].count("database_created") == 1


def test_activity_details_are_sanitized(ctx):
    ctx.activity.log("probe", Module.CORE, Outcome.INFO, "password=notarealpw and token=abc12345")
    entry = next(e for e in ctx.activity.recent(5) if e.action == "probe")
    assert "notarealpw" not in entry.details and "abc12345" not in entry.details


def test_sql_injection_like_text_is_stored_literally(ctx):
    evil = "x'); DROP TABLE activity_logs;--"
    ctx.activity.log("probe", Module.CORE, Outcome.INFO, evil)
    assert any(evil in e.details for e in ctx.activity.recent(5))
    assert ctx.activity.recent(1)


def test_settings_allowlist(ctx):
    with pytest.raises(ValueError):
        ctx.settings.set("api_key", "x")
    with pytest.raises(ValueError):
        ctx.settings.set("password", "x")


def test_summary_empty_and_counts(ctx):
    assert ctx.summary.latest_assessment() is None
    counts = ctx.summary.open_findings_by_severity()
    assert counts == {"Info": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    with ctx.db.connect() as c:
        a = c.execute("INSERT INTO assessments(assessment_type,started_at,status,is_demo) VALUES ('Demo','2026-01-01T00:00:00Z','Completed',0)").lastrowid
        for sev, st in (("High", "Open"), ("High", "Resolved"), ("Low", "Acknowledged")):
            c.execute("INSERT INTO findings(assessment_id,module,title,severity,status,detected_at) VALUES (?,?,?,?,?,?)",
                      (a, "m", "t", sev, st, "x"))
    latest = ctx.summary.latest_assessment()
    assert not latest.is_demo and latest.status == "Completed"
    counts = ctx.summary.open_findings_by_severity()
    assert counts["High"] == 1 and counts["Low"] == 1 and counts["Critical"] == 0


def test_clear_history_removes_assessments_and_children_but_keeps_activity_and_settings(ctx):
    from cyberguard.core.jobs import CancelToken
    from cyberguard.collectors.system_collector import SystemCollector
    from cyberguard.services.health_service import HealthService
    from tests.fakes import FakePsutil, part, usage

    svc = HealthService(SystemCollector(FakePsutil(partitions=[part("C:\\")], usages={"C:\\": usage(100, 99)}), cpu_samples=1, cpu_interval=0.0),
                        ctx.health_repo, ctx.activity)
    svc.run(CancelToken())
    svc.run(CancelToken())
    assert ctx.maintenance.assessment_count() == 2
    activity_before = len(ctx.activity.recent(100))
    assert ctx.maintenance.clear_history() == 2
    with ctx.db.connect() as c:
        for table in ("assessments", "findings", "system_snapshots", "process_observations"):
            assert c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table
        assert c.execute("SELECT COUNT(*) FROM app_settings").fetchone()[0] >= 3
    assert len(ctx.activity.recent(100)) == activity_before + 1
    assert ctx.activity.recent(1)[0].action == "history_cleared"
    assert ctx.summary.latest_health() is None and ctx.summary.open_findings_by_severity()["High"] == 0


def test_clear_history_when_empty_is_harmless(ctx):
    assert ctx.maintenance.clear_history() == 0
