import sqlite3

import pytest

from cyberguard.collectors.system_collector import SystemCollector
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.services.health_service import HealthService
from tests.fakes import FakePsutil, part, usage


def make_service(ctx, ps):
    return HealthService(SystemCollector(ps, cpu_samples=2, cpu_interval=0.0), ctx.health_repo, ctx.activity)


def rows(ctx, sql):
    with ctx.db.connect() as c:
        return c.execute(sql).fetchall()


def test_run_stores_everything_in_one_assessment(ctx):
    ps = FakePsutil(mem_percent=85.0, partitions=[part("C:\\")], usages={"C:\\": usage(100, 96)})
    run = make_service(ctx, ps).run(CancelToken())
    assert run.status == "Completed" and run.evaluation.overall == "Critical"
    a = rows(ctx, "SELECT * FROM assessments")
    assert len(a) == 1 and a[0]["assessment_type"] == "System Health" and a[0]["is_demo"] == 0 and a[0]["status"] == "Completed"
    snap = rows(ctx, "SELECT * FROM system_snapshots")[0]
    assert snap["health_status"] == "Critical" and snap["assessment_id"] == a[0]["id"]
    assert len(rows(ctx, "SELECT * FROM process_observations")) == 2
    findings = rows(ctx, "SELECT * FROM findings")
    assert {f["severity"] for f in findings} == {"High", "Medium"}
    assert all(f["confidence"] in ("Low", "Medium", "High") and f["limitations"] and f["status"] == "Open" for f in findings)


def test_partial_run_status_and_summary_mentions_gap(ctx):
    ps = FakePsutil()
    ps.fail["virtual_memory"] = RuntimeError()
    run = make_service(ctx, ps).run(CancelToken())
    assert run.status == "Partial" and "Memory" in run.summary
    assert rows(ctx, "SELECT memory_total, memory_used FROM system_snapshots")[0]["memory_total"] is None


def test_activity_logged_for_success(ctx):
    make_service(ctx, FakePsutil()).run(CancelToken())
    actions = [e.action for e in ctx.activity.recent(10)]
    assert "health_assessment_started" in actions and "health_assessment_completed" in actions


def test_cancel_saves_nothing_and_logs(ctx):
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        make_service(ctx, FakePsutil()).run(token)
    assert rows(ctx, "SELECT * FROM assessments") == []
    assert "health_assessment_cancelled" in [e.action for e in ctx.activity.recent(10)]


def test_failure_logs_class_name_only_and_saves_nothing(ctx):
    class Boom(SystemCollector):
        def collect(self, token, progress=None):
            raise ValueError("path C:\\Users\\someone\\secret")

    svc = HealthService(Boom(FakePsutil()), ctx.health_repo, ctx.activity)
    with pytest.raises(ValueError):
        svc.run(CancelToken())
    entry = next(e for e in ctx.activity.recent(10) if e.action == "health_assessment_failed")
    assert entry.details == "ValueError" and rows(ctx, "SELECT * FROM assessments") == []


def test_failed_save_rolls_back_completely(ctx, monkeypatch):
    repo = ctx.health_repo
    original = repo._db.connect

    class Wrapper:
        def __enter__(self_inner):
            self_inner.cm = original()
            conn = self_inner.cm.__enter__()
            self_inner.conn = conn
            real_exec = conn.executemany

            class Proxy:
                def __getattr__(s, n):
                    return getattr(conn, n)

                def executemany(s, sql, seq):
                    if "findings" in sql:
                        raise sqlite3.IntegrityError("forced")
                    return real_exec(sql, seq)

            return Proxy()

        def __exit__(self_inner, *a):
            return self_inner.cm.__exit__(*a)

    monkeypatch.setattr(repo._db, "connect", lambda: Wrapper())
    ps = FakePsutil(partitions=[part("C:\\")], usages={"C:\\": usage(100, 99)})
    with pytest.raises(sqlite3.IntegrityError):
        make_service(ctx, ps).run(CancelToken())
    monkeypatch.undo()
    assert rows(ctx, "SELECT * FROM assessments") == [] and rows(ctx, "SELECT * FROM system_snapshots") == []


def test_latest_and_history_roundtrip(ctx):
    svc = make_service(ctx, FakePsutil(partitions=[part("C:\\")], usages={"C:\\": usage(100, 50)}))
    assert ctx.health_repo.latest() is None and ctx.health_repo.history() == []
    svc.run(CancelToken())
    svc.run(CancelToken())
    latest = ctx.health_repo.latest()
    assert latest.volumes[0]["m"] == "C:\\" and latest.health_status == "Healthy" and len(latest.processes) == 2
    assert len(ctx.health_repo.history(10)) == 2 and ctx.health_repo.history(1)[0].memory_percent == 50.0


def test_process_names_are_sanitized_before_storage(ctx):
    from tests.fakes import FakeProc

    ps = FakePsutil(procs=[FakeProc(1, "tool password=notarealpw.exe")])
    make_service(ctx, ps).run(CancelToken())
    assert "notarealpw" not in rows(ctx, "SELECT process_name FROM process_observations")[0][0]


def test_dashboard_summary_queries(ctx):
    assert ctx.summary.latest_health() is None
    make_service(ctx, FakePsutil(mem_percent=50.0)).run(CancelToken())
    h = ctx.summary.latest_health()
    assert h["status"] == "Healthy" and h["memory_percent"] == 50.0
    assert ctx.summary.latest_assessment().assessment_type == "System Health"
