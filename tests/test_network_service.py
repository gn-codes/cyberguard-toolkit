import socket

import pytest

from cyberguard.collectors.network_collector import NetworkCollector
from cyberguard.collectors.port_scanner import PortScanner
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.services.network_service import NetworkService, PortScanService
from tests.fakes_net import FakeNetPsutil, FakeSocketModule, conn


def rows(ctx, sql):
    with ctx.db.connect() as c:
        return c.execute(sql).fetchall()


def net_service(ctx, ps=None):
    return NetworkService(NetworkCollector(ps or FakeNetPsutil(), socket), ctx.network_repo, ctx.activity)


def scan_service(ctx, fake=None, resolver=None):
    fake = fake or FakeSocketModule(delay=0)
    return PortScanService(PortScanner(fake), ctx.network_repo, ctx.activity, resolver=resolver), fake


def test_assessment_stored_in_one_assessment_with_observations_and_findings(ctx):
    ps = FakeNetPsutil(conns=[conn(("0.0.0.0", 23), pid=10), conn(("127.0.0.1", 5000), pid=10),
                              conn(("192.168.1.20", 50000), ("93.184.216.34", 443), status="ESTABLISHED", pid=11)])
    run = net_service(ctx, ps).run_assessment(CancelToken())
    assert run.status == "Completed"
    a = rows(ctx, "SELECT * FROM assessments")
    assert len(a) == 1 and a[0]["assessment_type"] == "Network Assessment" and a[0]["is_demo"] == 0
    assert len(rows(ctx, "SELECT * FROM network_scans")) == 1 and len(rows(ctx, "SELECT * FROM network_observations")) == 3
    f = rows(ctx, "SELECT * FROM findings")
    assert len(f) == 1 and f[0]["severity"] == "High" and f[0]["limitations"] and f[0]["confidence"] in ("Low", "Medium", "High")
    assert "Telnet" in f[0]["title"]


def test_partial_when_connections_unreadable(ctx):
    ps = FakeNetPsutil()
    ps.fail["net_connections"] = RuntimeError()
    run = net_service(ctx, ps).run_assessment(CancelToken())
    assert run.status == "Partial" and "Connections" in run.summary and rows(ctx, "SELECT * FROM network_observations") == []


def test_assessment_cancel_and_failure_store_nothing(ctx):
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        net_service(ctx).run_assessment(token)
    assert rows(ctx, "SELECT * FROM assessments") == []
    assert "network_assessment_cancelled" in [e.action for e in ctx.activity.recent(10)]

    class Boom(NetworkCollector):
        def collect(self, token, progress=None):
            raise ValueError("C:\\secret path")

    with pytest.raises(ValueError):
        NetworkService(Boom(FakeNetPsutil(), socket), ctx.network_repo, ctx.activity).run_assessment(CancelToken())
    e = next(x for x in ctx.activity.recent(10) if x.action == "network_assessment_failed")
    assert e.details == "ValueError" and rows(ctx, "SELECT * FROM assessments") == []


def test_stored_connections_cap_keeps_flagged_first(ctx):
    many = [conn(("10.0.0.1", 1000 + i), ("10.0.0.2", 80), status="ESTABLISHED", pid=10) for i in range(600)] + [conn(("0.0.0.0", 23), pid=10)]
    net_service(ctx, FakeNetPsutil(conns=many)).run_assessment(CancelToken())
    stored = ctx.network_repo.latest_assessment()
    assert len(stored.connections) == 500 and stored.connections[0].note == "Telnet listening"


def test_latest_and_history_roundtrip(ctx):
    assert ctx.network_repo.latest_assessment() is None and ctx.network_repo.latest_scan() is None and ctx.network_repo.history() == []
    net_service(ctx).run_assessment(CancelToken())
    stored = ctx.network_repo.latest_assessment()
    assert stored.status == "Completed" and len(stored.connections) == 2
    local = next(c for c in stored.connections if "8080" in c.local)
    assert local.state == "Listening" and local.process == "server.exe" and local.remote == ""
    assert [h.kind for h in ctx.network_repo.history()] == ["Network Assessment"]


def test_process_names_sanitized(ctx):
    ps = FakeNetPsutil(conns=[conn(("0.0.0.0", 9), pid=10)], names={10: "x password=notarealpw.exe"})
    net_service(ctx, ps).run_assessment(CancelToken())
    assert "notarealpw" not in rows(ctx, "SELECT process_name FROM network_observations")[0][0]


# ---- port scan ----------------------------------------------------------------------------------------------------------
def test_scan_requires_authorization_and_makes_no_connection(ctx):
    svc, fake = scan_service(ctx)
    with pytest.raises(InputError) as e:
        svc.run_scan("127.0.0.1", "80", False, CancelToken())
    assert "permission" in e.value.user_message and fake.attempts == []
    assert rows(ctx, "SELECT * FROM assessments") == []
    assert "port_scan_refused" in [x.action for x in ctx.activity.recent(10)]


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.0/24", "10.0.0.1-5", "", "255.255.255.255", "93.184.216.34"])
def test_scan_refuses_bad_targets_without_any_connection_attempt(ctx, target):
    svc, fake = scan_service(ctx)
    with pytest.raises(InputError):
        svc.run_scan(target, "80", True, CancelToken())
    assert fake.attempts == [] and rows(ctx, "SELECT * FROM assessments") == []


def test_scan_refuses_public_name_without_connecting(ctx):
    resolver = lambda host, port, proto=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    svc, fake = scan_service(ctx, resolver=resolver)
    with pytest.raises(InputError):
        svc.run_scan("example.com", "80", True, CancelToken())
    assert fake.attempts == []


def test_scan_refuses_too_many_ports(ctx):
    svc, fake = scan_service(ctx)
    with pytest.raises(InputError):
        svc.run_scan("127.0.0.1", "1-101", True, CancelToken())
    assert fake.attempts == []


def test_successful_scan_is_stored_with_findings(ctx):
    svc, fake = scan_service(ctx, FakeSocketModule({23: 0, 8080: 0, 80: 111}, delay=0))
    run = svc.run_scan("192.168.1.10", "23,80,8080", True, CancelToken())
    assert sorted(fake.attempts) == [("192.168.1.10", 23), ("192.168.1.10", 80), ("192.168.1.10", 8080)]
    assert "2 open, 1 closed" in run.summary
    a = rows(ctx, "SELECT * FROM assessments")[0]
    assert a["assessment_type"] == "Port Scan" and a["target_label"] == "192.168.1.10"
    obs = rows(ctx, "SELECT port, state FROM network_observations ORDER BY port")
    assert [(o["port"], o["state"]) for o in obs] == [(23, "open"), (80, "closed"), (8080, "open")]
    sev = {f["title"]: f["severity"] for f in rows(ctx, "SELECT title, severity FROM findings")}
    assert any("Telnet" in t and s == "High" for t, s in sev.items()) and any("8080" in t and s == "Info" for t, s in sev.items())
    stored = ctx.network_repo.latest_scan()
    assert stored.target == "192.168.1.10" and len(stored.results) == 3 and len(stored.findings) == 2


def test_scan_cancel_stores_nothing(ctx):
    svc, _ = scan_service(ctx, FakeSocketModule(delay=0))
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        svc.run_scan("127.0.0.1", "80,81", True, token)
    assert rows(ctx, "SELECT * FROM assessments") == []
    assert "port_scan_cancelled" in [x.action for x in ctx.activity.recent(10)]


def test_scan_log_never_contains_typed_text_beyond_sanitized_message(ctx):
    svc, _ = scan_service(ctx)
    with pytest.raises(InputError):
        svc.run_scan("password=notarealpw", "80", True, CancelToken())
    assert all("notarealpw" not in e.details for e in ctx.activity.recent(20))


def test_real_loopback_scan_through_service(ctx):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        svc = PortScanService(PortScanner(), ctx.network_repo, ctx.activity)
        run = svc.run_scan("127.0.0.1", str(port), True, CancelToken())
    finally:
        server.close()
    assert run.report.results[0].state == "open" and "1 open" in run.summary


def test_clear_history_removes_network_data_too(ctx):
    net_service(ctx).run_assessment(CancelToken())
    scan_service(ctx, FakeSocketModule({80: 0}, delay=0))[0].run_scan("127.0.0.1", "80", True, CancelToken())
    assert ctx.maintenance.clear_history() == 2
    for t in ("assessments", "network_scans", "network_observations", "findings"):
        assert rows(ctx, f"SELECT COUNT(*) FROM {t}")[0][0] == 0
