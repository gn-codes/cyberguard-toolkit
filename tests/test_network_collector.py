import socket

from cyberguard.collectors.network_collector import UNKNOWN_PROCESS, MAX_CONNECTIONS, NetworkCollector
from cyberguard.core.jobs import CancelToken
from cyberguard.core.status import CollectorStatus
from tests.fakes import AccessDenied
from tests.fakes_net import FakeNetPsutil, conn


def make(ps):
    return NetworkCollector(ps, socket)


def test_adapters_listed_with_addresses_and_status():
    res = make(FakeNetPsutil()).adapters()
    assert res.status is CollectorStatus.OK
    eth = next(a for a in res.data if a.name == "Ethernet")
    assert eth.is_up and eth.speed_mbps == 1000 and eth.ipv4 == ("192.168.1.20",) and eth.ipv6 == ("fe80::1",)
    wifi = next(a for a in res.data if a.name == "Wi-Fi")
    assert not wifi.is_up and wifi.speed_mbps is None
    assert any("MAC" in l for l in res.limitations)


def test_adapters_failure_and_empty():
    ps = FakeNetPsutil()
    ps.fail["net_if_addrs"] = RuntimeError("x")
    assert make(ps).adapters().status is CollectorStatus.UNAVAILABLE
    assert make(FakeNetPsutil(adapters={})).adapters().status is CollectorStatus.UNAVAILABLE


def test_connections_parsed_and_states_normalised():
    ps = FakeNetPsutil(conns=[
        conn(("0.0.0.0", 445), status="LISTEN", pid=10),
        conn(("192.168.1.20", 50000), ("93.184.216.34", 443), status="ESTABLISHED", pid=11),
        conn(("192.168.1.20", 50001), ("93.184.216.34", 80), status="TIME_WAIT", pid=11),
        conn(("0.0.0.0", 5353), status="NONE", pid=10, kind=socket.SOCK_DGRAM),
    ])
    res = make(ps).connections()
    by = {(c.protocol, c.local_port): c for c in res.data.connections}
    assert by[("TCP", 445)].state == "Listening" and by[("TCP", 445)].remote_addr == ""
    est = by[("TCP", 50000)]
    assert est.state == "Established" and est.remote_addr == "93.184.216.34" and est.remote_port == 443 and est.process == "server.exe"
    assert by[("TCP", 50001)].state == "Time wait"
    assert by[("UDP", 5353)].state == "UDP"


def test_unreadable_process_names_are_unknown_not_guessed():
    ps = FakeNetPsutil(conns=[conn(("0.0.0.0", 1), pid=999), conn(("0.0.0.0", 2), pid=None)], names={})
    res = make(ps).connections()
    assert [c.process for c in res.data.connections] == [UNKNOWN_PROCESS, UNKNOWN_PROCESS]
    assert res.status is CollectorStatus.PARTIAL and "unknown" in res.message


def test_access_denied_is_permission_required():
    ps = FakeNetPsutil()
    ps.fail["net_connections"] = AccessDenied()
    r = make(ps).connections()
    assert r.status is CollectorStatus.PERMISSION_REQUIRED and r.data is None


def test_other_failure_is_unavailable_with_class_name_only():
    ps = FakeNetPsutil()
    ps.fail["net_connections"] = RuntimeError("secret")
    r = make(ps).connections()
    assert r.status is CollectorStatus.UNAVAILABLE and "RuntimeError" in r.message and "secret" not in r.message


def test_entries_without_local_address_skipped_and_list_capped():
    many = [conn(("10.0.0.1", 1000 + i), ("10.0.0.2", 80), status="ESTABLISHED", pid=10) for i in range(MAX_CONNECTIONS + 50)]
    r = make(FakeNetPsutil(conns=[conn(())] + many)).connections()
    assert len(r.data.connections) == MAX_CONNECTIONS and r.data.total_seen == MAX_CONNECTIONS + 51
    assert "first" in r.message


def test_collect_returns_hostname_and_both_sections():
    s = make(FakeNetPsutil()).collect(CancelToken())
    assert s.adapters.status.has_data and s.connections.status.has_data and isinstance(s.hostname, str)


def test_collector_only_reads_local_tables():
    import inspect
    import re

    from cyberguard.collectors import network_collector

    src = inspect.getsource(network_collector)
    assert not re.search(r"\.(connect|connect_ex|sendto|send|recv|bind|listen|accept)\s*\(", src)
