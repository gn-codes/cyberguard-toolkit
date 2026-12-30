from cyberguard.analyzers.network import MANY_REMOTES_THRESHOLD, MANY_SYN_SENT_THRESHOLD, evaluate_connections
from cyberguard.collectors.network_collector import ConnectionReading
from cyberguard.core.models import Severity


def c(proto="TCP", laddr="192.168.1.20", lport=50000, raddr="", rport=None, state="Established", pid=1, process="app.exe"):
    return ConnectionReading(proto, laddr, lport, raddr, rport, state, pid, process)


def listener(port, addr="0.0.0.0", process="svc.exe"):
    return c(laddr=addr, lport=port, state="Listening", process=process)


def titles(ev):
    return [f.title for f in ev.findings]


def test_quiet_machine_has_no_findings():
    ev = evaluate_connections([listener(5000, "127.0.0.1"), c(raddr="93.184.216.34", rport=443), c(raddr="192.168.1.1", rport=80)])
    assert ev.findings == [] and ev.counts == {"total": 3, "listening": 1, "established": 2}


def test_telnet_listening_on_all_interfaces_is_high_and_potential():
    ev = evaluate_connections([listener(23)])
    f = ev.findings[0]
    assert f.severity is Severity.HIGH and f.title.startswith("Potential") and "Telnet" in f.title
    assert f.limitations and f.recommendation and f.confidence.value in ("Low", "Medium")
    assert ev.flags[0] == ["Telnet listening"]


def test_rdp_and_database_listeners():
    ev = evaluate_connections([listener(3389), listener(5432), listener(6379)])
    assert {f.severity for f in ev.findings} == {Severity.MEDIUM} and len(ev.findings) == 3


def test_loopback_only_listener_is_not_flagged():
    assert evaluate_connections([listener(3389, "127.0.0.1"), listener(23, "::1")]).findings == []


def test_normal_windows_ports_are_info_only():
    ev = evaluate_connections([listener(445), listener(135), listener(139)])
    assert {f.severity for f in ev.findings} == {Severity.INFO}


def test_listener_findings_are_deduplicated_across_ipv4_ipv6():
    ev = evaluate_connections([listener(3389, "0.0.0.0", "svchost.exe"), listener(3389, "::", "svchost.exe")])
    assert len(ev.findings) == 1 and len(ev.flags) == 2


def test_backdoor_default_port_outbound_low_confidence():
    ev = evaluate_connections([c(raddr="93.184.216.34", rport=4444, process="x.exe")])
    f = ev.findings[0]
    assert "4444" in f.title and f.severity is Severity.MEDIUM and f.confidence.value == "Low" and "not looked up online" in f.limitations


def test_backdoor_port_to_private_address_ignored():
    assert evaluate_connections([c(raddr="192.168.1.50", rport=4444)]).findings == []


def test_cleartext_protocols_to_public_address():
    ev = evaluate_connections([c(raddr="93.184.216.34", rport=23), c(raddr="93.184.216.34", rport=21, process="ftp.exe")])
    assert len(ev.findings) == 2 and {f.severity for f in ev.findings} == {Severity.LOW}


def test_many_distinct_remotes_threshold_boundary():
    below = [c(raddr=f"8.8.{i // 250}.{i % 250 + 1}", rport=443, process="browser.exe") for i in range(MANY_REMOTES_THRESHOLD - 1)]
    assert evaluate_connections(below).findings == []
    at = below + [c(raddr="9.9.9.9", rport=443, process="browser.exe")]
    ev = evaluate_connections(at)
    assert len(ev.findings) == 1 and ev.findings[0].severity is Severity.LOW


def test_many_syn_sent_threshold():
    mk = lambda n: [c(raddr=f"8.8.8.{i}", rport=80, state="Syn sent") for i in range(n)]
    assert evaluate_connections(mk(MANY_SYN_SENT_THRESHOLD - 1)).findings == []
    assert len(evaluate_connections(mk(MANY_SYN_SENT_THRESHOLD)).findings) == 1


def test_unknown_owner_public_connection_is_info():
    ev = evaluate_connections([c(raddr="93.184.216.34", rport=443, process="(unknown)", pid=None)])
    assert ev.findings[0].severity is Severity.INFO and "could not be identified" in ev.findings[0].title


def test_findings_sorted_most_severe_first_and_all_advice_only():
    ev = evaluate_connections([listener(445), listener(23), listener(3389)])
    assert [f.severity for f in ev.findings] == [Severity.HIGH, Severity.MEDIUM, Severity.INFO]
    for f in ev.findings:
        assert "CyberGuard does not change anything" in f.recommendation or f.severity is Severity.INFO or "Check" in f.recommendation or "Use" in f.recommendation


def test_every_finding_says_potential_or_is_info_about_unknowns():
    ev = evaluate_connections([listener(23), c(raddr="1.2.3.4", rport=31337), c(raddr="1.2.3.4", rport=21)])
    assert all(f.title.startswith("Potential") for f in ev.findings)
