import socket
import threading

import pytest

from cyberguard.collectors.port_scanner import (CLOSED, COMMON_PORTS, FILTERED, MAX_CONCURRENCY, MAX_PORTS, OPEN, PortScanner, ScanTarget,
                                                parse_ports, validate_target)
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from tests.fakes_net import FakeSocketModule


def resolver_for(*addresses):
    def resolve(host, port, proto=0):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]
    return resolve


@pytest.mark.parametrize("text,expected", [
    ("127.0.0.1", "127.0.0.1"), ("192.168.1.10", "192.168.1.10"), ("10.1.2.3", "10.1.2.3"), ("172.16.5.5", "172.16.5.5"),
    ("172.31.255.1", "172.31.255.1"), ("::1", "::1"), ("169.254.10.10", "169.254.10.10"), ("::ffff:127.0.0.1", "127.0.0.1"),
    (" 192.168.0.5 ", "192.168.0.5"),
])
def test_allowed_ip_targets(text, expected):
    assert validate_target(text).address == expected


@pytest.mark.parametrize("text", [
    "8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "11.0.0.1", "100.64.0.1", "::ffff:8.8.8.8", "2001:4860:4860::8888",
    "0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "192.168.1.0/24", "10.0.0.0/8", "192.168.1.1-20", "192.168.1.1-192.168.1.9",
    "192.168.1.*", "192.168.1", "1.2.3", "256.1.1.1", "192.168.1.1,192.168.1.2", "192.168.1.1 192.168.1.2", "192.168.1.1;rm", "",
    "   ", "-h", "a..b", "host name", "fe80::1%eth0", "http://127.0.0.1", "user@host", "x" * 300,
])
def test_refused_targets(text):
    with pytest.raises(InputError):
        validate_target(text, resolver=resolver_for("192.168.1.5"))


def test_names_resolving_to_private_addresses_allowed():
    assert validate_target("printer", resolver=resolver_for("192.168.1.99")).address == "192.168.1.99"
    assert validate_target("localhost", resolver=resolver_for("127.0.0.1", "::1")).address == "127.0.0.1"


def test_name_resolving_to_public_or_mixed_refused():
    with pytest.raises(InputError):
        validate_target("example.com", resolver=resolver_for("93.184.216.34"))
    with pytest.raises(InputError):
        validate_target("mixed", resolver=resolver_for("192.168.1.5", "8.8.8.8"))


def test_unresolvable_name_refused_with_friendly_message():
    def boom(*a, **k):
        raise socket.gaierror("no")

    with pytest.raises(InputError) as e:
        validate_target("nosuchhost", resolver=boom)
    assert "could not be resolved" in e.value.user_message


@pytest.mark.parametrize("text,expected", [("80", (80,)), ("22, 80,443", (22, 80, 443)), ("8000-8003", (8000, 8001, 8002, 8003)),
                                          ("443,80,443", (80, 443)), ("1,65535", (1, 65535)), ("1-100", tuple(range(1, 101)))])
def test_port_parsing(text, expected):
    assert parse_ports(text) == expected


@pytest.mark.parametrize("text", ["", "  ", "0", "65536", "-1", "abc", "80,,443", "80,", "1-101", "1-65535", "90-80", "80-", "1-2-3",
                                  "80;81", "80 81", "1e3", "0x50", ",".join(str(p) for p in range(1, 102))])
def test_bad_port_lists_refused(text):
    with pytest.raises(InputError):
        parse_ports(text)


def test_common_ports_within_limit():
    assert len(COMMON_PORTS) <= MAX_PORTS and parse_ports(",".join(map(str, COMMON_PORTS))) == tuple(sorted(COMMON_PORTS))


def _target(addr="127.0.0.1"):
    return ScanTarget(addr, addr, True)


def test_real_loopback_scan_open_and_closed():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    open_port = server.getsockname()[1]
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()
    try:
        results = PortScanner().scan(_target(), tuple(sorted({open_port, closed_port})), CancelToken())
    finally:
        server.close()
    by = {r.port: r.state for r in results}
    assert by[open_port] == OPEN and by[closed_port] == CLOSED


def test_timeouts_and_errors_are_filtered_not_open():
    fake = FakeSocketModule({22: 0, 23: "timeout", 24: 111, 25: 113}, delay=0)
    res = {r.port: r.state for r in PortScanner(fake).scan(_target(), (22, 23, 24, 25), CancelToken())}
    assert res == {22: OPEN, 23: FILTERED, 24: CLOSED, 25: FILTERED}


def test_windows_refused_code_is_closed():
    fake = FakeSocketModule({80: 10061}, delay=0)
    assert PortScanner(fake).scan(_target(), (80,), CancelToken())[0].state == CLOSED


def test_concurrency_never_exceeds_limit_even_if_more_requested():
    fake = FakeSocketModule(delay=0.03)
    PortScanner(fake, concurrency=500).scan(_target(), tuple(range(1000, 1060)), CancelToken())
    assert 1 < fake.max_active <= MAX_CONCURRENCY and len(fake.attempts) == 60


def test_timeout_is_capped_at_three_seconds():
    fake = FakeSocketModule(delay=0)
    PortScanner(fake, timeout=60).scan(_target(), (80,), CancelToken())
    assert set(fake.timeouts) == {3.0}


def test_only_the_target_address_is_contacted_with_requested_ports():
    fake = FakeSocketModule(delay=0)
    PortScanner(fake).scan(ScanTarget("x", "192.168.1.9", False), (80, 443), CancelToken())
    assert sorted(fake.attempts) == [("192.168.1.9", 80), ("192.168.1.9", 443)]


def test_scanner_refuses_more_than_max_ports_even_when_called_directly():
    with pytest.raises(InputError):
        PortScanner(FakeSocketModule(delay=0)).scan(_target(), tuple(range(1, MAX_PORTS + 2)), CancelToken())


def test_cancel_stops_scan_quickly_and_stops_new_attempts():
    fake = FakeSocketModule(delay=0.05)
    token = CancelToken()
    timer = threading.Timer(0.15, token.cancel)
    timer.start()
    with pytest.raises(JobCancelled):
        PortScanner(fake).scan(_target(), tuple(range(2000, 2100)), token)
    assert len(fake.attempts) < 100


def test_progress_reported():
    seen = []
    PortScanner(FakeSocketModule(delay=0)).scan(_target(), (1, 2, 3), CancelToken(), seen.append)
    assert seen and "of 3" in seen[-1]


@pytest.mark.parametrize("text", ["0.1.2.3", "192.0.2.1", "198.18.0.1", "240.0.0.1", "255.255.255.255", "100.64.0.1", "192.88.99.1"])
def test_special_purpose_addresses_are_refused_even_if_python_calls_them_private(text):
    with pytest.raises(InputError):
        validate_target(text)


def test_default_timeout_is_longer_than_windows_refusal_delay():
    from cyberguard.collectors.port_scanner import TIMEOUT_SECONDS

    assert TIMEOUT_SECONDS >= 3.0 > 2.05  # Windows reports a refused loopback connection after about 2.05 s


def test_cancel_returns_immediately_even_when_connections_are_slow():
    import time

    fake = FakeSocketModule(delay=2.0)
    token = CancelToken()
    threading.Timer(0.2, token.cancel).start()
    start = time.time()
    with pytest.raises(JobCancelled):
        PortScanner(fake).scan(_target(), tuple(range(3000, 3060)), token)
    assert time.time() - start < 1.0
