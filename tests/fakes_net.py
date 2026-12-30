"""Stand-ins for psutil's network functions and for the socket module, so no real network is touched."""
import socket
import threading
import time
from types import SimpleNamespace

from tests.fakes import AccessDenied, NoSuchProcess


def conn(laddr, raddr=(), status="LISTEN", pid=100, kind=socket.SOCK_STREAM):
    return SimpleNamespace(laddr=laddr, raddr=raddr, status=status, pid=pid, type=kind, family=socket.AF_INET)


def addr(family, address):
    return SimpleNamespace(family=family, address=address)


class FakeNetPsutil:
    AccessDenied = AccessDenied
    NoSuchProcess = NoSuchProcess

    def __init__(self, conns=None, names=None, adapters=None, stats=None):
        self.conns = conns if conns is not None else [conn(("127.0.0.1", 5000), pid=10), conn(("0.0.0.0", 8080), pid=11)]
        self.names = names if names is not None else {10: "python.exe", 11: "server.exe"}
        self.adapters = adapters if adapters is not None else {
            "Ethernet": [addr(socket.AF_INET, "192.168.1.20"), addr(socket.AF_INET6, "fe80::1%12")],
            "Wi-Fi": [addr(socket.AF_INET, "10.0.0.5")],
        }
        self.stats = stats if stats is not None else {
            "Ethernet": SimpleNamespace(isup=True, speed=1000, mtu=1500), "Wi-Fi": SimpleNamespace(isup=False, speed=0, mtu=1500)}
        self.fail = {}

    def net_if_addrs(self):
        if "net_if_addrs" in self.fail:
            raise self.fail["net_if_addrs"]
        return self.adapters

    def net_if_stats(self):
        return self.stats

    def net_connections(self, kind="inet"):
        if "net_connections" in self.fail:
            raise self.fail["net_connections"]
        return list(self.conns)

    def Process(self, pid):  # noqa: N802 (matches psutil)
        names = self.names

        class P:
            def name(self_inner):
                if pid not in names:
                    raise AccessDenied()
                return names[pid]

        return P()


class FakeSocketModule:
    """Records every connection attempt; results come from a per-port table. Tracks the highest concurrency seen."""

    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_STREAM = socket.SOCK_STREAM

    def __init__(self, results=None, delay=0.02):
        self.results = results or {}
        self.delay = delay
        self.attempts = []
        self.timeouts = []
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()
        outer = self

        class _Sock:
            def __init__(self, family, kind):
                pass

            def settimeout(self, t):
                outer.timeouts.append(t)

            def connect_ex(self, endpoint):
                with outer._lock:
                    outer.active += 1
                    outer.max_active = max(outer.max_active, outer.active)
                    outer.attempts.append(endpoint)
                try:
                    time.sleep(outer.delay)
                    result = outer.results.get(endpoint[1], 111)  # default: connection refused
                    if result == "timeout":
                        raise TimeoutError()
                    return result
                finally:
                    with outer._lock:
                        outer.active -= 1

            def close(self):
                pass

        self.socket = _Sock
