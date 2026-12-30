"""Read-only network information and connection listing through psutil.

Only local information is read: adapters, addresses, and the computer's own connection table. Nothing is sent to the
network. `psutil_module` and `socket_module` can be replaced in tests.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Callable

from cyberguard.core.jobs import CancelToken
from cyberguard.core.logging_setup import get_logger
from cyberguard.core.status import CollectorResult
from cyberguard.core.time_utils import utc_now_iso

log = get_logger("collector.network")

MAX_CONNECTIONS = 2000
UNKNOWN_PROCESS = "(unknown)"

LISTENING = "Listening"
ESTABLISHED = "Established"
SYN_SENT = "Syn sent"
UDP_STATE = "UDP"


@dataclass(frozen=True)
class AdapterInfo:
    name: str
    is_up: bool
    speed_mbps: int | None
    mtu: int | None
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]


@dataclass(frozen=True)
class ConnectionReading:
    protocol: str  # TCP / UDP
    local_addr: str
    local_port: int
    remote_addr: str  # empty when there is no remote end
    remote_port: int | None
    state: str  # Listening / Established / ... / UDP
    pid: int | None
    process: str  # name, or UNKNOWN_PROCESS when Windows did not allow reading it


@dataclass(frozen=True)
class ConnectionSet:
    connections: tuple[ConnectionReading, ...]
    total_seen: int  # may be larger than len(connections) when capped


@dataclass(frozen=True)
class NetworkSample:
    captured_at: str
    hostname: str
    adapters: CollectorResult[tuple[AdapterInfo, ...]]
    connections: CollectorResult[ConnectionSet]


_STATE_NAMES = {
    "LISTEN": LISTENING,
    "ESTABLISHED": ESTABLISHED,
    "SYN_SENT": SYN_SENT,
    "SYN_RECV": "Syn received",
    "FIN_WAIT1": "Fin wait 1",
    "FIN_WAIT2": "Fin wait 2",
    "TIME_WAIT": "Time wait",
    "CLOSE": "Closed",
    "CLOSE_WAIT": "Close wait",
    "LAST_ACK": "Last ack",
    "CLOSING": "Closing",
    "DELETE_TCP": "Delete TCB",
    "BOUND": "Bound",
}


def is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_loopback
    except ValueError:
        return False


def is_private_or_local(addr: str) -> bool:
    """True for private, loopback, link-local and unspecified addresses (nothing on the public internet)."""
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified


def is_wildcard(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_unspecified
    except ValueError:
        return False


class NetworkCollector:
    def __init__(self, psutil_module=None, socket_module=None):
        if psutil_module is None:
            import psutil as psutil_module
        if socket_module is None:
            import socket as socket_module
        self._ps = psutil_module
        self._socket = socket_module

    def collect(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> NetworkSample:
        progress("Reading network adapters...")
        adapters = self.adapters()
        token.raise_if_cancelled()
        progress("Reading connections...")
        connections = self.connections(token)
        return NetworkSample(utc_now_iso(), self._hostname(), adapters, connections)

    # -- adapters --------------------------------------------------------------------------------------------------
    def adapters(self) -> CollectorResult[tuple[AdapterInfo, ...]]:
        ps = self._ps
        try:
            addrs = ps.net_if_addrs()
            stats = ps.net_if_stats()
        except Exception as exc:  # noqa: BLE001
            return CollectorResult.unavailable(f"Could not read network adapters ({type(exc).__name__}).")
        family_v4 = self._socket.AF_INET
        family_v6 = self._socket.AF_INET6
        out: list[AdapterInfo] = []
        for name, entries in sorted(addrs.items()):
            v4 = tuple(e.address for e in entries if e.family == family_v4)
            v6 = tuple(e.address.split("%")[0] for e in entries if e.family == family_v6)
            st = stats.get(name)
            speed = int(st.speed) if st is not None and st.speed else None
            out.append(AdapterInfo(str(name), bool(st.isup) if st is not None else False, speed,
                                   int(st.mtu) if st is not None and st.mtu else None, v4, v6))
        if not out:
            return CollectorResult.unavailable("Windows reported no network adapters.")
        return CollectorResult.ok(tuple(out), "Gateway, DNS servers and hardware (MAC) addresses are not read in this version.")

    def _hostname(self) -> str:
        try:
            return str(self._socket.gethostname())
        except Exception:  # noqa: BLE001
            return ""

    # -- connections -----------------------------------------------------------------------------------------------
    def connections(self, token: CancelToken | None = None) -> CollectorResult[ConnectionSet]:
        ps = self._ps
        try:
            raw = ps.net_connections(kind="inet")
        except Exception as exc:  # noqa: BLE001
            denied = getattr(ps, "AccessDenied", ())
            if isinstance(exc, PermissionError) or (denied and isinstance(exc, denied)):
                return CollectorResult.permission_required("Windows did not allow reading the connection list with the current permissions.")
            return CollectorResult.unavailable(f"Could not read the connection list ({type(exc).__name__}).")
        names: dict[int, str] = {}
        unreadable_pids: set[int] = set()
        out: list[ConnectionReading] = []
        total = 0
        for c in raw:
            total += 1
            if len(out) >= MAX_CONNECTIONS:
                continue
            if token is not None and total % 200 == 0:
                token.raise_if_cancelled()
            laddr = c.laddr
            if not laddr:
                continue
            raddr = c.raddr if c.raddr else None
            proto = "TCP" if c.type == self._socket.SOCK_STREAM else "UDP"
            state = UDP_STATE if proto == "UDP" else _STATE_NAMES.get(str(c.status), str(c.status).replace("_", " ").title())
            if proto == "UDP" and raddr:
                state = "UDP (connected)"
            pid = c.pid or None
            name = UNKNOWN_PROCESS
            if pid is not None:
                if pid not in names and pid not in unreadable_pids:
                    try:
                        names[pid] = str(ps.Process(pid).name())
                    except Exception:  # noqa: BLE001 - protected or already ended
                        unreadable_pids.add(pid)
                name = names.get(pid, UNKNOWN_PROCESS)
            out.append(ConnectionReading(proto, str(laddr[0]), int(laddr[1]), str(raddr[0]) if raddr else "",
                                         int(raddr[1]) if raddr else None, state, pid, name))
        data = ConnectionSet(tuple(out), total)
        notes = []
        if total > len(out):
            notes.append(f"Only the first {MAX_CONNECTIONS} of {total} connections are listed.")
        if unreadable_pids or any(c.pid is None for c in out):
            notes.append("Some connections belong to processes Windows would not identify for a standard account; they show as (unknown).")
        if notes:
            return CollectorResult.partial(data, " ".join(notes), "A connection list is a snapshot; connections open and close constantly.")
        return CollectorResult.ok(data, "A connection list is a snapshot; connections open and close constantly.")
