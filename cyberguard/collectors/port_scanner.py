"""A deliberately restricted TCP port checker for computers you own or are allowed to test.

Hard limits (enforced here, not only in the window):
* exactly ONE target; an IP address or a name that resolves only to loopback / private / link-local addresses;
  public addresses, ranges, CIDR blocks, wildcards and lists are refused;
* at most 100 ports per scan, 20 connections at a time, 3 seconds per port
  (Windows takes about 2 seconds to report a refused connection, so a shorter wait would show closed ports as "no answer");
* TCP connect only: no raw packets, no banner grabbing, no exploit or login attempts.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Callable

from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken

MAX_PORTS = 100
MAX_CONCURRENCY = 20
TIMEOUT_SECONDS = 3.0  # measured on Windows 11: a refused connection to a closed loopback port is reported after about 2.05 s

OPEN, CLOSED, FILTERED = "open", "closed", "filtered"

COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080)

SERVICE_NAMES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "Windows RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 3306: "MySQL",
    3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM (HTTPS)", 6379: "Redis",
    8080: "HTTP (alternate)", 27017: "MongoDB",
}


@dataclass(frozen=True)
class ScanTarget:
    typed: str  # what the user entered
    address: str  # the single IP that will be scanned
    is_loopback: bool


@dataclass(frozen=True)
class PortResult:
    port: int
    state: str  # open / closed / filtered
    service: str


@dataclass(frozen=True)
class ScanReport:
    target: ScanTarget
    ports: tuple[int, ...]
    results: tuple[PortResult, ...]
    started_at: str = ""
    completed_at: str = ""


# An explicit allow-list, not Python's "is_private" flag (which also accepts, for example, the broadcast address 255.255.255.255).
_ALLOWED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",  # IPv4 loopback, private, link-local
    "::1/128", "fc00::/7", "fe80::/10",  # IPv6 loopback, unique-local, link-local
))


def _allowed(ip: ipaddress._BaseAddress) -> bool:
    if ip.is_multicast or ip.is_unspecified:
        return False
    return any(ip.version == net.version and ip in net for net in _ALLOWED_NETWORKS)


def validate_target(text: str, resolver: Callable = socket.getaddrinfo) -> ScanTarget:
    """Accept one IP address or one host name that resolves only to loopback/private addresses. Otherwise raise InputError."""
    raw = (text or "").strip()
    if not raw:
        raise InputError("Enter a target: one IP address on your own computer or network, such as 127.0.0.1 or 192.168.1.10.")
    if any(ch in raw for ch in " ,;/*%\t\r\n") or raw.startswith("-") or ".." in raw:
        raise InputError("Only a single IP address or computer name is allowed. Lists, ranges, wildcards and CIDR blocks (for example 192.168.1.0/24) are not supported.")
    if len(raw) > 253:
        raise InputError("That target is too long.")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not _allowed(ip):
            raise InputError("This address is not allowed. CyberGuard only scans loopback (127.x), private (10.x, 172.16-31.x, 192.168.x) "
                             "and link-local addresses, never addresses on the public internet.")
        return ScanTarget(raw, str(ip), ip.is_loopback)
    if all(c in "0123456789.-:" for c in raw):
        raise InputError("That is not a single valid IP address. Ranges (for example 192.168.1.1-20), partial addresses and lists are not supported.")
    # a name: it must be made of letters, digits, dots and hyphens, and must resolve only to allowed addresses
    if not all(c.isalnum() or c in ".-_" for c in raw) or raw.replace(".", "").isdigit():
        raise InputError("That is not a valid IP address or computer name. Use a single IP such as 192.168.1.10 or a name such as localhost.")
    try:
        infos = resolver(raw, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        raise InputError("That name could not be resolved on this computer or network. Use an IP address instead.") from None
    addresses: list[ipaddress._BaseAddress] = []
    for info in infos:
        try:
            candidate = ipaddress.ip_address(str(info[4][0]).split("%")[0])
        except (ValueError, IndexError):
            continue
        addresses.append(candidate)
    if not addresses:
        raise InputError("That name did not resolve to an address.")
    if not all(_allowed(a) for a in addresses):
        raise InputError("That name points to an address outside your own network, so it will not be scanned. "
                         "CyberGuard only scans loopback, private and link-local addresses.")
    # prefer IPv4 for predictability
    chosen = next((a for a in addresses if a.version == 4), addresses[0])
    return ScanTarget(raw, str(chosen), chosen.is_loopback)


def parse_ports(text: str, *, max_ports: int = MAX_PORTS) -> tuple[int, ...]:
    """'80, 443, 8000-8010' -> sorted unique ports. At most `max_ports` ports, each 1-65535."""
    raw = (text or "").strip()
    if not raw:
        raise InputError("Enter the ports to check, for example 22,80,443 or 8000-8010, or use the common ports.")
    ports: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise InputError("There is an empty entry in the port list (check for a double comma).")
        if "-" in part:
            bits = [b.strip() for b in part.split("-")]
            if len(bits) != 2 or not all(b.isdigit() for b in bits):
                raise InputError(f"'{part[:20]}' is not a valid port range. Use the form 8000-8010.")
            start, end = int(bits[0]), int(bits[1])
            if start > end:
                raise InputError(f"The range {part} is backwards. Write the smaller port first.")
            if end - start + 1 > max_ports:
                raise InputError(f"At most {max_ports} ports can be checked at a time.")
            numbers = range(start, end + 1)
        else:
            if not part.isdigit():
                raise InputError(f"'{part[:20]}' is not a port number.")
            numbers = [int(part)]
        for n in numbers:
            if not 1 <= n <= 65535:
                raise InputError("Ports must be between 1 and 65535.")
            ports.add(n)
            if len(ports) > max_ports:
                raise InputError(f"At most {max_ports} ports can be checked at a time.")
    return tuple(sorted(ports))


class PortScanner:
    def __init__(self, socket_module=socket, *, timeout: float = TIMEOUT_SECONDS, concurrency: int = MAX_CONCURRENCY):
        self._socket = socket_module
        self._timeout = min(float(timeout), TIMEOUT_SECONDS)
        self._concurrency = max(1, min(int(concurrency), MAX_CONCURRENCY))

    def check_port(self, address: str, port: int) -> str:
        family = self._socket.AF_INET6 if ":" in address else self._socket.AF_INET
        sock = self._socket.socket(family, self._socket.SOCK_STREAM)
        try:
            sock.settimeout(self._timeout)
            code = sock.connect_ex((address, port))
        except TimeoutError:
            return FILTERED
        except OSError:
            return FILTERED
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if code == 0:
            return OPEN
        return CLOSED if code in (errno.ECONNREFUSED, 10061) else FILTERED  # 10061 = Windows "connection refused"

    def scan(self, target: ScanTarget, ports: tuple[int, ...], token: CancelToken,
             progress: Callable[[str], None] = lambda _t: None) -> tuple[PortResult, ...]:
        if len(ports) > MAX_PORTS:
            raise InputError(f"At most {MAX_PORTS} ports can be checked at a time.")
        results: dict[int, str] = {}
        pending = list(ports)
        total = len(ports)
        pool = ThreadPoolExecutor(max_workers=self._concurrency)
        running: dict = {}
        try:
            while pending or running:
                token.raise_if_cancelled()
                while pending and len(running) < self._concurrency:
                    port = pending.pop(0)
                    running[pool.submit(self.check_port, target.address, port)] = port
                done, _ = wait(list(running), timeout=0.2, return_when=FIRST_COMPLETED)
                for future in done:
                    port = running.pop(future)
                    results[port] = future.result()
                progress(f"Checked {len(results)} of {total} ports...")
        except BaseException:
            # Cancelled or failed: start nothing new and return at once; attempts already in flight end by themselves (within the timeout).
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown(wait=True)
        return tuple(PortResult(p, results[p], SERVICE_NAMES.get(p, "")) for p in sorted(results))
