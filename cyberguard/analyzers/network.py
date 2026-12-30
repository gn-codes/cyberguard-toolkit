"""Offline rules that point at connections worth a second look. See docs/NETWORK.md for every rule and its limits.

These are leads, not verdicts: every finding is labelled "Potential", states its confidence and limitations, and gives
advice only. No online reputation lookups are made.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from cyberguard.analyzers.health import FindingDraft
from cyberguard.collectors.network_collector import (ESTABLISHED, LISTENING, SYN_SENT, UNKNOWN_PROCESS, ConnectionReading,
                                                     is_loopback, is_private_or_local, is_wildcard)
from cyberguard.core.models import Confidence, Severity

MODULE = "Network Security"

MANY_REMOTES_THRESHOLD = 50  # distinct remote addresses from one process
MANY_SYN_SENT_THRESHOLD = 20  # connection attempts that have not completed

# port -> (service, severity, confidence, why it matters)
SENSITIVE_LISTENERS: dict[int, tuple[str, Severity, Confidence, str]] = {
    23: ("Telnet", Severity.HIGH, Confidence.MEDIUM, "Telnet sends everything, including passwords, without encryption."),
    21: ("FTP", Severity.MEDIUM, Confidence.MEDIUM, "FTP normally sends logins without encryption."),
    3389: ("Remote Desktop (RDP)", Severity.MEDIUM, Confidence.MEDIUM, "Remote Desktop reachable from the network is a common attack target."),
    5900: ("VNC", Severity.MEDIUM, Confidence.MEDIUM, "VNC remote screen sharing is often weakly protected."),
    5985: ("WinRM (HTTP)", Severity.LOW, Confidence.LOW, "Windows remote management is reachable from the network."),
    5986: ("WinRM (HTTPS)", Severity.LOW, Confidence.LOW, "Windows remote management is reachable from the network."),
    1433: ("SQL Server", Severity.MEDIUM, Confidence.MEDIUM, "A database reachable from the network should be intentional."),
    3306: ("MySQL", Severity.MEDIUM, Confidence.MEDIUM, "A database reachable from the network should be intentional."),
    5432: ("PostgreSQL", Severity.MEDIUM, Confidence.MEDIUM, "A database reachable from the network should be intentional."),
    27017: ("MongoDB", Severity.MEDIUM, Confidence.MEDIUM, "A database reachable from the network should be intentional."),
    6379: ("Redis", Severity.MEDIUM, Confidence.MEDIUM, "Redis is often run without a password."),
    135: ("Windows RPC", Severity.INFO, Confidence.LOW, "Present on most Windows PCs; only a concern on an untrusted network."),
    139: ("NetBIOS", Severity.INFO, Confidence.LOW, "Present on most Windows PCs; only a concern on an untrusted network."),
    445: ("SMB file sharing", Severity.INFO, Confidence.LOW, "Present on most Windows PCs; only a concern on an untrusted network."),
}

# Default ports of well-known remote-access tools. Many legitimate programs use them too, so confidence is low.
BACKDOOR_DEFAULT_PORTS = {4444: "Metasploit default", 31337: "classic backdoor port", 12345: "NetBus"}
CLEARTEXT_REMOTE_PORTS = {23: "Telnet", 21: "FTP"}


@dataclass
class NetworkEvaluation:
    findings: list[FindingDraft] = field(default_factory=list)
    flags: dict[int, list[str]] = field(default_factory=dict)  # connection index -> short rule titles
    counts: dict[str, int] = field(default_factory=dict)


def _flag(flags: dict[int, list[str]], index: int, text: str) -> None:
    flags.setdefault(index, []).append(text)


def evaluate_connections(connections: tuple[ConnectionReading, ...] | list[ConnectionReading]) -> NetworkEvaluation:
    ev = NetworkEvaluation()
    listeners = established = 0
    seen_listener: set[tuple[int, str, str]] = set()
    remote_sets: dict[str, set[str]] = defaultdict(set)
    syn_sent = 0
    backdoor_seen: set[tuple[int, str]] = set()
    cleartext_seen: set[tuple[int, str]] = set()
    unknown_public = 0
    unknown_examples: list[str] = []

    for i, c in enumerate(connections):
        if c.state == LISTENING:
            listeners += 1
        if c.state == ESTABLISHED:
            established += 1
        if c.state == SYN_SENT:
            syn_sent += 1

        # R1: sensitive service listening beyond this computer
        exposed = c.state == LISTENING or (c.protocol == "UDP" and not c.remote_addr)
        if exposed and not is_loopback(c.local_addr) and c.local_port in SENSITIVE_LISTENERS and c.protocol == "TCP":
            service, severity, confidence, why = SENSITIVE_LISTENERS[c.local_port]
            key = (c.local_port, c.protocol, c.process)
            _flag(ev.flags, i, f"{service} listening")
            if key not in seen_listener:
                seen_listener.add(key)
                where = "all network interfaces" if is_wildcard(c.local_addr) else c.local_addr
                ev.findings.append(FindingDraft(
                    MODULE, f"Potential exposure: {service} (port {c.local_port}) is listening",
                    why, severity,
                    f"{c.protocol} port {c.local_port} is open on {where}; process: {c.process}.",
                    "If you do not use this service, turn it off from the program or Windows feature that provides it. "
                    "If you do use it, make sure only trusted networks can reach it (Windows Firewall rules, strong sign-in). "
                    "CyberGuard does not change anything.",
                    confidence,
                    "A listening port shows that a service accepts connections, not that it can be reached from the internet "
                    "(your router and firewall may block it).",
                ))

        if c.state == ESTABLISHED and c.remote_addr and not is_private_or_local(c.remote_addr):
            remote_sets[c.process].add(c.remote_addr)
            # R2: well-known backdoor default ports
            if c.remote_port in BACKDOOR_DEFAULT_PORTS:
                _flag(ev.flags, i, f"remote port {c.remote_port}")
                key = (c.remote_port, c.process)
                if key not in backdoor_seen:
                    backdoor_seen.add(key)
                    ev.findings.append(FindingDraft(
                        MODULE, f"Potential suspicious connection to port {c.remote_port}",
                        f"Port {c.remote_port} is the default of a {BACKDOOR_DEFAULT_PORTS[c.remote_port]}.",
                        Severity.MEDIUM,
                        f"{c.process} (PID {c.pid}) is connected to {c.remote_addr}:{c.remote_port}.",
                        "Check that you know and trust the program named above and what it is connected to. If you do not recognise it, "
                        "run a scan with your security software and consider disconnecting the computer from the network until you know.",
                        Confidence.LOW,
                        "Some legitimate software also uses this port number; the destination is not looked up online.",
                    ))
            # R3: cleartext protocols to a public address
            if c.remote_port in CLEARTEXT_REMOTE_PORTS:
                _flag(ev.flags, i, f"cleartext {CLEARTEXT_REMOTE_PORTS[c.remote_port]}")
                key = (c.remote_port, c.process)
                if key not in cleartext_seen:
                    cleartext_seen.add(key)
                    ev.findings.append(FindingDraft(
                        MODULE, f"Potential insecure connection: {CLEARTEXT_REMOTE_PORTS[c.remote_port]} to a public address",
                        "This protocol is not encrypted, so what is sent can be read on the way.",
                        Severity.LOW, f"{c.process} (PID {c.pid}) is connected to {c.remote_addr}:{c.remote_port}.",
                        "Use an encrypted alternative (SFTP/FTPS instead of FTP, SSH instead of Telnet) where you can.",
                        Confidence.MEDIUM, "The connection may be to a service you chose knowingly.",
                    ))
            # R6: process could not be identified
            if c.process == UNKNOWN_PROCESS:
                unknown_public += 1
                if len(unknown_examples) < 3:
                    unknown_examples.append(f"{c.remote_addr}:{c.remote_port}")

    # R4: one process talking to very many different public addresses
    for process, remotes in remote_sets.items():
        if len(remotes) >= MANY_REMOTES_THRESHOLD and process != UNKNOWN_PROCESS:
            ev.findings.append(FindingDraft(
                MODULE, "Potential unusual activity: one program has many connections",
                "A single program is connected to many different public addresses at once.", Severity.LOW,
                f"{process} has established connections to {len(remotes)} different public addresses (limit {MANY_REMOTES_THRESHOLD}).",
                "Web browsers, download managers and peer-to-peer programs do this normally. If this program should not, check what it is.",
                Confidence.LOW, "Counts only the moment of the snapshot; no knowledge of what the connections carry.",
            ))
    # R5: many connection attempts waiting
    if syn_sent >= MANY_SYN_SENT_THRESHOLD:
        ev.findings.append(FindingDraft(
            MODULE, "Potential unusual activity: many connection attempts waiting",
            "Many outgoing connections are waiting for an answer. This can mean a network problem or a program probing many hosts.",
            Severity.LOW, f"{syn_sent} connections are in the 'Syn sent' state (limit {MANY_SYN_SENT_THRESHOLD}).",
            "Run the assessment again in a minute. If it persists, check which programs are active.",
            Confidence.LOW, "Short-lived and common during normal browsing or when the network is slow.",
        ))
    if unknown_public:
        ev.findings.append(FindingDraft(
            MODULE, "Connections from programs that could not be identified",
            "Windows would not tell a standard account which program owns some connections to public addresses.", Severity.INFO,
            f"{unknown_public} connection(s) to public addresses have an unknown owner (for example {', '.join(unknown_examples)}).",
            "This is common for system services. CyberGuard did not ask for administrator rights, so it cannot name them.",
            Confidence.LOW, "Not a sign of a problem by itself.",
        ))

    ev.findings.sort(key=lambda f: f.severity.rank, reverse=True)
    ev.counts = {"total": len(connections), "listening": listeners, "established": established}
    return ev
