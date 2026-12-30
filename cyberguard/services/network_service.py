"""Network Assessment and Port Scan runs: collect -> evaluate -> store -> log. Read-only for the computer; the port scan
only makes TCP connection attempts to the single, validated target."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cyberguard.analyzers.health import FindingDraft
from cyberguard.analyzers.network import MODULE, SENSITIVE_LISTENERS, NetworkEvaluation, evaluate_connections
from cyberguard.collectors.network_collector import NetworkCollector, NetworkSample
from cyberguard.collectors.port_scanner import CLOSED, FILTERED, OPEN, PortScanner, ScanReport, parse_ports, validate_target
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import AssessmentStatus, Confidence, Module, Outcome, Severity
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.network_repo import NetworkRepository
from cyberguard.services.activity_service import ActivityService


@dataclass(frozen=True)
class NetworkRun:
    assessment_id: int
    status: str
    summary: str
    sample: NetworkSample
    evaluation: NetworkEvaluation


@dataclass(frozen=True)
class ScanRun:
    assessment_id: int
    summary: str
    report: ScanReport
    findings: tuple[FindingDraft, ...]


def _row(f: FindingDraft, detected_at: str) -> tuple:
    return (f.module, sanitize_text(f.title, 200), sanitize_text(f.description, 500), f.severity.value, sanitize_text(f.evidence, 500),
            sanitize_text(f.recommendation, 800), detected_at, f.confidence.value, sanitize_text(f.limitations, 500))


class NetworkService:
    def __init__(self, collector: NetworkCollector, repo: NetworkRepository, activity: ActivityService):
        self.collector = collector
        self.repo = repo
        self._activity = activity

    def run_assessment(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> NetworkRun:
        started = utc_now_iso()
        self._activity.log("network_assessment_started", Module.NETWORK, Outcome.INFO)
        try:
            sample = self.collector.collect(token, progress)
            token.raise_if_cancelled()
            conns = sample.connections.data.connections if sample.connections.data else ()
            evaluation = evaluate_connections(conns)
            partial = not (sample.adapters.status.has_data and sample.connections.status.has_data)
            status = AssessmentStatus.PARTIAL.value if partial else AssessmentStatus.COMPLETED.value
            summary = self._summary(sample, evaluation)
            rows = [{"proto": c.protocol, "state": c.state, "laddr": c.local_addr, "lport": c.local_port, "raddr": c.remote_addr,
                     "rport": c.remote_port, "process": sanitize_text(c.process, 120), "note": "; ".join(evaluation.flags.get(i, []))}
                    for i, c in enumerate(conns)]
            aid = self.repo.save_assessment(started_at=started, completed_at=utc_now_iso(), status=status, summary=summary,
                                            captured_at=sample.captured_at, connections=rows,
                                            findings=[_row(f, sample.captured_at) for f in evaluation.findings])
        except JobCancelled:
            self._activity.log("network_assessment_cancelled", Module.NETWORK, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except Exception as exc:
            self._activity.log("network_assessment_failed", Module.NETWORK, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("network_assessment_completed", Module.NETWORK, Outcome.SUCCESS,
                           f"{len(conns)} connections; {len(evaluation.findings)} finding(s)")
        return NetworkRun(aid, status, summary, sample, evaluation)

    @staticmethod
    def _summary(sample: NetworkSample, ev: NetworkEvaluation) -> str:
        parts = []
        if sample.adapters.data:
            up = sum(1 for a in sample.adapters.data if a.is_up)
            parts.append(f"{up} of {len(sample.adapters.data)} adapters up.")
        else:
            parts.append(f"Adapters: {sample.adapters.message}")
        if sample.connections.data:
            parts.append(f"{ev.counts['total']} connections ({ev.counts['listening']} listening, {ev.counts['established']} established).")
        else:
            parts.append(f"Connections: {sample.connections.message}")
        parts.append(f"{len(ev.findings)} potential finding(s).")
        if sample.connections.status.value == "partial" and sample.connections.message:
            parts.append(sample.connections.message)
        return sanitize_text(" ".join(parts), 900)


class PortScanService:
    def __init__(self, scanner: PortScanner, repo: NetworkRepository, activity: ActivityService, resolver=None):
        self.scanner = scanner
        self.repo = repo
        self._activity = activity
        self._resolver = resolver

    def run_scan(self, target_text: str, ports_text: str, authorized: bool, token: CancelToken,
                 progress: Callable[[str], None] = lambda _t: None) -> ScanRun:
        if not authorized:
            self._activity.log("port_scan_refused", Module.NETWORK, Outcome.SKIPPED, "Authorization was not confirmed.")
            raise InputError("Confirm that you own this computer or network, or have permission to test it, before scanning.")
        try:
            kwargs = {"resolver": self._resolver} if self._resolver else {}
            target = validate_target(target_text, **kwargs)
            ports = parse_ports(ports_text)
        except InputError as exc:
            self._activity.log("port_scan_refused", Module.NETWORK, Outcome.SKIPPED, exc.user_message[:120])
            raise
        started = utc_now_iso()
        self._activity.log("port_scan_started", Module.NETWORK, Outcome.INFO, f"{target.address}; {len(ports)} port(s)")
        try:
            progress(f"Checking {len(ports)} port(s) on {target.address}...")
            results = self.scanner.scan(target, ports, token, progress)
            token.raise_if_cancelled()
            report = ScanReport(target, ports, results, started, utc_now_iso())
            findings = tuple(self._findings(report))
            summary = self._summary(report)
            aid = self.repo.save_scan(
                target=target.address, ports_text=sanitize_text(ports_text, 300), started_at=started, completed_at=report.completed_at,
                status=AssessmentStatus.COMPLETED.value, summary=summary, results=[(r.port, r.state, r.service) for r in results],
                findings=[_row(f, report.completed_at) for f in findings])
        except JobCancelled:
            self._activity.log("port_scan_cancelled", Module.NETWORK, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except Exception as exc:
            self._activity.log("port_scan_failed", Module.NETWORK, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("port_scan_completed", Module.NETWORK, Outcome.SUCCESS,
                           f"{target.address}; {sum(1 for r in results if r.state == OPEN)} open of {len(results)}")
        return ScanRun(aid, summary, report, findings)

    @staticmethod
    def _summary(report: ScanReport) -> str:
        n = {s: sum(1 for r in report.results if r.state == s) for s in (OPEN, CLOSED, FILTERED)}
        return (f"Target {report.target.address}: {len(report.results)} port(s) checked - {n[OPEN]} open, {n[CLOSED]} closed, "
                f"{n[FILTERED]} no answer (filtered or timed out).")

    @staticmethod
    def _findings(report: ScanReport) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        where = "this computer" if report.target.is_loopback else report.target.address
        for r in report.results:
            if r.state != OPEN:
                continue
            known = SENSITIVE_LISTENERS.get(r.port)
            name = r.service or "unknown service"
            if known:
                service, severity, _confidence, why = known
                out.append(FindingDraft(MODULE, f"Port {r.port} ({service}) is open on {where}", why, severity,
                                        f"A TCP connection to {report.target.address}:{r.port} succeeded.",
                                        "If you do not need this service, turn it off at the program that provides it. If you do, restrict who can reach it. "
                                        "CyberGuard does not change anything.", Confidence.HIGH,
                                        "Only shows what answers from where this scan ran; it does not test the service itself or its passwords."))
            else:
                out.append(FindingDraft(MODULE, f"Port {r.port} ({name}) is open on {where}", "A service accepted a connection.", Severity.INFO,
                                        f"A TCP connection to {report.target.address}:{r.port} succeeded.",
                                        "Check that you know which program uses this port.", Confidence.HIGH,
                                        "TCP connect check only; no information about the service itself was collected."))
        out.sort(key=lambda f: f.severity.rank, reverse=True)
        return out
