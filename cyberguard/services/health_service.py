"""Runs a System Health assessment: collect -> evaluate -> store -> log. Read-only with respect to the computer."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cyberguard.analyzers.health import Evaluation, FindingDraft, evaluate
from cyberguard.collectors.system_collector import SystemCollector, SystemSample
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import AssessmentStatus, Module, Outcome
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.health_repo import HealthRepository
from cyberguard.services.activity_service import ActivityService


@dataclass(frozen=True)
class HealthRun:
    assessment_id: int
    started_at: str
    status: str  # Completed / Partial
    summary: str
    sample: SystemSample
    evaluation: Evaluation


def build_summary(sample: SystemSample, evaluation: Evaluation) -> str:
    parts = [f"Health: {evaluation.overall}."]
    if sample.cpu.data:
        parts.append(f"CPU {sample.cpu.data.percent:.1f}%.")
    if sample.memory.data:
        parts.append(f"Memory {sample.memory.data.percent:.1f}%.")
    if sample.storage.data:
        worst = max(sample.storage.data, key=lambda v: v.percent)
        parts.append(f"Fullest drive {worst.percent:.1f}%.")
    parts.append(f"{len(evaluation.findings)} finding(s).")
    parts.extend(evaluation.notes)
    return sanitize_text(" ".join(parts), 900)


class HealthService:
    def __init__(self, collector: SystemCollector, repo: HealthRepository, activity: ActivityService):
        self.collector = collector
        self.repo = repo
        self._activity = activity

    def run(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> HealthRun:
        started = utc_now_iso()
        self._activity.log("health_assessment_started", Module.HEALTH, Outcome.INFO)
        try:
            sample = self.collector.collect(token, progress)
            token.raise_if_cancelled()
            evaluation = evaluate(sample)
            status = AssessmentStatus.PARTIAL.value if evaluation.partial else AssessmentStatus.COMPLETED.value
            summary = build_summary(sample, evaluation)
            aid = self._store(started, status, summary, sample, evaluation)
        except JobCancelled:
            self._activity.log("health_assessment_cancelled", Module.HEALTH, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except Exception as exc:
            self._activity.log("health_assessment_failed", Module.HEALTH, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("health_assessment_completed", Module.HEALTH, Outcome.SUCCESS, f"{evaluation.overall}; {status}")
        return HealthRun(aid, started, status, summary, sample, evaluation)

    def _store(self, started: str, status: str, summary: str, sample: SystemSample, ev: Evaluation) -> int:
        cpu, mem = sample.cpu.data, sample.memory.data
        volumes = [{"m": v.mount, "f": v.fstype, "t": v.total, "u": v.used, "p": v.percent} for v in (sample.storage.data or ())]
        procs = [(p.pid, sanitize_text(p.name, 120), p.cpu_percent, p.memory_bytes)
                 for p in (sample.processes.data.top if sample.processes.data else ())]
        detected = sample.captured_at
        findings = [self._finding_row(f, detected) for f in ev.findings]
        return self.repo.save_run(
            started_at=started, completed_at=utc_now_iso(), status=status, summary=summary, captured_at=sample.captured_at,
            cpu_percent=cpu.percent if cpu else None, memory_total=mem.total if mem else None, memory_used=mem.used if mem else None,
            volumes=volumes, health_status=ev.overall, processes=procs, findings=findings,
        )

    @staticmethod
    def _finding_row(f: FindingDraft, detected_at: str) -> tuple:
        return (f.module, f.title, f.description, f.severity.value, f.evidence, f.recommendation, detected_at,
                f.confidence.value, f.limitations)
