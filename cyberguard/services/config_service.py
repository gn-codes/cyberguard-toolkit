"""Runs a Security Configuration assessment: collect -> evaluate -> store -> log. Read-only with respect to Windows:
it reads settings and startup entries and never changes, removes or disables anything.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable

from cyberguard.analyzers.security_config import FAIL, WARNING, ConfigEvaluation, evaluate
from cyberguard.collectors.security_config_collector import ConfigSample, SecurityConfigCollector, StartupEntry, StartupReading
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import AssessmentStatus, Module, Outcome, Severity
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.config_repo import ConfigRepository, pack_startup
from cyberguard.services.activity_service import ActivityService


@dataclass(frozen=True)
class ConfigRun:
    assessment_id: int
    started_at: str
    status: str
    summary: str
    sample: ConfigSample
    evaluation: ConfigEvaluation


def build_summary(ev: ConfigEvaluation) -> str:
    flagged = sum(1 for r in ev.startup if r.severity.rank >= Severity.LOW.rank)
    parts = [f"{ev.count('Pass')} check(s) passed, {ev.count(FAIL, WARNING)} need attention, "
             f"{ev.count('Unavailable', 'Permission required')} could not be checked.",
             f"{len(ev.startup)} startup entr{'y' if len(ev.startup) == 1 else 'ies'}, {flagged} flagged as potentially unusual."]
    if not ev.baseline_known:
        parts.append("First check: nothing to compare startup entries with yet.")
    parts.extend(ev.notes)
    return sanitize_text(" ".join(parts), 900)


def _clean(reading: StartupReading) -> StartupReading:
    """Entries are cleaned before they are compared or stored, so the same entry always looks the same."""
    entries = tuple(StartupEntry(e.location, sanitize_text(e.name, 150), sanitize_text(e.command, 300)) for e in reading.entries)
    return replace(reading, entries=entries)


class ConfigService:
    def __init__(self, collector: SecurityConfigCollector, repo: ConfigRepository, activity: ActivityService):
        self.collector = collector
        self.repo = repo
        self._activity = activity

    def run(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> ConfigRun:
        started = utc_now_iso()
        self._activity.log("config_assessment_started", Module.CONFIG, Outcome.INFO)
        try:
            sample = self.collector.collect(token, progress)
            token.raise_if_cancelled()
            sample = replace(sample, startup=_clean(sample.startup))
            evaluation = evaluate(sample, self.repo.latest_startup_keys())
            status = AssessmentStatus.PARTIAL.value if evaluation.partial else AssessmentStatus.COMPLETED.value
            summary = build_summary(evaluation)
            aid = self._store(started, status, summary, sample, evaluation)
        except JobCancelled:
            self._activity.log("config_assessment_cancelled", Module.CONFIG, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except Exception as exc:
            self._activity.log("config_assessment_failed", Module.CONFIG, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("config_assessment_completed", Module.CONFIG, Outcome.SUCCESS,
                           f"{status}; {evaluation.count(FAIL, WARNING)} to review; {len(evaluation.startup)} startup entries")
        return ConfigRun(aid, started, status, summary, sample, evaluation)

    def _store(self, started: str, status: str, summary: str, sample: ConfigSample, ev: ConfigEvaluation) -> int:
        checks = [(c.name, c.result, c.severity.value, sanitize_text(c.evidence, 500), sanitize_text(c.recommendation, 800)) for c in ev.checks]
        startup = [(pack_startup(r.location, r.name, r.command), "Warning" if r.severity.rank >= Severity.LOW.rank else "Pass",
                    r.severity.value, sanitize_text(r.note, 500)) for r in ev.startup]
        detected = sample.captured_at
        findings = [(f.module, sanitize_text(f.title, 200), sanitize_text(f.description, 500), f.severity.value, sanitize_text(f.evidence, 500),
                     sanitize_text(f.recommendation, 800), detected, f.confidence.value, sanitize_text(f.limitations, 500)) for f in ev.findings]
        return self.repo.save_run(started_at=started, completed_at=utc_now_iso(), status=status, summary=summary, checked_at=detected,
                                  checks=checks, startup=startup, findings=findings)
