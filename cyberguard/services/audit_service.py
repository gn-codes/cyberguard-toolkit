"""Runs a Security Audit: read or take the policy values -> evaluate -> store -> log. Read-only with respect to Windows, and
it never asks for or stores a password: a policy is numbers and yes/no answers.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cyberguard.analyzers.password_policy import ENTERED, LOCAL, AuditEvaluation, evaluate_entered, evaluate_local
from cyberguard.analyzers.security_config import FAIL, WARNING
from cyberguard.collectors.password_policy_collector import PasswordPolicyCollector, PolicyValues
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.models import AssessmentStatus, Module, Outcome
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.audit_repo import SOURCE_ENTERED, SOURCE_LOCAL, AuditRepository
from cyberguard.repository.config_repo import ConfigRepository
from cyberguard.services.activity_service import ActivityService

RANGES = {"min_length": 128, "max_age_days": 999, "min_age_days": 999, "history_count": 999, "lockout_threshold": 999,
          "lockout_minutes": 99999, "max_length_allowed": 9999}
LABELS = {"min_length": "Minimum password length", "max_age_days": "Maximum password age", "min_age_days": "Minimum password age",
          "history_count": "Password history", "lockout_threshold": "Account lockout threshold", "lockout_minutes": "Account lockout duration",
          "max_length_allowed": "Longest password allowed"}


@dataclass(frozen=True)
class AuditRun:
    assessment_id: int
    started_at: str
    captured_at: str
    status: str
    source: str
    summary: str
    evaluation: AuditEvaluation


@dataclass(frozen=True)
class ConfigContext:
    """What the latest Security Configuration check found, read from the database. Nothing is checked again here."""

    available: bool
    checked_at: str
    attention: tuple[tuple[str, str], ...]  # (check name, result)
    total: int


def build_summary(ev: AuditEvaluation, source: str) -> str:
    where = "the policy of this computer" if source == LOCAL else "the policy you entered"
    text = (f"Assessed {where}: {ev.count('Pass')} passed, {ev.count(FAIL, WARNING)} need attention, "
            f"{ev.count('Unavailable', 'Permission required')} could not be checked.")
    return sanitize_text(" ".join([text, *ev.notes]), 900)


def check_values(values: PolicyValues) -> None:
    """Refuses nonsense numbers with a message the user can act on."""
    if values.known_count() == 0:
        raise InputError("Enter at least one value to assess.")
    for field_name, limit in RANGES.items():
        v = getattr(values, field_name)
        if v is not None and not 0 <= v <= limit:
            raise InputError(f"{LABELS[field_name]} must be between 0 and {limit}.")


class AuditService:
    def __init__(self, collector: PasswordPolicyCollector, repo: AuditRepository, config_repo: ConfigRepository, activity: ActivityService):
        self.collector = collector
        self.repo = repo
        self._config_repo = config_repo
        self._activity = activity

    def run_local(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> AuditRun:
        started = utc_now_iso()
        self._activity.log("audit_started", Module.AUDIT, Outcome.INFO, SOURCE_LOCAL)
        try:
            reading = self.collector.collect(token, progress)
            token.raise_if_cancelled()
            evaluation = evaluate_local(reading)
            run = self._store(started, reading.captured_at, SOURCE_LOCAL, LOCAL, evaluation)
        except JobCancelled:
            self._activity.log("audit_cancelled", Module.AUDIT, Outcome.CANCELLED, "Nothing was saved.")
            raise
        except Exception as exc:
            self._activity.log("audit_failed", Module.AUDIT, Outcome.FAILURE, type(exc).__name__)
            raise
        self._log_done(run)
        return run

    def assess_entered(self, values: PolicyValues) -> AuditRun:
        """A policy the person describes. Quick: no Windows query is made."""
        check_values(values)
        started = utc_now_iso()
        try:
            run = self._store(started, started, SOURCE_ENTERED, ENTERED, evaluate_entered(values))
        except Exception as exc:
            self._activity.log("audit_failed", Module.AUDIT, Outcome.FAILURE, type(exc).__name__)
            raise
        self._log_done(run)
        return run

    def config_context(self) -> ConfigContext:
        stored = self._config_repo.latest()
        if stored is None:
            return ConfigContext(False, "", (), 0)
        attention = tuple((c.name, c.result) for c in stored.checks if c.result in (FAIL, WARNING))
        return ConfigContext(True, stored.completed_at or stored.started_at, attention, len(stored.checks))

    def _log_done(self, run: AuditRun) -> None:
        self._activity.log("audit_completed", Module.AUDIT, Outcome.SUCCESS,
                           f"{run.source}; {run.status}; {run.evaluation.count(FAIL, WARNING)} to review")

    def _store(self, started: str, captured: str, source: str, kind: str, ev: AuditEvaluation) -> AuditRun:
        status = AssessmentStatus.PARTIAL.value if ev.partial else AssessmentStatus.COMPLETED.value
        summary = build_summary(ev, kind)
        checks = [(c.name, c.result, c.severity.value, sanitize_text(c.evidence, 500), sanitize_text(c.recommendation, 800)) for c in ev.checks]
        findings = [(f.module, sanitize_text(f.title, 200), sanitize_text(f.description, 500), f.severity.value, sanitize_text(f.evidence, 500),
                     sanitize_text(f.recommendation, 800), captured, f.confidence.value, sanitize_text(f.limitations, 500)) for f in ev.findings]
        aid = self.repo.save_run(started_at=started, completed_at=utc_now_iso(), status=status, source=source, summary=summary,
                                 checked_at=captured, checks=checks, findings=findings)
        return AuditRun(aid, started, captured, status, source, summary, ev)
