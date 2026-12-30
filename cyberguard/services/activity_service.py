"""Writes the sanitized activity log. Details never contain secrets: they are redacted and length-limited."""
from __future__ import annotations

from cyberguard.core.logging_setup import get_logger
from cyberguard.core.models import Module, Outcome
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.activity_repo import ActivityEntry, ActivityRepository

_log = get_logger("activity")


class ActivityService:
    def __init__(self, repo: ActivityRepository):
        self._repo = repo

    def log(self, action: str, module: Module, outcome: Outcome, details: str = "") -> None:
        # Passing the enums (not free text) means an invalid module/outcome is a programming error, caught early.
        module, outcome = Module(module), Outcome(outcome)
        clean_action = sanitize_text(action, 80)
        clean_details = sanitize_text(details)
        self._repo.add(clean_action, module.value, outcome.value, utc_now_iso(), clean_details)
        _log.info("%s | %s | %s | %s", module.value, clean_action, outcome.value, clean_details)

    def recent(self, limit: int = 10) -> list[ActivityEntry]:
        return self._repo.recent(limit)
