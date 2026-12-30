from __future__ import annotations

from cyberguard.core.models import Module, Outcome
from cyberguard.repository.maintenance_repo import MaintenanceRepository
from cyberguard.services.activity_service import ActivityService


class MaintenanceService:
    def __init__(self, repo: MaintenanceRepository, activity: ActivityService):
        self._repo = repo
        self._activity = activity

    def assessment_count(self) -> int:
        return self._repo.count_assessments()

    def clear_history(self) -> int:
        try:
            removed = self._repo.clear_assessments()
        except Exception as exc:
            self._activity.log("history_clear_failed", Module.CORE, Outcome.FAILURE, type(exc).__name__)
            raise
        self._activity.log("history_cleared", Module.CORE, Outcome.SUCCESS, f"{removed} assessment(s) removed")
        return removed
