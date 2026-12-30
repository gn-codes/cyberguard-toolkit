"""Small key/value settings. Only known keys are accepted, so nothing sensitive can be stored by accident."""
from __future__ import annotations

from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import utc_now_iso
from cyberguard.repository.settings_repo import SettingsRepository

ALLOWED_KEYS = frozenset({"first_run_at", "last_start_at", "last_version"})
MAX_VALUE_LENGTH = 200


class SettingsService:
    def __init__(self, repo: SettingsRepository):
        self._repo = repo

    def get(self, key: str) -> str | None:
        return self._repo.get(key)

    def set(self, key: str, value: str) -> None:
        if key not in ALLOWED_KEYS:
            raise ValueError(f"Unknown setting: {key!r}")
        self._repo.set(key, sanitize_text(value, MAX_VALUE_LENGTH), utc_now_iso())

    def record_start(self, version: str) -> None:
        if self.get("first_run_at") is None:
            self.set("first_run_at", utc_now_iso())
        self.set("last_start_at", utc_now_iso())
        self.set("last_version", version)
