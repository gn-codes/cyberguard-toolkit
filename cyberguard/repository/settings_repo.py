from __future__ import annotations

from cyberguard.repository.database import Database


class SettingsRepository:
    def __init__(self, db: Database):
        self._db = db

    def get(self, key: str) -> str | None:
        with self._db.connect() as conn:
            row = conn.execute("SELECT setting_value FROM app_settings WHERE setting_key = ?", (key,)).fetchone()
        return None if row is None else row["setting_value"]

    def set(self, key: str, value: str, updated_at: str) -> None:
        with self._db.connect() as conn:
            conn.execute(
                "INSERT INTO app_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at",
                (key, value, updated_at),
            )

    def all(self) -> dict[str, str]:
        with self._db.connect() as conn:
            rows = conn.execute("SELECT setting_key, COALESCE(setting_value, '') AS v FROM app_settings ORDER BY setting_key").fetchall()
        return {r["setting_key"]: r["v"] for r in rows}
