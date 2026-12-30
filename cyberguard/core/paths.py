"""Where CyberGuard keeps its local data. Nothing is stored inside the project folder."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from cyberguard.core.errors import DataDirError

ENV_DATA_DIR = "CYBERGUARD_DATA_DIR"  # override, mainly for automated tests


@dataclass(frozen=True)
class AppPaths:
    data_dir: Path

    @property
    def db_file(self) -> Path:
        return self.data_dir / "cyberguard.db"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def log_file(self) -> Path:
        return self.log_dir / "cyberguard.log"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"


def default_data_dir() -> Path:
    override = os.environ.get(ENV_DATA_DIR, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "CyberGuard"
    return Path.home() / ".local" / "share" / "CyberGuard"  # only reached in automated test mode


def resolve_paths(data_dir: Path | None = None) -> AppPaths:
    return AppPaths(Path(data_dir) if data_dir else default_data_dir())


def ensure_dirs(paths: AppPaths) -> None:
    try:
        for folder in (paths.data_dir, paths.log_dir, paths.backup_dir):
            folder.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DataDirError(
            f"CyberGuard could not create its data folder:\n{paths.data_dir}\n\n"
            "Check that the location exists and that your account may write to it.",
            detail=str(exc),
        ) from exc
