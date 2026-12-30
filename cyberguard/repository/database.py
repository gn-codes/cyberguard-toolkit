"""SQLite access: short-lived connections (safe to use from worker threads) and versioned migrations.

Rules enforced here:
  * Only parameterised queries are used elsewhere; no SQL is built from user input.
  * An existing database is never deleted or overwritten. Before an upgrade it is copied to the backups folder.
  * A database written by a newer version of CyberGuard is refused instead of being modified.
"""
from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Iterator

from cyberguard.core.errors import DatabaseInitError, MigrationError

_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")


@dataclass(frozen=True)
class Migration:
    number: int
    name: str
    sql: str


@dataclass(frozen=True)
class MigrationReport:
    created: bool
    old_version: int
    new_version: int
    backup_file: Path | None


def load_migrations(directory: Path | None = None) -> list[Migration]:
    """Read NNNN_name.sql files in order. The numbers must run 1, 2, 3 ... without gaps."""
    if directory is None:
        folder = resources.files("cyberguard.repository").joinpath("migrations")
        items = [(entry.name, entry.read_text(encoding="utf-8")) for entry in folder.iterdir() if entry.name.endswith(".sql")]
    else:
        items = [(p.name, p.read_text(encoding="utf-8")) for p in Path(directory).glob("*.sql")]
    migrations: list[Migration] = []
    for name, sql in sorted(items):
        match = _MIGRATION_NAME.match(name)
        if not match:
            raise MigrationError(f"Unexpected migration file name: {name}")
        migrations.append(Migration(int(match.group(1)), name, sql))
    for expected, migration in enumerate(migrations, start=1):
        if migration.number != expected:
            raise MigrationError("Migration files must be numbered 0001, 0002, ... without gaps.")
    return migrations


class Database:
    def __init__(self, db_file: Path, backup_dir: Path | None = None, migrations_dir: Path | None = None):
        self.db_file = Path(db_file)
        self.backup_dir = Path(backup_dir) if backup_dir else self.db_file.parent / "backups"
        self.migrations_dir = migrations_dir

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_file, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def schema_version(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])

    def initialize(self) -> MigrationReport:
        migrations = load_migrations(self.migrations_dir)
        latest = migrations[-1].number if migrations else 0
        existed = self.db_file.exists() and self.db_file.stat().st_size > 0
        try:
            with self.connect() as conn:
                current = int(conn.execute("PRAGMA user_version").fetchone()[0])
                if existed and conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise DatabaseInitError(self._unreadable_message(), detail="quick_check failed")
        except sqlite3.DatabaseError as exc:
            raise DatabaseInitError(self._unreadable_message(), detail=str(exc)) from exc

        if current > latest:
            raise DatabaseInitError(
                f"The database was created by a newer version of CyberGuard (schema {current}, this version knows {latest}).\n\n"
                f"File: {self.db_file}\n\nThe file was not changed. Use the newer CyberGuard version, or move the file away.",
            )

        pending = [m for m in migrations if m.number > current]
        backup = self._backup(current, latest) if pending and existed and current > 0 else None
        for migration in pending:
            self._apply(migration)
        return MigrationReport(created=not existed, old_version=current, new_version=max(current, latest), backup_file=backup)

    # -- internals -------------------------------------------------------------------------------------------------
    def _unreadable_message(self) -> str:
        return (
            f"CyberGuard could not open its database:\n{self.db_file}\n\n"
            "The file may be damaged or may not be a CyberGuard database. It was NOT changed or deleted. "
            "Move or rename the file and start CyberGuard again to create a new, empty database."
        )

    def _backup(self, old: int, new: int) -> Path:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        target = self.backup_dir / f"cyberguard-before-v{new}-{datetime.now():%Y%m%d-%H%M%S}.db"
        source = sqlite3.connect(self.db_file)
        try:
            destination = sqlite3.connect(target)
            try:
                source.backup(destination)
            finally:
                destination.close()
        finally:
            source.close()
        return target

    def _apply(self, migration: Migration) -> None:
        conn = sqlite3.connect(self.db_file, timeout=10)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(f"BEGIN;\n{migration.sql}\nPRAGMA user_version = {int(migration.number)};\nCOMMIT;")
        except sqlite3.Error as exc:
            conn.rollback()
            raise MigrationError(
                f"Updating the database to schema {migration.number} failed and was rolled back. Your existing data was not changed.",
                detail=str(exc),
            ) from exc
        finally:
            conn.close()
