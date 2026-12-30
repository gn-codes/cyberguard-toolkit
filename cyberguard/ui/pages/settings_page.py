from __future__ import annotations

import platform as py_platform
import sqlite3
import sys

from PySide6 import QtCore
from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QMessageBox, QPushButton, QWidget

import PySide6

from cyberguard import APP_NAME, __version__
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, make_card, section_title
from cyberguard.ui.texts import LIMITATIONS, SAFETY_NOTICE


def _value_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


class SettingsPage(BasePage):
    history_cleared = Signal()

    def __init__(self, ctx, runner=None, parent=None):
        super().__init__("Settings / About", "Where CyberGuard keeps its data, which versions it runs on, and its safety rules.", parent)
        self._ctx = ctx
        self._runner = runner

        about_card, about_layout = make_card()
        about_layout.addWidget(section_title("About"))
        about_layout.addWidget(_value_label(
            f"{APP_NAME} {__version__} - a local-first defensive cybersecurity and IT assessment toolkit for Windows 11."))
        self.body.addWidget(about_card)

        data_card, data_layout = make_card()
        data_layout.addWidget(section_title("Local data"))
        self.data_form = QFormLayout()
        self.data_form.setLabelAlignment(QtCore.Qt.AlignmentFlag.AlignLeft)
        data_layout.addLayout(self.data_form)
        buttons = QWidget()
        row = QHBoxLayout(buttons)
        row.setContentsMargins(0, 4, 0, 0)
        self.open_button = QPushButton("Open data folder")
        self.open_button.clicked.connect(self.open_data_folder)
        self.copy_button = QPushButton("Copy diagnostics")
        self.copy_button.setToolTip("Copies versions and folder locations (no passwords, no assessment data) so you can paste them into a message.")
        self.copy_button.clicked.connect(self.copy_diagnostics)
        self.clear_button = QPushButton("Clear assessment history...")
        self.clear_button.setToolTip("Deletes saved assessments and their findings from this computer. The activity log is kept.")
        self.clear_button.clicked.connect(self.clear_history)
        row.addWidget(self.open_button)
        row.addWidget(self.copy_button)
        row.addWidget(self.clear_button)
        row.addStretch(1)
        data_layout.addWidget(buttons)
        self.copy_status = QLabel("")
        data_layout.addWidget(self.copy_status)
        self.body.addWidget(data_card)

        env_card, env_layout = make_card()
        env_layout.addWidget(section_title("Environment"))
        env_form = QFormLayout()
        for key, value in self._environment().items():
            env_form.addRow(key, _value_label(value))
        env_layout.addLayout(env_form)
        self.body.addWidget(env_card)

        safety_card, safety_layout = make_card()
        safety_layout.addWidget(section_title("Safety and authorization notice"))
        self.safety_label = _value_label(SAFETY_NOTICE)
        safety_layout.addWidget(self.safety_label)
        self.body.addWidget(safety_card)

        limits_card, limits_layout = make_card()
        limits_layout.addWidget(section_title("Limitations"))
        self.limits_label = _value_label(LIMITATIONS)
        limits_layout.addWidget(self.limits_label)
        self.body.addWidget(limits_card)

        self.finish_layout()
        self.refresh()

    def _environment(self) -> dict[str, str]:
        return {
            "System": self._ctx.platform.description,
            "Python": f"{py_platform.python_version()} ({py_platform.architecture()[0]})",
            "PySide6 / Qt": f"{PySide6.__version__} / {QtCore.qVersion()}",
            "SQLite": sqlite3.sqlite_version,
        }

    def refresh(self) -> None:
        ctx = self._ctx
        while self.data_form.rowCount():
            self.data_form.removeRow(0)
        rows = {
            "Data folder": str(ctx.paths.data_dir),
            "Database file": str(ctx.paths.db_file),
            "Log folder": str(ctx.paths.log_dir),
            "Backups folder": str(ctx.paths.backup_dir),
            "Database schema": f"v{ctx.db.schema_version()}",
            "First started": format_local(ctx.settings.get("first_run_at")),
            "This session started": format_local(ctx.settings.get("last_start_at")),
        }
        for key, value in rows.items():
            label = _value_label(value)
            self.data_form.addRow(key, label)
            label.show()  # widgets added after the page is visible are hidden by default

    def diagnostics_text(self) -> str:
        ctx = self._ctx
        lines = [f"{APP_NAME} {__version__}", *(f"{k}: {v}" for k, v in self._environment().items()),
                 f"Database schema: v{ctx.db.schema_version()}", f"Data folder: {ctx.paths.data_dir}",
                 f"Python executable: {sys.executable}"]
        return "\n".join(lines)

    def copy_diagnostics(self) -> None:
        QGuiApplication.clipboard().setText(self.diagnostics_text())
        self.copy_status.setText("Copied to the clipboard.")

    def confirm_clear(self, count: int) -> bool:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Clear assessment history")
        box.setText(f"Delete {count} saved assessment(s) and all their findings and measurements from this computer?")
        box.setInformativeText("This cannot be undone. The activity log, your settings and the database file itself are kept. "
                               "Nothing outside CyberGuard is touched.")
        yes = box.addButton("Delete history", QMessageBox.ButtonRole.DestructiveRole)
        no = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(no)
        box.exec()
        return box.clickedButton() is yes

    def clear_history(self) -> None:
        if self._runner is not None and any(self._runner.is_running(k) for k in ("health", "network", "config", "logs", "audit")):
            self.copy_status.setText("An assessment is running. Wait for it to finish or cancel it first.")
            return
        count = self._ctx.maintenance.assessment_count()
        if count == 0:
            self.copy_status.setText("There is no assessment history to clear.")
            return
        if not self.confirm_clear(count):
            self.copy_status.setText("Nothing was deleted.")
            return
        try:
            removed = self._ctx.maintenance.clear_history()
        except Exception:  # noqa: BLE001 - the transaction rolled back; tell the user plainly
            self.copy_status.setText("The history could not be cleared. Nothing was changed. Details are in the log file.")
            return
        self.copy_status.setText(f"Cleared {removed} assessment(s).")
        self.history_cleared.emit()

    def open_data_folder(self) -> None:
        opened = QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._ctx.paths.data_dir)))
        self.copy_status.setText("" if opened else "Windows could not open the folder. Open it manually using the path shown above.")
