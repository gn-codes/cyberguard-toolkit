from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow, QStackedWidget, QVBoxLayout, QWidget

from cyberguard import APP_TITLE
from cyberguard.core.jobs import JobRunner
from cyberguard.core.models import Module, Outcome
from cyberguard.ui.pages.audit_page import AuditPage
from cyberguard.ui.pages.reports_page import ReportsPage
from cyberguard.ui.pages.config_page import ConfigPage
from cyberguard.ui.pages.dashboard_page import DashboardPage
from cyberguard.ui.pages.health_page import HealthPage
from cyberguard.ui.pages.log_page import LogPage
from cyberguard.ui.pages.network_page import NetworkPage
from cyberguard.ui.pages.settings_page import SettingsPage
from cyberguard.ui.theme import STYLESHEET

# key, sidebar label
NAV_ITEMS = [
    ("dashboard", "Dashboard"),
    ("network", "Network Security"),
    ("health", "System Health"),
    ("config", "Security Configuration"),
    ("logs", "Log Analyzer"),
    ("audit", "Security Audit"),
    ("reports", "Reports & History"),
    ("settings", "Settings / About"),
]


class MainWindow(QMainWindow):
    def __init__(self, ctx):
        super().__init__()
        self._ctx = ctx
        self.jobs = JobRunner(self)
        self.setWindowTitle(APP_TITLE)
        self.setStyleSheet(STYLESHEET)
        self.resize(1120, 740)
        self.setMinimumSize(900, 600)

        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        if ctx.platform.warning:
            banner = QLabel(ctx.platform.warning)
            banner.setObjectName("banner")
            banner.setWordWrap(True)
            root.addWidget(banner)

        row = QHBoxLayout()
        row.setSpacing(0)
        root.addLayout(row, 1)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(230)
        self.nav.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.stack = QStackedWidget()
        row.addWidget(self.nav)
        row.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.pages: dict[str, QWidget] = {}
        for key, label in NAV_ITEMS:
            if key == "dashboard":
                page = DashboardPage(ctx)
            elif key == "network":
                page = NetworkPage(ctx, self.jobs)
            elif key == "health":
                page = HealthPage(ctx, self.jobs)
            elif key == "config":
                page = ConfigPage(ctx, self.jobs)
            elif key == "logs":
                page = LogPage(ctx, self.jobs)
            elif key == "audit":
                page = AuditPage(ctx, self.jobs)
            elif key == "reports":
                page = ReportsPage(ctx, self.jobs)
            elif key == "settings":
                page = SettingsPage(ctx, self.jobs)
                page.history_cleared.connect(self._on_history_cleared)
            else:
                raise KeyError(key)
            self.pages[key] = page
            self.stack.addWidget(page)
            self.nav.addItem(QListWidgetItem(label))
        self.pages["reports"].clear_requested.connect(self._open_clear_history)
        self.nav.currentRowChanged.connect(self._on_nav_changed)
        self.nav.setCurrentRow(0)

        bar = self.statusBar()
        bar.addPermanentWidget(QLabel("Read-only mode"))
        bar.addPermanentWidget(QLabel("Local-only: no data leaves this PC"))
        self.schema_label = QLabel(f"Database schema v{ctx.db.schema_version()}")
        bar.addPermanentWidget(self.schema_label)

    def _on_history_cleared(self) -> None:
        for page in self.pages.values():
            if hasattr(page, "reset_after_clear"):
                page.reset_after_clear()
        self.pages["dashboard"].refresh()

    def _open_clear_history(self) -> None:
        """The Reports page shortcut: the same confirmation and the same safeguards as Settings, but the person stays on Reports."""
        settings, reports = self.pages["settings"], self.pages["reports"]
        settings.clear_history()
        reports.demo_message.setText(settings.copy_status.text())

    def navigate(self, key: str) -> None:
        self.nav.setCurrentRow([k for k, _ in NAV_ITEMS].index(key))

    def _on_nav_changed(self, row: int) -> None:
        if row < 0:
            return
        self.stack.setCurrentIndex(row)
        page = self.stack.widget(row)
        if hasattr(page, "refresh"):
            page.refresh()

    def closeEvent(self, event) -> None:  # noqa: N802 (Qt naming)
        try:
            self.jobs.shutdown()
            self._ctx.activity.log("app_closed", Module.CORE, Outcome.SUCCESS)
        finally:
            event.accept()
