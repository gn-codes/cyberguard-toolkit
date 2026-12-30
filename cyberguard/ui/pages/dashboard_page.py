from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTableWidget, QWidget

from cyberguard import __version__
from cyberguard.core.models import SEVERITY_ORDER
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.texts import MODULE_STATUS
from cyberguard.ui.widgets.severity_badge import SeverityBadge
from cyberguard.ui.widgets.status_badge import StatusBadge
from cyberguard.ui.widgets.tables import fill_table, read_only_table


class DashboardPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__("Dashboard", "Overview of this computer's assessments. Everything shown here is stored locally.", parent)
        self._ctx = ctx

        status_card, status_layout = make_card()
        status_layout.addWidget(section_title("Application status"))
        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status_layout.addWidget(self.status_label)
        self.body.addWidget(status_card)

        health_card, health_layout = make_card()
        health_layout.addWidget(section_title("System health"))
        health_row = QWidget()
        hr = QHBoxLayout(health_row)
        hr.setContentsMargins(0, 0, 0, 0)
        self.health_badge = StatusBadge("")
        self.health_label = QLabel()
        self.health_label.setWordWrap(True)
        hr.addWidget(self.health_badge)
        hr.addWidget(self.health_label, 1)
        health_layout.addWidget(health_row)
        self.health_empty = empty_state("No System Health assessment has been run yet. Open System Health and press \"Run assessment\".")
        health_layout.addWidget(self.health_empty)
        self.body.addWidget(health_card)

        latest_card, latest_layout = make_card()
        latest_layout.addWidget(section_title("Latest assessment"))
        self.latest_label = QLabel()
        self.latest_label.setWordWrap(True)
        latest_layout.addWidget(self.latest_label)
        self.body.addWidget(latest_card)

        sev_card, sev_layout = make_card()
        sev_layout.addWidget(section_title("Open findings by severity (latest assessment of each kind)"))
        self.sev_row = QWidget()
        self.sev_row_layout = QHBoxLayout(self.sev_row)
        self.sev_row_layout.setContentsMargins(0, 0, 0, 0)
        sev_layout.addWidget(self.sev_row)
        self.sev_empty = empty_state("No findings have been recorded yet.")
        sev_layout.addWidget(self.sev_empty)
        self.body.addWidget(sev_card)

        activity_card, activity_layout = make_card()
        activity_layout.addWidget(section_title("Recent activity"))
        self.activity_table = read_only_table(["Time (local)", "Module", "Action", "Outcome"])
        activity_layout.addWidget(self.activity_table)
        self.activity_empty = empty_state("No activity recorded yet.")
        activity_layout.addWidget(self.activity_empty)
        self.body.addWidget(activity_card)

        modules_card, modules_layout = make_card()
        modules_layout.addWidget(section_title("Modules in this build"))
        self.modules_table = read_only_table(["Module", "Status", "What it will do"])
        fill_table(self.modules_table, list(MODULE_STATUS), max_visible=len(MODULE_STATUS))
        modules_layout.addWidget(self.modules_table)
        self.body.addWidget(modules_card)

        self.finish_layout()
        self.refresh()

    def refresh(self) -> None:
        ctx = self._ctx
        self.status_label.setText(
            f"CyberGuard {__version__}  •  Database: OK (schema v{ctx.db.schema_version()})  •  Mode: read-only, local-only\n"
            f"Data folder: {ctx.paths.data_dir}"
        )

        health = ctx.summary.latest_health()
        self.health_empty.setVisible(health is None)
        self.health_badge.setVisible(health is not None)
        self.health_label.setVisible(health is not None)
        if health is not None:
            self.health_badge.set_status(health["status"])
            cpu = "n/a" if health["cpu_percent"] is None else f"{health['cpu_percent']:.1f}%"
            mem = "n/a" if health["memory_percent"] is None else f"{health['memory_percent']:.1f}%"
            self.health_label.setText(f"CPU {cpu}  •  Memory {mem}  •  checked {format_local(health['captured_at'])}")

        latest = ctx.summary.latest_assessment()
        if latest is None:
            self.latest_label.setText("No assessments have been run yet. Run one from a module page.")
        else:
            demo = "  [DEMO DATA]" if latest.is_demo else ""
            self.latest_label.setText(
                f"{latest.assessment_type} - {latest.status}{demo}\nStarted: {format_local(latest.started_at)}\n{latest.summary}".strip()
            )

        while self.sev_row_layout.count():
            item = self.sev_row_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        counts = ctx.summary.open_findings_by_severity()
        for severity in reversed(SEVERITY_ORDER):
            self.sev_row_layout.addWidget(SeverityBadge(severity.value, counts[severity.value]))
        self.sev_row_layout.addStretch(1)
        self.sev_empty.setVisible(sum(counts.values()) == 0)

        entries = ctx.activity.recent(10)
        fill_table(self.activity_table, [(format_local(e.timestamp), e.module, e.action, e.outcome) for e in entries], max_visible=10)
        self.activity_table.setVisible(bool(entries))
        self.activity_empty.setVisible(not entries)
