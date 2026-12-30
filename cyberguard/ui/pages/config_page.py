from __future__ import annotations

from dataclasses import dataclass, field

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QProgressBar, QPushButton, QWidget

from cyberguard.analyzers.security_config import CHECK_LIMITATIONS
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.findings_panel import FindingsPanel
from cyberguard.ui.widgets.tables import fill_table, read_only_table

NEW_MARK = "new since the previous check"


@dataclass
class ConfigView:
    source: str
    captured_at: str
    summary: str
    checks: list[tuple] = field(default_factory=list)  # name, result, severity, evidence, advice
    startup: list[tuple] = field(default_factory=list)  # location, name, command, note, severity
    findings: list[tuple] = field(default_factory=list)  # severity, title, evidence, confidence, advice, limitations


def _finding_rows(findings) -> list[tuple]:
    return [(f.severity.value if hasattr(f.severity, "value") else f.severity, f.title, f.evidence,
             f.confidence.value if hasattr(f.confidence, "value") else f.confidence, f.recommendation, f.limitations) for f in findings]


def view_from_run(run) -> ConfigView:
    ev = run.evaluation
    checks = [(c.name, c.result, c.severity.value, c.evidence, c.recommendation) for c in ev.checks]
    startup = [(r.location, r.name, r.command, r.note, r.severity.value) for r in ev.startup]
    return ConfigView("This session", run.sample.captured_at, run.summary, checks, startup, _finding_rows(ev.findings))


def view_from_stored(stored) -> ConfigView:
    checks = [(c.name, c.result, c.severity, c.evidence, c.recommendation) for c in stored.checks]
    startup = [(s.location, s.name, s.command, s.note, s.severity) for s in stored.startup]
    return ConfigView("Stored assessment", stored.completed_at or stored.started_at, stored.summary, checks, startup, _finding_rows(stored.findings))


class ConfigPage(BasePage):
    KEY = "config"

    def __init__(self, ctx, runner, parent=None):
        super().__init__(
            "Security Configuration",
            "Reads a few Windows security settings and the programs that start with Windows. It only reads: it never changes a setting, "
            "turns anything on or off, or removes a startup entry. Anything it cannot read reliably is shown as Unavailable or "
            "Permission required instead of being guessed.", parent)
        self._ctx = ctx
        self._runner = runner
        self._view: ConfigView | None = None
        self._build_run_card()
        self._build_checks_card()
        self._build_startup_card()
        self._build_history_card()
        self.finish_layout()
        self._set_view(None)

    # -- layout ----------------------------------------------------------------------------------------------------
    def _build_run_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Security configuration check"))
        row = QWidget()
        rl = QHBoxLayout(row)
        rl.setContentsMargins(0, 0, 0, 0)
        self.run_button = QPushButton("Run security configuration check")
        self.run_button.clicked.connect(self.start_check)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_job)
        rl.addWidget(self.run_button)
        rl.addWidget(self.cancel_button)
        rl.addStretch(1)
        cl.addWidget(row)
        self.busy = QProgressBar()
        self.busy.setRange(0, 0)
        self.busy.setTextVisible(False)
        self.busy.setMaximumHeight(8)
        self.busy.hide()
        cl.addWidget(self.busy)
        self.run_status = QLabel("Takes a few seconds. Asking Windows about Microsoft Defender and the Guest account can take up to about 20 seconds.")
        self.run_status.setWordWrap(True)
        cl.addWidget(self.run_status)
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.summary_label)
        self.body.addWidget(card)

    def _build_checks_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Security posture checks"))
        self.checks_empty = empty_state("No check has been run yet. Press \"Run security configuration check\".")
        self.checks_table = read_only_table(["Check", "Result", "Severity", "Evidence"])
        self.checks_table.itemSelectionChanged.connect(self._check_selected)
        self.check_detail = QLabel()
        self.check_detail.setWordWrap(True)
        self.check_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.checks_note = QLabel("Pass = the setting looks fine. Fail / Warning = worth reviewing. Unavailable = the setting could not be read "
                                  "reliably, so nothing is assumed. Permission required = Windows only shows it to an administrator.")
        self.checks_note.setWordWrap(True)
        for w in (self.checks_empty, self.checks_table, self.check_detail, self.checks_note):
            cl.addWidget(w)
        self.body.addWidget(card)

        card, cl = make_card()
        cl.addWidget(section_title("Findings"))
        self.findings = FindingsPanel("No check has been run yet.")
        cl.addWidget(self.findings)
        self.body.addWidget(card)

    def _build_startup_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Startup entries"))
        top = QHBoxLayout()
        top.addWidget(QLabel("Show:"))
        self.filter = QComboBox()
        self.filter.addItems(["All", "Flagged as potentially unusual", "New since the previous check"])
        self.filter.currentIndexChanged.connect(self._fill_startup)
        top.addWidget(self.filter)
        top.addStretch(1)
        cl.addLayout(top)
        self.startup_empty = empty_state("No startup list yet. Run the check above.")
        self.startup_table = read_only_table(["Location", "Name", "Command", "Note"])
        self.startup_count = QLabel()
        self.startup_note = QLabel(
            "Read from the Run and RunOnce registry keys and the two Startup folders. For a folder entry only the file name is shown; the file is "
            "never opened. A note is a lead from simple text rules, not proof that a program is harmful: many safe programs start with Windows. "
            "CyberGuard never removes or changes a startup entry.")
        self.startup_note.setWordWrap(True)
        for w in (self.startup_empty, self.startup_table, self.startup_count, self.startup_note):
            cl.addWidget(w)
        self.body.addWidget(card)

    def _build_history_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Previous checks"))
        self.hist_empty = empty_state("No earlier security configuration checks.")
        self.hist_table = read_only_table(["Time (local)", "Status", "Summary"])
        cl.addWidget(self.hist_empty)
        cl.addWidget(self.hist_table)
        self.body.addWidget(card)

    # -- running ---------------------------------------------------------------------------------------------------
    def is_running(self) -> bool:
        return self._runner.is_running(self.KEY)

    def _update_buttons(self) -> None:
        running = self.is_running()
        self.run_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.busy.setVisible(running)

    def start_check(self) -> None:
        if self._runner.start(self.KEY, self._ctx.config.run, on_success=self._done, on_failure=self._failed, on_cancel=self._cancelled,
                              on_progress=self.run_status.setText):
            self.run_status.setText("Starting...")
            self._update_buttons()

    def cancel_job(self) -> None:
        self._runner.cancel(self.KEY)
        self.cancel_button.setEnabled(False)
        self.run_status.setText("Cancelling...")

    def _done(self, run) -> None:
        self._update_buttons()
        self.run_status.setText(f"Finished ({run.status}). Saved to the local database.")
        self._set_view(view_from_run(run))
        self._load_history()

    def _failed(self, error: str) -> None:
        self._update_buttons()
        self.run_status.setText(f"The check could not be completed ({error}). Nothing was saved. Details are in the log file.")

    def _cancelled(self) -> None:
        self._update_buttons()
        self.run_status.setText("Cancelled. Nothing was saved.")

    # -- showing ---------------------------------------------------------------------------------------------------
    def refresh(self) -> None:
        if self.is_running():
            return
        if self._view is None or self._view.source != "This session":
            stored = self._ctx.config_repo.latest()
            self._set_view(view_from_stored(stored) if stored else None)
        self._load_history()
        self._update_buttons()

    def reset_after_clear(self) -> None:
        self._set_view(None)
        self._load_history()

    def _load_history(self) -> None:
        rows = self._ctx.config_repo.history(10)
        self.hist_empty.setVisible(not rows)
        self.hist_table.setVisible(bool(rows))
        fill_table(self.hist_table, [(format_local(r.started_at), r.status, r.summary) for r in rows], max_visible=8)

    def _set_view(self, view: ConfigView | None) -> None:
        self._view = view
        has = view is not None
        self.checks_empty.setVisible(not has)
        self.checks_table.setVisible(has)
        self.check_detail.setText("")
        if not has:
            self.summary_label.setText("")
            self.findings.set_findings([], "No check has been run yet.")
            fill_table(self.checks_table, [])
        else:
            self.summary_label.setText(f"{view.source}: {format_local(view.captured_at)}\n{view.summary}")
            fill_table(self.checks_table, [(c[0], c[1], c[2], c[3]) for c in view.checks], max_visible=16)
            self.check_detail.setText("Select a check to see the advice and its limitations.")
            self.findings.set_findings(view.findings, "No findings: every readable setting looked fine and no startup entry matched a rule.")
        self._fill_startup()

    def _check_selected(self) -> None:
        selected = self.checks_table.selectionModel().selectedRows()
        if not (selected and self._view and selected[0].row() < len(self._view.checks)):
            return
        name, result, _sev, _evidence, advice = self._view.checks[selected[0].row()]
        if not advice:
            advice = "Nothing to change." if result in ("Pass", "Not applicable") else "This could not be checked, so there is nothing to act on."
        self.check_detail.setText(f"Advice: {advice}\nLimitations: {CHECK_LIMITATIONS.get(name, '')}")

    def _fill_startup(self) -> None:
        rows = [(r[0], r[1], r[2], r[3]) for r in (self._view.startup if self._view else [])]
        sev = {(r[0], r[1], r[2]): r[4] for r in (self._view.startup if self._view else [])}
        mode = self.filter.currentText()
        if mode.startswith("Flagged"):
            rows = [r for r in rows if sev[(r[0], r[1], r[2])] not in ("Info", "")]
        elif mode.startswith("New"):
            rows = [r for r in rows if NEW_MARK in r[3]]
        self.startup_empty.setVisible(self._view is None)
        self.startup_table.setVisible(bool(rows))
        fill_table(self.startup_table, rows, max_visible=14)
        total = len(self._view.startup) if self._view else 0
        if self._view is None:
            self.startup_count.setText("")
        elif total == 0:
            self.startup_count.setText("No startup entries were found in the places CyberGuard reads.")
        else:
            self.startup_count.setText(f"Showing {len(rows)} of {total} startup entr{'y' if total == 1 else 'ies'}.")
