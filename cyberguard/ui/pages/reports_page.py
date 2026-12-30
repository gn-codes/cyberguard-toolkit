from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QPushButton, QTabWidget, QTextEdit, QVBoxLayout,
                               QWidget)

from cyberguard.core.errors import InputError
from cyberguard.core.time_utils import format_local
from cyberguard.repository.report_repo import SCOPE_ALL, SCOPE_CURRENT, STATUSES, FindingFilter
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.severity_badge import SeverityBadge
from cyberguard.ui.widgets.tables import fill_table, read_only_table

PAGE_SIZE = 100
ACTIVITY_PAGE = 200
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
ALL = "All"
SCOPES = [("Current findings (latest assessment of each kind)", SCOPE_CURRENT), ("All stored findings, including older runs", SCOPE_ALL)]
SAVE_TITLES = {"findings_csv": "Save findings as CSV", "assessments_csv": "Save assessments as CSV",
               "activity_csv": "Save activity log as CSV", "pdf": "Save PDF report"}
DEFAULT_NAMES = {"findings_csv": "cyberguard-findings.csv", "assessments_csv": "cyberguard-assessments.csv",
                 "activity_csv": "cyberguard-activity.csv", "pdf": "cyberguard-report.pdf"}
FILTERS = {"findings_csv": "CSV files (*.csv)", "assessments_csv": "CSV files (*.csv)", "activity_csv": "CSV files (*.csv)",
           "pdf": "PDF files (*.pdf)"}


class ReportsPage(BasePage):
    KEY = "reports"
    clear_requested = Signal()

    def __init__(self, ctx, runner=None, parent=None):
        super().__init__(
            "Reports & History",
            "Everything CyberGuard has stored on this computer: the risk summary, every finding with its evidence and limits, the assessment "
            "history and the activity log. You can export it as PDF or CSV. A status you set on a finding is only your own note; CyberGuard "
            "never changes anything in Windows.", parent)
        self._ctx = ctx
        self._svc = ctx.reports
        self._runner = runner
        self._rows: list = []
        self._finding_page = 0
        self._finding_total = 0
        self._assess_page = 0
        self._activity_page = 0
        self._build_risk_card()
        self._build_export_card()  # right under the summary so it is easy to find
        self._build_tabs()
        self._build_demo_card()
        self.finish_layout()
        self.refresh()

    # -- layout ------------------------------------------------------------------------------------------------------
    def _build_risk_card(self) -> None:
        card, lay = make_card()
        lay.addWidget(section_title("Risk summary"))
        self.risk_badges = QHBoxLayout()
        self.risk_badges.setSpacing(8)
        lay.addLayout(self.risk_badges)
        self.risk_text = QLabel()
        self.risk_text.setWordWrap(True)
        lay.addWidget(self.risk_text)
        self.demo_notice = QLabel("Synthetic DEMO records are stored. They are invented, marked [DEMO], and are not counted above.")
        self.demo_notice.setWordWrap(True)
        self.demo_notice.setObjectName("emptyState")
        lay.addWidget(self.demo_notice)
        self.body.addWidget(card)

    def _build_tabs(self) -> None:
        self.tabs = QTabWidget()
        self.tabs.addTab(self._findings_tab(), "Findings")
        self.tabs.addTab(self._assessments_tab(), "Assessments")
        self.tabs.addTab(self._activity_tab(), "Activity log")
        self.body.addWidget(self.tabs)

    def _combo(self, items: list[str]) -> QComboBox:
        box = QComboBox()
        box.addItems(items)
        return box

    def _pager(self, prev_slot, next_slot):
        row = QHBoxLayout()
        prev, nxt, label = QPushButton("Previous"), QPushButton("Next"), QLabel()
        prev.clicked.connect(prev_slot)
        nxt.clicked.connect(next_slot)
        for w in (prev, nxt, label):
            row.addWidget(w)
        row.addStretch(1)
        return row, prev, nxt, label

    def _findings_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        form = QFormLayout()
        self.scope_box = QComboBox()
        for text, _ in SCOPES:
            self.scope_box.addItem(text)
        self.severity_box = self._combo([ALL, *SEVERITIES])
        self.module_box = self._combo([ALL])
        self.status_box = self._combo([ALL, *STATUSES])
        for label, box in (("Show", self.scope_box), ("Severity", self.severity_box), ("Module", self.module_box), ("Status", self.status_box)):
            form.addRow(label, box)
            box.currentIndexChanged.connect(self._filters_changed)
        lay.addLayout(form)
        self.findings_empty = empty_state("")
        lay.addWidget(self.findings_empty)
        self.findings_table = read_only_table(["Severity", "Status", "Module", "Finding", "Detected"])
        self.findings_table.itemSelectionChanged.connect(self._show_detail)
        lay.addWidget(self.findings_table)
        row, self.f_prev, self.f_next, self.f_label = self._pager(lambda: self._move("f", -1), lambda: self._move("f", 1))
        lay.addLayout(row)
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMinimumHeight(150)
        self.detail.setPlaceholderText("Select a finding to see its evidence, recommendation, confidence and limitations.")
        lay.addWidget(self.detail)
        buttons = QHBoxLayout()
        self.status_buttons: dict[str, QPushButton] = {}
        for status, text in (("Acknowledged", "Mark Acknowledged"), ("Resolved", "Mark Resolved"), ("Open", "Reopen")):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, s=status: self.mark(s))
            self.status_buttons[status] = b
            buttons.addWidget(b)
        buttons.addStretch(1)
        lay.addLayout(buttons)
        self.status_message = QLabel()
        self.status_message.setWordWrap(True)
        lay.addWidget(self.status_message)
        return w

    def _assessments_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.assess_empty = empty_state("No assessments are stored yet. Run one from any module page.")
        lay.addWidget(self.assess_empty)
        self.assess_table = read_only_table(["Started", "Type", "Source", "Status", "Findings", "Summary"])
        lay.addWidget(self.assess_table)
        row, self.a_prev, self.a_next, self.a_label = self._pager(lambda: self._move("a", -1), lambda: self._move("a", 1))
        lay.addLayout(row)
        lay.addStretch(1)  # extra height (the Findings tab is taller) goes below, not between the widgets
        return w

    def _activity_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        form = QFormLayout()
        self.activity_module = QComboBox()
        self.activity_module.addItem(ALL)
        self.activity_module.currentIndexChanged.connect(self._activity_filter_changed)
        form.addRow("Module", self.activity_module)
        lay.addLayout(form)
        self.activity_empty = empty_state("The activity log is empty.")
        lay.addWidget(self.activity_empty)
        self.activity_table = read_only_table(["Time", "Module", "Action", "Result", "Details"])
        lay.addWidget(self.activity_table)
        row, self.l_prev, self.l_next, self.l_label = self._pager(lambda: self._move("l", -1), lambda: self._move("l", 1))
        lay.addLayout(row)
        lay.addStretch(1)  # extra height (the Findings tab is taller) goes below, not between the widgets
        return w

    def _build_export_card(self) -> None:
        card, lay = make_card()
        lay.addWidget(section_title("Export"))
        note = QLabel("Exports are created on this computer and saved where you choose. Nothing is uploaded. The findings exports follow the "
                      "filters chosen on the Findings tab. A file can contain file names and short excerpts from logs you analysed, so review "
                      "it before you share it. Secret-like values are masked, and CSV cells that could run as a spreadsheet formula are made safe.")
        note.setWordWrap(True)
        lay.addWidget(note)
        row = QHBoxLayout()
        self.export_buttons: dict[str, QPushButton] = {}
        for kind, text in (("pdf", "PDF report…"), ("findings_csv", "Findings CSV…"), ("assessments_csv", "Assessments CSV…"),
                           ("activity_csv", "Activity log CSV…")):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, k=kind: self.export_with_dialog(k))
            self.export_buttons[kind] = b
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.export_message = QLabel()
        self.export_message.setWordWrap(True)
        lay.addWidget(self.export_message)
        self.body.addWidget(card)

    def _build_demo_card(self) -> None:
        card, lay = make_card()
        lay.addWidget(section_title("Demo data and history"))
        note = QLabel("Demo data is invented, clearly marked [DEMO], and never counted on the Dashboard or in the current risk summary. "
                      "It is useful for trying the exports and the status buttons. Remove it whenever you like.")
        note.setWordWrap(True)
        lay.addWidget(note)
        row = QHBoxLayout()
        self.add_demo_button = QPushButton("Add demo data")
        self.remove_demo_button = QPushButton("Remove demo data")
        self.clear_button = QPushButton("Clear assessment history…")
        self.add_demo_button.clicked.connect(self.add_demo)
        self.remove_demo_button.clicked.connect(self.remove_demo)
        self.clear_button.clicked.connect(self.clear_requested.emit)
        for b in (self.add_demo_button, self.remove_demo_button, self.clear_button):
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.demo_message = QLabel()
        self.demo_message.setWordWrap(True)
        lay.addWidget(self.demo_message)
        self.body.addWidget(card)

    # -- data ------------------------------------------------------------------------------------------------------------
    def current_filter(self) -> FindingFilter:
        pick = lambda box: None if box.currentText() == ALL else box.currentText()  # noqa: E731
        return FindingFilter(SCOPES[max(self.scope_box.currentIndex(), 0)][1], pick(self.severity_box), pick(self.module_box), pick(self.status_box))

    def refresh(self) -> None:
        self._load_risk()
        self._load_module_filters()
        self._load_findings()
        self._load_assessments()
        self._load_activity()
        self._update_demo_buttons()

    def reset_after_clear(self) -> None:
        self._finding_page = self._assess_page = self._activity_page = 0
        self.detail.clear()
        self.status_message.clear()
        self.demo_message.clear()
        self.refresh()

    def _load_risk(self) -> None:
        r = self._svc.risk_summary()
        while self.risk_badges.count():
            item = self.risk_badges.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        for sev in SEVERITIES:
            self.risk_badges.addWidget(SeverityBadge(sev, r.by_severity.get(sev, 0)))
        self.risk_badges.addStretch(1)
        lines = []
        if r.stored_assessments == 0:
            lines.append("No assessment is stored yet, so there is nothing to summarise. Run one from a module page.")
        else:
            lines.append(f"{r.open_total} current finding(s) need attention. Highest severity: {r.highest or 'none'}." if r.open_total
                         else "None of the current findings needs attention.")
            if r.by_module:
                lines.append("By module: " + ", ".join(f"{m} {n}" for m, n in r.by_module.items()) + ".")
            if r.acknowledged:
                lines.append(f"{r.acknowledged} current finding(s) are marked Acknowledged (still counted). Resolved findings are not counted.")
        if r.partial_assessments:
            lines.append(f"{r.partial_assessments} latest assessment(s) were partial, so some checks could not be completed.")
        if r.not_run and r.stored_assessments:
            lines.append("Not assessed yet: " + ", ".join(r.not_run) + ".")
        self.risk_text.setText("\n".join(lines))
        self.demo_notice.setVisible(r.demo_present)

    def _load_module_filters(self) -> None:
        current = self.module_box.currentText()
        self.module_box.blockSignals(True)
        self.module_box.clear()
        self.module_box.addItems([ALL, *self._ctx.report_repo.modules_with_findings()])
        idx = self.module_box.findText(current)
        self.module_box.setCurrentIndex(max(idx, 0))
        self.module_box.blockSignals(False)
        mods = [ALL, *self._ctx.report_repo.activity_modules()]
        cur = self.activity_module.currentText()
        self.activity_module.blockSignals(True)
        self.activity_module.clear()
        self.activity_module.addItems(mods)
        self.activity_module.setCurrentIndex(max(self.activity_module.findText(cur), 0))
        self.activity_module.blockSignals(False)

    def _filters_changed(self) -> None:
        self._finding_page = 0
        self._load_findings()

    def _activity_filter_changed(self) -> None:
        self._activity_page = 0
        self._load_activity()

    def _load_findings(self) -> None:
        flt = self.current_filter()
        rows, total = self._svc.findings(flt, PAGE_SIZE, self._finding_page * PAGE_SIZE)
        if not rows and total and self._finding_page:
            self._finding_page = 0
            rows, total = self._svc.findings(flt, PAGE_SIZE, 0)
        self._rows, self._finding_total = rows, total
        self.findings_empty.setVisible(not rows)
        self.findings_table.setVisible(bool(rows))
        self.findings_empty.setText("No findings match these filters." if self._ctx.report_repo.count_findings(FindingFilter(SCOPE_ALL))
                                    else "No findings are stored yet. Run an assessment from a module page, or add demo data below.")
        out = [(f.severity, f.status, f.module, f.title + ("" if f.is_current or f.is_demo else "  (older run)"), format_local(f.detected_at))
               for f in rows]  # demo titles already start with [DEMO]
        self.findings_table.clearSelection()  # a new list starts with nothing selected, so the first click always shows the detail
        self.findings_table.setCurrentCell(-1, -1)
        fill_table(self.findings_table, out, max_visible=10)
        self.findings_table.clearSelection()
        self.findings_table.setCurrentCell(-1, -1)
        self._page_label(self.f_label, self.f_prev, self.f_next, self._finding_page, PAGE_SIZE, total, "finding(s)")
        self.detail.clear()
        self._update_status_buttons(None)

    def _load_assessments(self) -> None:
        total = self._ctx.report_repo.count_assessments()
        rows = self._ctx.report_repo.assessments(PAGE_SIZE, self._assess_page * PAGE_SIZE)
        self.assess_empty.setVisible(not rows)
        self.assess_table.setVisible(bool(rows))
        fill_table(self.assess_table, [(format_local(a.started_at), a.kind + ("  [DEMO]" if a.is_demo else ""), a.source, a.status,
                                        a.finding_count, a.summary) for a in rows], max_visible=10)
        self._page_label(self.a_label, self.a_prev, self.a_next, self._assess_page, PAGE_SIZE, total, "assessment(s)")

    def _load_activity(self) -> None:
        module = None if self.activity_module.currentText() == ALL else self.activity_module.currentText()
        total = self._ctx.report_repo.count_activity(module)
        rows = self._ctx.report_repo.activity(ACTIVITY_PAGE, self._activity_page * ACTIVITY_PAGE, module)
        self.activity_empty.setVisible(not rows)
        self.activity_table.setVisible(bool(rows))
        fill_table(self.activity_table, [(format_local(e.timestamp), e.module, e.action, e.outcome, e.details) for e in rows], max_visible=12)
        self._page_label(self.l_label, self.l_prev, self.l_next, self._activity_page, ACTIVITY_PAGE, total, "entries")

    @staticmethod
    def _page_label(label, prev, nxt, page: int, size: int, total: int, noun: str) -> None:
        first = page * size + 1 if total else 0
        label.setText(f"{first}-{min((page + 1) * size, total)} of {total} {noun}")
        prev.setEnabled(page > 0)
        nxt.setEnabled((page + 1) * size < total)

    def _move(self, which: str, step: int) -> None:
        if which == "f":
            self._finding_page = max(0, self._finding_page + step)
            self._load_findings()
        elif which == "a":
            self._assess_page = max(0, self._assess_page + step)
            self._load_assessments()
        else:
            self._activity_page = max(0, self._activity_page + step)
            self._load_activity()

    # -- finding detail and status ---------------------------------------------------------------------------------------
    def _selected(self):
        row = self.findings_table.currentRow()
        return self._rows[row] if 0 <= row < len(self._rows) else None

    def _show_detail(self) -> None:
        f = self._selected()
        self._update_status_buttons(f)
        if f is None:
            self.detail.clear()
            return
        parts = [f"{f.severity}: {f.title}", f"Module: {f.module}   Source: {f.source}   Status: {f.status}",
                 f"Detected: {format_local(f.detected_at)}   Confidence: {f.confidence}",
                 "", f"Evidence: {f.evidence or 'none recorded'}", "", f"Recommendation: {f.recommendation or 'none recorded'}",
                 "", f"Limitations: {f.limitations or 'none recorded'}"]
        if f.is_demo:
            parts.insert(1, "DEMO record: invented, not about this computer.")
        elif not f.is_current:
            parts.insert(1, "From an older run: a newer assessment of this kind exists.")
        self.detail.setPlainText("\n".join(parts))

    def _update_status_buttons(self, f) -> None:
        for status, b in self.status_buttons.items():
            b.setEnabled(f is not None and f.status != status)

    def mark(self, status: str) -> None:
        f = self._selected()
        if f is None:
            self.status_message.setText("Select a finding first.")
            return
        try:
            self._svc.set_status(f.id, status)
        except InputError as exc:
            self.status_message.setText(str(exc))
            return
        self.status_message.setText(f"Marked {status}. This is only your own note; nothing in Windows was changed.")
        keep = self.status_message.text()
        self.refresh()
        self.status_message.setText(keep)

    # -- export and demo -------------------------------------------------------------------------------------------------
    def export_to(self, kind: str, path: str) -> bool:
        """Write one export. Returns True on success; the outcome is shown on the page."""
        try:
            res = self._svc.export(kind, path, self.current_filter())
        except InputError as exc:
            self.export_message.setText(str(exc))
            return False
        except Exception:  # noqa: BLE001 - never crash the UI; details are in the activity log
            self.export_message.setText("The file could not be created. Nothing was sent anywhere. See the activity log.")
            return False
        extra = " The list was longer than the export limit, so it was cut." if res.truncated else ""
        self.export_message.setText(f"Saved {res.name} ({res.items} item(s)).{extra} Review it before you share it.")
        self._load_activity()
        return True

    def export_with_dialog(self, kind: str) -> None:
        path, _ = QFileDialog.getSaveFileName(self, SAVE_TITLES[kind], str(Path.home() / DEFAULT_NAMES[kind]), FILTERS[kind])
        if path:
            self.export_to(kind, path)

    def _update_demo_buttons(self) -> None:
        has = self._ctx.report_repo.has_demo()
        self.add_demo_button.setEnabled(not has)
        self.remove_demo_button.setEnabled(has)

    def add_demo(self) -> None:
        try:
            n = self._svc.add_demo()
            self.demo_message.setText(f"Added {n} synthetic finding(s), marked [DEMO].")
        except InputError as exc:
            self.demo_message.setText(str(exc))
        self._reload_after_demo()

    def remove_demo(self) -> None:
        n = self._svc.remove_demo()
        self.demo_message.setText(f"Removed {n} demo assessment(s)." if n else "There was no demo data.")
        self._reload_after_demo()

    def _reload_after_demo(self) -> None:
        keep = self.demo_message.text()
        self._finding_page = self._assess_page = 0
        self.refresh()
        self.demo_message.setText(keep)
