from __future__ import annotations

from dataclasses import dataclass, field

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QTabWidget,
                               QVBoxLayout, QWidget)

from cyberguard.analyzers.log_analysis import MAX_STORED
from cyberguard.analyzers.log_parser import LEVELS
from cyberguard.analyzers.log_rules import RULES_BY_ID, line_flags
from cyberguard.collectors.log_reader import ALLOWED_EXTENSIONS, MAX_BYTES
from cyberguard.core.time_utils import format_local
from cyberguard.repository.log_repo import StoredEntry
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.findings_panel import FindingsPanel
from cyberguard.ui.widgets.tables import fill_table, read_only_table

PAGE_SIZE = 200
TIMELINE_LIMIT = 300
FILE_FILTER = "Log files (" + " ".join("*" + e for e in ALLOWED_EXTENSIONS) + ")"
NOTABLE_LEVELS = ("Critical", "Error")


@dataclass
class LogView:
    source: str
    captured_at: str
    summary: str
    filename: str
    entries: list[StoredEntry] = field(default_factory=list)
    findings: list[tuple] = field(default_factory=list)


def _finding_rows(findings) -> list[tuple]:
    return [(f.severity.value if hasattr(f.severity, "value") else f.severity, f.title, f.evidence,
             f.confidence.value if hasattr(f.confidence, "value") else f.confidence, f.recommendation, f.limitations) for f in findings]


def view_from_run(run) -> LogView:
    return LogView("This session", run.started_at, run.summary, run.filename, list(run.entries), _finding_rows(run.evaluation.findings))


def view_from_stored(stored) -> LogView:
    return LogView("Stored import", stored.completed_at or stored.started_at, stored.summary, stored.filename, list(stored.entries),
                   _finding_rows(stored.findings))


def flag_labels(entry: StoredEntry) -> list[str]:
    return [RULES_BY_ID[f].label for f in line_flags(entry.text, entry.event_code) if f in RULES_BY_ID]


class LogPage(BasePage):
    KEY = "logs"

    def __init__(self, ctx, runner, parent=None):
        super().__init__(
            "Log Analyzer",
            "Analyses one log file that you choose. CyberGuard only reads that file: it never looks for logs by itself, never copies or "
            "changes the file, and never sends anything anywhere.", parent)
        self._ctx = ctx
        self._runner = runner
        self._path: str | None = None
        self._view: LogView | None = None
        self._rows: list[tuple[StoredEntry, list[str]]] = []
        self._matches: list[tuple[StoredEntry, list[str]]] = []
        self._page = 0
        self._build_import_card()
        self.tabs = QTabWidget()
        self.body.addWidget(self.tabs)
        self._build_findings_tab()
        self._build_entries_tab()
        self._build_timeline_tab()
        self._build_history_tab()
        self.finish_layout()
        self._set_view(None)

    # -- layout ----------------------------------------------------------------------------------------------------
    def _tab(self, title: str) -> QVBoxLayout:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(12)
        self.tabs.addTab(page, title)
        return layout

    def _build_import_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Import a log file"))
        info = QLabel(f"Allowed: {', '.join(ALLOWED_EXTENSIONS)} files up to {MAX_BYTES // (1024 * 1024)} MB. The file is checked (type, size, "
                      f"text encoding) before it is read. Only the file name, a summary and up to {MAX_STORED} short, masked excerpts are saved "
                      "in CyberGuard's local database; the file itself is not kept.")
        info.setWordWrap(True)
        cl.addWidget(info)
        row = QWidget()
        rl = QHBoxLayout(row)
        rl.setContentsMargins(0, 0, 0, 0)
        self.choose_button = QPushButton("Choose log file...")
        self.choose_button.clicked.connect(self.choose_file)
        self.analyze_button = QPushButton("Analyze")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_job)
        for b in (self.choose_button, self.analyze_button, self.cancel_button):
            rl.addWidget(b)
        rl.addStretch(1)
        cl.addWidget(row)
        self.file_label = QLabel("No file chosen.")
        self.file_label.setWordWrap(True)
        self.file_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.file_label)
        self.busy = QProgressBar()
        self.busy.setRange(0, 0)
        self.busy.setTextVisible(False)
        self.busy.setMaximumHeight(8)
        self.busy.hide()
        cl.addWidget(self.busy)
        self.run_status = QLabel("Choose a log file, then press Analyze.")
        self.run_status.setWordWrap(True)
        cl.addWidget(self.run_status)
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.summary_label)
        self.body.addWidget(card)

    def _build_findings_tab(self) -> None:
        layout = self._tab("Findings")
        card, cl = make_card()
        cl.addWidget(section_title("Suspicious patterns"))
        self.findings = FindingsPanel("No file has been analysed yet.")
        note = QLabel("Every finding is a lead from fixed, documented text rules (see docs/LOGS.md), not proof that anything happened. "
                      "Read the Limitations of each one.")
        note.setWordWrap(True)
        cl.addWidget(self.findings)
        cl.addWidget(note)
        layout.addWidget(card)
        layout.addStretch(1)

    def _build_entries_tab(self) -> None:
        layout = self._tab("Entries")
        card, cl = make_card()
        cl.addWidget(section_title("Parsed entries"))
        top = QHBoxLayout()
        top.addWidget(QLabel("Level:"))
        self.level_filter = QComboBox()
        self.level_filter.addItems(["All", *LEVELS])
        self.level_filter.currentIndexChanged.connect(self._filters_changed)
        top.addWidget(self.level_filter)
        top.addWidget(QLabel("Contains:"))
        self.text_filter = QLineEdit()
        self.text_filter.setObjectName("logFilter")
        self.text_filter.setMaxLength(100)
        self.text_filter.setPlaceholderText("text to look for")
        self.text_filter.textChanged.connect(self._filters_changed)
        top.addWidget(self.text_filter, 1)
        self.flagged_only = QCheckBox("Flagged lines only")
        self.flagged_only.toggled.connect(self._filters_changed)
        top.addWidget(self.flagged_only)
        cl.addLayout(top)
        self.entries_empty = empty_state("No entries yet. Choose a log file and press Analyze.")
        self.entries_table = read_only_table(["Line", "Time (as written)", "Level", "Source", "Event", "Flags", "Text"])
        pager = QHBoxLayout()
        self.prev_button = QPushButton("Previous page")
        self.prev_button.clicked.connect(lambda: self._go(-1))
        self.next_button = QPushButton("Next page")
        self.next_button.clicked.connect(lambda: self._go(1))
        self.page_label = QLabel()
        pager.addWidget(self.prev_button)
        pager.addWidget(self.next_button)
        pager.addWidget(self.page_label, 1)
        self.entries_note = QLabel("Times are shown as written in the log; a time ending in Z was converted to UTC. The file is large? Only the "
                                   "flagged and error lines plus the first lines are kept, so this list is a selection, not the whole file. "
                                   "Excerpts are cut to 300 characters and secrets are masked.")
        self.entries_note.setWordWrap(True)
        for w in (self.entries_empty, self.entries_table):
            cl.addWidget(w)
        cl.addLayout(pager)
        cl.addWidget(self.entries_note)
        layout.addWidget(card)
        layout.addStretch(1)

    def _build_timeline_tab(self) -> None:
        layout = self._tab("Timeline")
        card, cl = make_card()
        cl.addWidget(section_title("Investigation timeline"))
        self.timeline_empty = empty_state("No timeline yet. It lists flagged and error lines that have a readable time, in time order.")
        self.timeline_table = read_only_table(["Time (as written)", "Line", "Level", "Source", "Why it is here", "Text"])
        self.timeline_note = QLabel()
        self.timeline_note.setWordWrap(True)
        for w in (self.timeline_empty, self.timeline_table, self.timeline_note):
            cl.addWidget(w)
        layout.addWidget(card)
        layout.addStretch(1)

    def _build_history_tab(self) -> None:
        layout = self._tab("Previous imports")
        card, cl = make_card()
        cl.addWidget(section_title("Previous imports"))
        self.hist_empty = empty_state("No log files have been analysed yet.")
        self.hist_table = read_only_table(["Time (local)", "File name", "Size", "Lines", "Status"])
        cl.addWidget(self.hist_empty)
        cl.addWidget(self.hist_table)
        layout.addWidget(card)
        layout.addStretch(1)

    # -- choosing and running -----------------------------------------------------------------------------------------
    def is_running(self) -> bool:
        return self._runner.is_running(self.KEY)

    def _update_buttons(self) -> None:
        running = self.is_running()
        self.choose_button.setEnabled(not running)
        self.analyze_button.setEnabled(not running and self._path is not None)
        self.cancel_button.setEnabled(running)
        self.busy.setVisible(running)

    def choose_file(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, "Choose a log file to analyse", "", FILE_FILTER)
        if path:
            self.set_path(path)

    def set_path(self, path: str) -> None:
        self._path = path
        self.file_label.setText(f"Chosen file: {path}")
        self.run_status.setText("Press Analyze to read and analyse this file.")
        self._update_buttons()

    def analyze_path(self, path: str) -> None:
        self.set_path(path)
        self.start_analysis()

    def start_analysis(self) -> None:
        if self._path is None:
            return
        path, svc = self._path, self._ctx.logs

        def job(token, progress):
            return svc.run(path, token, progress)

        if self._runner.start(self.KEY, job, on_success=self._done, on_failure=self._failed, on_cancel=self._cancelled,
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
        from cyberguard.core.jobs import USER_MESSAGE_PREFIX

        self._update_buttons()
        self._show_not_analysed()
        if error.startswith(USER_MESSAGE_PREFIX):
            self.run_status.setText(error[len(USER_MESSAGE_PREFIX):] + " Nothing was saved.")
        else:
            self.run_status.setText(f"The file could not be analysed ({error}). Nothing was saved. Details are in the log file.")

    def _cancelled(self) -> None:
        self._update_buttons()
        self._show_not_analysed()
        self.run_status.setText("Cancelled. Nothing was saved.")

    def _show_not_analysed(self) -> None:
        """A refused, failed or cancelled file leaves nothing to show; an earlier import's summary must not stay next to it."""
        self._set_view(None)
        self.findings.set_findings([], "Nothing to show: the chosen file was not analysed. Earlier imports are listed under Previous imports.")

    # -- showing ---------------------------------------------------------------------------------------------------
    def refresh(self) -> None:
        if self.is_running():
            return
        if self._view is None or self._view.source != "This session":
            stored = self._ctx.log_repo.latest()
            self._set_view(view_from_stored(stored) if stored else None)
        self._load_history()
        self._update_buttons()

    def reset_after_clear(self) -> None:
        self._set_view(None)
        self._load_history()

    def _load_history(self) -> None:
        rows = self._ctx.log_repo.history(10)
        self.hist_empty.setVisible(not rows)
        self.hist_table.setVisible(bool(rows))
        fill_table(self.hist_table, [(format_local(r.started_at), r.filename, _size(r.file_size), r.line_count, r.status) for r in rows],
                   max_visible=10)

    def _set_view(self, view: LogView | None) -> None:
        self._view = view
        self._rows = [(e, flag_labels(e)) for e in view.entries] if view else []
        self._page = 0
        if view is None:
            self.summary_label.setText("")
            self.findings.set_findings([], "No file has been analysed yet.")
        else:
            self.summary_label.setText(f"{view.source}: {format_local(view.captured_at)}\n{view.summary}")
            self.findings.set_findings(view.findings, "No suspicious patterns: none of the fixed rules matched (see docs/LOGS.md).")
        self._filters_changed()
        self._fill_timeline()

    # -- entries ----------------------------------------------------------------------------------------------------
    def _filters_changed(self, *_args) -> None:
        level = self.level_filter.currentText()
        needle = self.text_filter.text().strip().lower()
        flagged = self.flagged_only.isChecked()
        self._matches = [(e, f) for e, f in self._rows
                         if (level == "All" or e.level == level) and (not flagged or f) and (not needle or needle in e.text.lower()
                                                                                              or needle in e.source.lower())]
        self._page = 0
        self._show_page()

    def _go(self, step: int) -> None:
        pages = max(1, -(-len(self._matches) // PAGE_SIZE))
        self._page = min(max(self._page + step, 0), pages - 1)
        self._show_page()

    def _show_page(self) -> None:
        total = len(self._matches)
        pages = max(1, -(-total // PAGE_SIZE))
        self._page = min(self._page, pages - 1)
        chunk = self._matches[self._page * PAGE_SIZE:(self._page + 1) * PAGE_SIZE]
        self.entries_empty.setVisible(self._view is None)
        self.entries_table.setVisible(bool(chunk))
        fill_table(self.entries_table, [(e.line_no, e.event_time or "-", e.level, e.source or "-", e.event_code or "-", ", ".join(f) or "-", e.text)
                                        for e, f in chunk], max_visible=16)
        self.prev_button.setEnabled(self._page > 0)
        self.next_button.setEnabled(self._page < pages - 1)
        if self._view is None:
            self.page_label.setText("")
        elif total == 0:
            self.page_label.setText("No entries match the filters.")
        else:
            self.page_label.setText(f"Page {self._page + 1} of {pages}; {total} matching entr{'y' if total == 1 else 'ies'} of {len(self._rows)} kept.")

    # -- timeline ---------------------------------------------------------------------------------------------------
    def _fill_timeline(self) -> None:
        notable = [(e, f) for e, f in self._rows if f or e.level in NOTABLE_LEVELS]
        timed = sorted((x for x in notable if x[0].event_time), key=lambda x: (x[0].event_time, x[0].line_no))
        untimed = len(notable) - len(timed)
        shown = timed[:TIMELINE_LIMIT]
        self.timeline_empty.setVisible(not shown)
        self.timeline_table.setVisible(bool(shown))
        fill_table(self.timeline_table, [(e.event_time, e.line_no, e.level, e.source or "-", ", ".join(f) or f"{e.level} level", e.text) for e, f in shown],
                   max_visible=16)
        notes = []
        if self._view is not None and not shown:
            self.timeline_empty.setText("Nothing to show: no flagged or error lines with a readable time.")
        if len(timed) > TIMELINE_LIMIT:
            notes.append(f"Showing the first {TIMELINE_LIMIT} of {len(timed)} timeline entries.")
        if untimed:
            notes.append(f"{untimed} flagged or error entr{'y has' if untimed == 1 else 'ies have'} no readable time and are not on the timeline "
                         "(see the Entries tab).")
        if shown:
            notes.append("Times are as written in the log; the log's time zone is unknown unless the time ends in Z (UTC).")
        self.timeline_note.setText(" ".join(notes))


def _size(n: int) -> str:
    return f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / (1024 * 1024):.1f} MB"
