from __future__ import annotations

from dataclasses import dataclass, field

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QPushButton, QWidget

from cyberguard.analyzers.health import DEFAULT_THRESHOLDS, UNAVAILABLE, classify, volume_state
from cyberguard.collectors.system_collector import VolumeReading
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.status_badge import StatusBadge
from cyberguard.ui.widgets.tables import fill_table, read_only_table


def fmt_bytes(value: int | None) -> str:
    if value is None:
        return "n/a"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


@dataclass
class HealthView:
    """Everything the page shows, built either from a fresh run or from the stored last run."""

    source: str
    captured_at: str
    overall: str
    summary: str
    cpu_percent: float | None
    cpu_text: str
    memory_percent: float | None
    memory_text: str
    volumes: list[tuple] = field(default_factory=list)  # mount, type, used, total, percent, state
    processes: list[tuple] = field(default_factory=list)  # name, pid, cpu, memory
    process_note: str = ""
    findings: list[tuple] = field(default_factory=list)  # severity, title, evidence, confidence, recommendation, limitations
    notes: list[str] = field(default_factory=list)


def view_from_run(run) -> HealthView:
    s, ev = run.sample, run.evaluation
    cpu = s.cpu.data
    mem = s.memory.data
    vols = [(v.mount, v.fstype, fmt_bytes(v.used), fmt_bytes(v.total), f"{v.percent:.1f}%", ev.volume_states.get(v.mount, "")) for v in (s.storage.data or ())]
    procs: list[tuple] = []
    note = ""
    if s.processes.data:
        procs = [(p.name, p.pid, "n/a" if p.cpu_percent is None else f"{p.cpu_percent:.1f}%", fmt_bytes(p.memory_bytes)) for p in s.processes.data.top]
        note = (f"Top {len(procs)} of {s.processes.data.total_count} processes by memory. Names and IDs only; command lines are never read."
                + (f" {s.processes.data.unreadable_count} process(es) could not be fully read (usually protected Windows processes) and show n/a." if s.processes.data.unreadable_count else ""))
    else:
        note = s.processes.message or "The process list could not be read."
    findings = [(f.severity.value, f.title, f.evidence, f.confidence.value, f.recommendation, f.limitations) for f in ev.findings]
    return HealthView(
        "This session", s.captured_at, ev.overall, run.summary,
        cpu.percent if cpu else None,
        f"{cpu.percent:.1f}% average of {cpu.samples} readings" + (f" ({cpu.logical_cores} logical cores)" if cpu.logical_cores else "") if cpu else f"{s.cpu.status.label}: {s.cpu.message}",
        mem.percent if mem else None,
        f"{mem.percent:.1f}% in use ({fmt_bytes(mem.used)} of {fmt_bytes(mem.total)})" if mem else f"{s.memory.status.label}: {s.memory.message}",
        vols, procs, note, findings, list(ev.notes),
    )


def view_from_stored(stored) -> HealthView:
    t = DEFAULT_THRESHOLDS
    vols = []
    for v in stored.volumes:
        reading = VolumeReading(v.get("m", "?"), v.get("f", ""), int(v.get("t", 0)), int(v.get("u", 0)), float(v.get("p", 0)))
        vols.append((reading.mount, reading.fstype, fmt_bytes(reading.used), fmt_bytes(reading.total), f"{reading.percent:.1f}%", volume_state(reading, t)))
    mem_pct = round(100.0 * stored.memory_used / stored.memory_total, 1) if stored.memory_total and stored.memory_used is not None else None
    procs = [(p.name, p.pid, "n/a" if p.cpu_percent is None else f"{p.cpu_percent:.1f}%", fmt_bytes(p.memory_bytes)) for p in stored.processes]
    findings = [(f.severity, f.title, f.evidence, f.confidence, f.recommendation, f.limitations) for f in stored.findings]
    return HealthView(
        "Stored assessment", stored.captured_at, stored.health_status, stored.summary,
        stored.cpu_percent, f"{stored.cpu_percent:.1f}% average" if stored.cpu_percent is not None else "Not recorded",
        mem_pct, f"{mem_pct:.1f}% in use ({fmt_bytes(stored.memory_used)} of {fmt_bytes(stored.memory_total)})" if mem_pct is not None else "Not recorded",
        vols, procs, f"Top {len(procs)} processes by memory when the assessment ran. Names and IDs only.", findings, [],
    )


class HealthPage(BasePage):
    KEY = "health"

    def __init__(self, ctx, runner, parent=None):
        super().__init__(
            "System Health",
            "Checks CPU, memory, storage and running processes. It only reads information; it never changes or stops anything.",
            parent,
        )
        self._ctx = ctx
        self._runner = runner
        self._view: HealthView | None = None

        run_card, run_layout = make_card()
        run_layout.addWidget(section_title("Run an assessment"))
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        self.run_button = QPushButton("Run assessment")
        self.run_button.clicked.connect(self.start_run)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_run)
        row_layout.addWidget(self.run_button)
        row_layout.addWidget(self.cancel_button)
        row_layout.addStretch(1)
        run_layout.addWidget(row)
        self.busy = QProgressBar()
        self.busy.setRange(0, 0)
        self.busy.setTextVisible(False)
        self.busy.setMaximumHeight(8)
        self.busy.hide()
        run_layout.addWidget(self.busy)
        self.run_status = QLabel("Takes about 5 seconds. Nothing on this computer is changed.")
        self.run_status.setWordWrap(True)
        run_layout.addWidget(self.run_status)
        self.body.addWidget(run_card)

        result_card, result_layout = make_card()
        result_layout.addWidget(section_title("Result"))
        self.result_empty = empty_state("No System Health assessment has been run yet. Press \"Run assessment\".")
        result_layout.addWidget(self.result_empty)
        self.result_box = QWidget()
        box = QHBoxLayout(self.result_box)
        box.setContentsMargins(0, 0, 0, 0)
        self.badge = StatusBadge("")
        self.when_label = QLabel()
        box.addWidget(self.badge)
        box.addWidget(self.when_label, 1)
        result_layout.addWidget(self.result_box)
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        result_layout.addWidget(self.summary_label)
        self.notes_label = QLabel()
        self.notes_label.setWordWrap(True)
        result_layout.addWidget(self.notes_label)
        self.body.addWidget(result_card)

        usage_card, usage_layout = make_card()
        usage_layout.addWidget(section_title("CPU and memory"))
        self.cpu_label = QLabel("CPU: -")
        self.cpu_bar = self._bar()
        self.mem_label = QLabel("Memory: -")
        self.mem_bar = self._bar()
        for w in (self.cpu_label, self.cpu_bar, self.mem_label, self.mem_bar):
            usage_layout.addWidget(w)
        self.body.addWidget(usage_card)

        storage_card, storage_layout = make_card()
        storage_layout.addWidget(section_title("Storage"))
        self.storage_empty = empty_state("No drive information available yet.")
        self.storage_table = read_only_table(["Drive", "Type", "Used", "Total", "Full", "Status"])
        storage_layout.addWidget(self.storage_empty)
        storage_layout.addWidget(self.storage_table)
        self.body.addWidget(storage_card)

        proc_card, proc_layout = make_card()
        proc_layout.addWidget(section_title("Busiest processes"))
        self.proc_note = QLabel()
        self.proc_note.setWordWrap(True)
        self.proc_empty = empty_state("No process information available yet.")
        self.proc_table = read_only_table(["Process", "PID", "CPU", "Memory"])
        proc_layout.addWidget(self.proc_empty)
        proc_layout.addWidget(self.proc_table)
        proc_layout.addWidget(self.proc_note)
        self.body.addWidget(proc_card)

        find_card, find_layout = make_card()
        find_layout.addWidget(section_title("Findings"))
        self.find_empty = empty_state("No findings yet.")
        self.find_table = read_only_table(["Severity", "Finding", "Evidence", "Confidence"])
        self.find_table.itemSelectionChanged.connect(self._show_finding_detail)
        self.find_detail = QLabel()
        self.find_detail.setWordWrap(True)
        self.find_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        find_layout.addWidget(self.find_empty)
        find_layout.addWidget(self.find_table)
        find_layout.addWidget(self.find_detail)
        self.body.addWidget(find_card)

        hist_card, hist_layout = make_card()
        hist_layout.addWidget(section_title("Previous assessments"))
        self.hist_empty = empty_state("No earlier assessments.")
        self.hist_table = read_only_table(["Time (local)", "Status", "CPU", "Memory"])
        hist_layout.addWidget(self.hist_empty)
        hist_layout.addWidget(self.hist_table)
        self.body.addWidget(hist_card)

        self.finish_layout()
        self._set_view(None)

    @staticmethod
    def _bar() -> QProgressBar:
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(0)
        bar.setTextVisible(True)
        bar.setFormat("-")
        return bar

    # -- running ---------------------------------------------------------------------------------------------------
    def is_running(self) -> bool:
        return self._runner.is_running(self.KEY)

    def start_run(self) -> None:
        started = self._runner.start(
            self.KEY, self._ctx.health.run,
            on_success=self._on_success, on_failure=self._on_failure, on_cancel=self._on_cancel, on_progress=self.run_status.setText,
        )
        if started:
            self._set_running(True)
            self.run_status.setText("Starting...")

    def cancel_run(self) -> None:
        self._runner.cancel(self.KEY)
        self.cancel_button.setEnabled(False)
        self.run_status.setText("Cancelling...")

    def _set_running(self, running: bool) -> None:
        self.run_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.busy.setVisible(running)

    def _on_success(self, run) -> None:
        self._set_running(False)
        self.run_status.setText(f"Finished ({run.status}). Saved to the local database.")
        self._set_view(view_from_run(run))
        self._load_history()

    def _on_failure(self, error_name: str) -> None:
        self._set_running(False)
        self.run_status.setText(f"The assessment could not be completed ({error_name}). Nothing was saved. Details are in the log file.")

    def _on_cancel(self) -> None:
        self._set_running(False)
        self.run_status.setText("Cancelled. Nothing was saved.")

    def reset_after_clear(self) -> None:
        self._set_view(None)
        self._load_history()
        self.run_status.setText("Takes about 5 seconds. Nothing on this computer is changed.")

    # -- showing ---------------------------------------------------------------------------------------------------
    def refresh(self) -> None:
        if self.is_running():
            return
        if self._view is None or self._view.source != "This session":
            stored = self._ctx.health_repo.latest()
            self._set_view(view_from_stored(stored) if stored else None)
        self._load_history()

    def _load_history(self) -> None:
        rows = self._ctx.health_repo.history(10)
        self.hist_empty.setVisible(not rows)
        self.hist_table.setVisible(bool(rows))
        fill_table(self.hist_table, [
            (format_local(r.captured_at), r.health_status, "n/a" if r.cpu_percent is None else f"{r.cpu_percent:.1f}%",
             "n/a" if r.memory_percent is None else f"{r.memory_percent:.1f}%") for r in rows])

    def _set_view(self, view: HealthView | None) -> None:
        self._view = view
        has = view is not None
        self.result_empty.setVisible(not has)
        self.result_box.setVisible(has)
        self.summary_label.setVisible(has)
        self.notes_label.setVisible(has)
        for widget, flag in ((self.storage_table, has and bool(view.volumes)), (self.proc_table, has and bool(view.processes)),
                             (self.find_table, has and bool(view.findings))):
            widget.setVisible(flag)
        if not has:
            self.storage_empty.setVisible(True)
            self.proc_empty.setVisible(True)
            self.proc_note.setVisible(False)
            self.find_empty.setVisible(True)
            self.find_detail.setText("")
            return
        self.badge.set_status(view.overall)
        self.when_label.setText(f"{view.source}: {format_local(view.captured_at)}")
        self.summary_label.setText(view.summary)
        self.notes_label.setText(("What could not be read:\n• " + "\n• ".join(view.notes)) if view.notes else "")
        self.notes_label.setVisible(bool(view.notes))
        for label, bar, text, pct, warn, crit in (
            (self.cpu_label, self.cpu_bar, view.cpu_text, view.cpu_percent, DEFAULT_THRESHOLDS.cpu_warning, DEFAULT_THRESHOLDS.cpu_critical),
            (self.mem_label, self.mem_bar, view.memory_text, view.memory_percent, DEFAULT_THRESHOLDS.memory_warning, DEFAULT_THRESHOLDS.memory_critical),
        ):
            name = "CPU" if label is self.cpu_label else "Memory"
            if pct is None:
                label.setText(f"{name}: {text}")
                bar.setValue(0)
                bar.setFormat("not available")
            else:
                label.setText(f"{name}: {text}  -  {classify(pct, warn, crit)}")
                bar.setValue(int(round(pct)))
                bar.setFormat(f"{pct:.1f}%")
        self.storage_empty.setVisible(not view.volumes)
        fill_table(self.storage_table, view.volumes)
        self.proc_empty.setVisible(not view.processes)
        self.proc_note.setVisible(True)
        self.proc_note.setText(view.process_note)
        fill_table(self.proc_table, view.processes)
        self.find_empty.setVisible(not view.findings)
        self.find_empty.setText("No findings: every checked value is within the limits (see docs/HEALTH.md)." if view.overall != UNAVAILABLE else "No findings could be produced because nothing could be read.")
        fill_table(self.find_table, [(f[0], f[1], f[2], f[3]) for f in view.findings])
        self.find_detail.setText("Select a finding to see the advice and its limitations." if view.findings else "")

    def _show_finding_detail(self) -> None:
        if self._view is None:
            return
        rows = self.find_table.selectionModel().selectedRows()
        if not rows:
            return
        f = self._view.findings[rows[0].row()]
        self.find_detail.setText(f"Advice: {f[4]}\nLimitations: {f[5]}")
