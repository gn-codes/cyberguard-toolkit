from __future__ import annotations

from dataclasses import dataclass, field

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton, QTabWidget,
                               QVBoxLayout, QWidget)

from cyberguard.collectors.port_scanner import COMMON_PORTS, MAX_PORTS, TIMEOUT_SECONDS
from cyberguard.core.jobs import USER_MESSAGE_PREFIX
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.findings_panel import FindingsPanel
from cyberguard.ui.widgets.tables import fill_table, read_only_table

AUTHORIZATION_TEXT = "I own this computer or network, or I have permission to test it."


@dataclass
class NetView:
    source: str
    captured_at: str
    summary: str
    connections: list[tuple] = field(default_factory=list)  # protocol, state, local, remote, process, note
    findings: list[tuple] = field(default_factory=list)


def _finding_rows(findings) -> list[tuple]:
    return [(f.severity.value if hasattr(f.severity, "value") else f.severity, f.title, f.evidence,
             f.confidence.value if hasattr(f.confidence, "value") else f.confidence, f.recommendation, f.limitations) for f in findings]


def view_from_run(run) -> NetView:
    conns = run.sample.connections.data.connections if run.sample.connections.data else ()
    rows = [(c.protocol, c.state, f"{c.local_addr}:{c.local_port}", f"{c.remote_addr}:{c.remote_port}" if c.remote_addr else "",
             c.process, "; ".join(run.evaluation.flags.get(i, []))) for i, c in enumerate(conns)]
    return NetView("This session", run.sample.captured_at, run.summary, rows, _finding_rows(run.evaluation.findings))


def view_from_stored(stored) -> NetView:
    rows = [(c.protocol, c.state, c.local, c.remote, c.process, c.note) for c in stored.connections]
    return NetView("Stored assessment", stored.captured_at, stored.summary, rows, _finding_rows(stored.findings))


class NetworkPage(BasePage):
    KEY = "network"

    def __init__(self, ctx, runner, parent=None):
        super().__init__(
            "Network Security",
            "Looks at this computer's network adapters and connections, and can check a few ports on a computer you are allowed to test. "
            "It only reads information; it never changes settings or blocks anything.", parent)
        self._ctx = ctx
        self._runner = runner
        self._view: NetView | None = None
        self.tabs = QTabWidget()
        self.body.addWidget(self.tabs)
        self._build_overview()
        self._build_connections()
        self._build_scanner()
        self.finish_layout()
        self._set_view(None)

    # -- tabs ------------------------------------------------------------------------------------------------------
    def _tab(self, title: str) -> QVBoxLayout:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(12)
        self.tabs.addTab(page, title)
        return layout

    def _build_overview(self) -> None:
        layout = self._tab("Overview")
        card, cl = make_card()
        cl.addWidget(section_title("Network assessment"))
        row = QWidget()
        rl = QHBoxLayout(row)
        rl.setContentsMargins(0, 0, 0, 0)
        self.run_button = QPushButton("Run network assessment")
        self.run_button.clicked.connect(self.start_assessment)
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
        self.run_status = QLabel("Reads the adapters and the connection list and checks them against offline rules. Takes a second or two.")
        self.run_status.setWordWrap(True)
        cl.addWidget(self.run_status)
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.summary_label)
        layout.addWidget(card)

        card, cl = make_card()
        cl.addWidget(section_title("Network adapters (live)"))
        self.adapter_note = QLabel()
        self.adapter_note.setWordWrap(True)
        self.adapter_empty = empty_state("No adapter information available.")
        self.adapter_table = read_only_table(["Adapter", "Status", "Speed", "IPv4", "IPv6"])
        refresh = QPushButton("Refresh adapters")
        refresh.clicked.connect(self.refresh_adapters)
        cl.addWidget(self.adapter_empty)
        cl.addWidget(self.adapter_table)
        cl.addWidget(self.adapter_note)
        row2 = QHBoxLayout()
        row2.addWidget(refresh)
        row2.addStretch(1)
        cl.addLayout(row2)
        layout.addWidget(card)

        card, cl = make_card()
        cl.addWidget(section_title("Potential findings"))
        self.findings = FindingsPanel("No assessment has been run yet.")
        cl.addWidget(self.findings)
        layout.addWidget(card)

        card, cl = make_card()
        cl.addWidget(section_title("Previous network activity"))
        self.hist_empty = empty_state("No earlier network assessments or scans.")
        self.hist_table = read_only_table(["Time (local)", "Kind", "Target", "Status"])
        cl.addWidget(self.hist_empty)
        cl.addWidget(self.hist_table)
        layout.addWidget(card)
        layout.addStretch(1)

    def _build_connections(self) -> None:
        layout = self._tab("Connections")
        card, cl = make_card()
        cl.addWidget(section_title("Connections from the last assessment"))
        top = QHBoxLayout()
        top.addWidget(QLabel("Show:"))
        self.filter = QComboBox()
        self.filter.addItems(["All", "Listening", "Established", "Flagged as potential"])
        self.filter.currentIndexChanged.connect(self._fill_connections)
        top.addWidget(self.filter)
        top.addStretch(1)
        cl.addLayout(top)
        self.conn_empty = empty_state("No connection list yet. Run a network assessment on the Overview tab.")
        self.conn_table = read_only_table(["Protocol", "State", "Local address", "Remote address", "Process", "Note"])
        self.conn_count = QLabel()
        self.conn_note = QLabel("A connection list is a snapshot; connections open and close constantly. Process names appear as (unknown) when "
                                "Windows does not share them with a standard account. A note means a rule pointed at the entry; it is a lead, not proof.")
        self.conn_note.setWordWrap(True)
        for w in (self.conn_empty, self.conn_table, self.conn_count, self.conn_note):
            cl.addWidget(w)
        layout.addWidget(card)
        layout.addStretch(1)

    def _build_scanner(self) -> None:
        layout = self._tab("Port scanner")
        card, cl = make_card()
        cl.addWidget(section_title("Check ports on one computer you are allowed to test"))
        info = QLabel(
            "Only ONE target is allowed: this computer (127.0.0.1) or an address on your own private network, such as 192.168.1.10. "
            "Addresses on the internet, ranges and lists are refused. The check only tries to open a TCP connection to each port "
            f"(at most {MAX_PORTS} ports, up to {TIMEOUT_SECONDS:g} seconds each); it does not log in, send exploits or read any data.")
        info.setWordWrap(True)
        cl.addWidget(info)
        form = QHBoxLayout()
        form.addWidget(QLabel("Target:"))
        self.target_edit = QLineEdit("127.0.0.1")
        self.target_edit.setMaxLength(100)
        self.target_edit.setPlaceholderText("127.0.0.1 or 192.168.1.10")
        form.addWidget(self.target_edit, 1)
        cl.addLayout(form)
        pform = QHBoxLayout()
        pform.addWidget(QLabel("Ports:"))
        self.ports_edit = QLineEdit(",".join(str(p) for p in COMMON_PORTS))
        self.ports_edit.setMaxLength(400)
        pform.addWidget(self.ports_edit, 1)
        self.common_button = QPushButton("Common ports")
        self.common_button.clicked.connect(lambda: self.ports_edit.setText(",".join(str(p) for p in COMMON_PORTS)))
        pform.addWidget(self.common_button)
        cl.addLayout(pform)
        self.auth_check = QCheckBox(AUTHORIZATION_TEXT)
        self.auth_check.toggled.connect(self._update_buttons)
        cl.addWidget(self.auth_check)
        row = QHBoxLayout()
        self.scan_button = QPushButton("Start scan")
        self.scan_button.setEnabled(False)
        self.scan_button.clicked.connect(self.start_scan)
        self.scan_cancel = QPushButton("Cancel")
        self.scan_cancel.setEnabled(False)
        self.scan_cancel.clicked.connect(self.cancel_job)
        row.addWidget(self.scan_button)
        row.addWidget(self.scan_cancel)
        row.addStretch(1)
        cl.addLayout(row)
        self.scan_status = QLabel("Tick the box above to enable the scan.")
        self.scan_status.setWordWrap(True)
        cl.addWidget(self.scan_status)
        layout.addWidget(card)

        card, cl = make_card()
        cl.addWidget(section_title("Scan result"))
        self.scan_summary = QLabel()
        self.scan_summary.setWordWrap(True)
        self.scan_empty = empty_state("No scan has been run yet.")
        self.scan_table = read_only_table(["Port", "State", "Service"])
        self.scan_note = QLabel("open = a connection succeeded. closed = the computer refused it. no answer = filtered by a firewall, or the "
                                f"computer did not reply within {TIMEOUT_SECONDS:g} seconds. A firewall can hide a port that is really in use.")
        self.scan_note.setWordWrap(True)
        self.scan_findings = FindingsPanel("No open ports found, or no scan yet.")
        for w in (self.scan_summary, self.scan_empty, self.scan_table, self.scan_note, self.scan_findings):
            cl.addWidget(w)
        layout.addWidget(card)
        layout.addStretch(1)

    # -- running ---------------------------------------------------------------------------------------------------
    def is_running(self) -> bool:
        return self._runner.is_running(self.KEY)

    def _update_buttons(self) -> None:
        running = self.is_running()
        self.run_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.scan_button.setEnabled(not running and self.auth_check.isChecked())
        self.scan_cancel.setEnabled(running)
        self.target_edit.setEnabled(not running)
        self.ports_edit.setEnabled(not running)
        self.auth_check.setEnabled(not running)
        self.busy.setVisible(running)
        if not running and not self.auth_check.isChecked():
            self.scan_status.setText("Tick the box above to enable the scan.") if not self.scan_status.text().startswith(("Finished", "Cancelled", "Scan")) else None

    def start_assessment(self) -> None:
        if self._runner.start(self.KEY, self._ctx.network.run_assessment, on_success=self._assessment_done,
                              on_failure=self._assessment_failed, on_cancel=self._cancelled, on_progress=self.run_status.setText):
            self.run_status.setText("Starting...")
            self._update_buttons()

    def start_scan(self) -> None:
        target, ports, authorized = self.target_edit.text(), self.ports_edit.text(), self.auth_check.isChecked()
        svc = self._ctx.portscan

        def job(token, progress):
            return svc.run_scan(target, ports, authorized, token, progress)

        if self._runner.start(self.KEY, job, on_success=self._scan_done, on_failure=self._scan_failed, on_cancel=self._cancelled,
                              on_progress=self.scan_status.setText):
            self.scan_status.setText("Starting...")
            self._update_buttons()

    def cancel_job(self) -> None:
        self._runner.cancel(self.KEY)
        self.cancel_button.setEnabled(False)
        self.scan_cancel.setEnabled(False)
        self.run_status.setText("Cancelling...") if self.tabs.currentIndex() != 2 else self.scan_status.setText("Cancelling...")

    def _assessment_done(self, run) -> None:
        self._update_buttons()
        self.run_status.setText(f"Finished ({run.status}). Saved to the local database.")
        self._set_view(view_from_run(run))
        self.refresh_adapters()
        self._load_history()

    def _assessment_failed(self, error: str) -> None:
        self._update_buttons()
        self.run_status.setText(f"The assessment could not be completed ({error}). Nothing was saved. Details are in the log file.")

    def _scan_done(self, run) -> None:
        self._update_buttons()
        self.scan_status.setText("Finished. Saved to the local database.")
        self._show_scan([(r.port, r.state if r.state != "filtered" else "no answer", r.service) for r in run.report.results], run.summary,
                        _finding_rows(run.findings))
        self._load_history()

    def _scan_failed(self, error: str) -> None:
        self._update_buttons()
        if error.startswith(USER_MESSAGE_PREFIX):
            self.scan_status.setText(error[len(USER_MESSAGE_PREFIX):])
        else:
            self.scan_status.setText(f"The scan could not be completed ({error}). Nothing was saved. Details are in the log file.")

    def _cancelled(self) -> None:
        self._update_buttons()
        self.run_status.setText("Cancelled. Nothing was saved.")
        self.scan_status.setText("Cancelled. Nothing was saved.")

    # -- showing ---------------------------------------------------------------------------------------------------
    def refresh(self) -> None:
        self.refresh_adapters()
        if self.is_running():
            return
        if self._view is None or self._view.source != "This session":
            stored = self._ctx.network_repo.latest_assessment()
            self._set_view(view_from_stored(stored) if stored else None)
            scan = self._ctx.network_repo.latest_scan()
            if scan and self.scan_table.rowCount() == 0:
                self._show_scan([(p.port, p.state if p.state != "filtered" else "no answer", p.service) for p in scan.results],
                                f"Stored scan from {format_local(scan.completed_at or scan.started_at)}. {scan.summary}",
                                [(f.severity, f.title, f.evidence, f.confidence, f.recommendation, f.limitations) for f in scan.findings])
        self._load_history()
        self._update_buttons()

    def reset_after_clear(self) -> None:
        self._set_view(None)
        self._show_scan([], "", [])
        self._load_history()

    def refresh_adapters(self) -> None:
        result = self._ctx.network.collector.adapters()
        if result.data:
            rows = [(a.name, "Up" if a.is_up else "Down", f"{a.speed_mbps} Mbps" if a.speed_mbps else "n/a",
                     ", ".join(a.ipv4) or "-", ", ".join(a.ipv6) or "-") for a in result.data]
            self.adapter_empty.setVisible(False)
            self.adapter_table.setVisible(True)
            fill_table(self.adapter_table, rows, max_visible=10)
            self.adapter_note.setText("Gateway, DNS servers and hardware (MAC) addresses are not read in this version.")
        else:
            self.adapter_empty.setText(f"{result.status.label}: {result.message}")
            self.adapter_empty.setVisible(True)
            self.adapter_table.setVisible(False)
            self.adapter_note.setText("")

    def _load_history(self) -> None:
        rows = self._ctx.network_repo.history(10)
        self.hist_empty.setVisible(not rows)
        self.hist_table.setVisible(bool(rows))
        fill_table(self.hist_table, [(format_local(r.when), r.kind, r.description, r.status) for r in rows], max_visible=8)

    def _set_view(self, view: NetView | None) -> None:
        self._view = view
        if view is None:
            self.summary_label.setText("")
            self.findings.set_findings([], "No assessment has been run yet. Press \"Run network assessment\".")
        else:
            self.summary_label.setText(f"{view.source}: {format_local(view.captured_at)}\n{view.summary}")
            self.findings.set_findings(view.findings, "No potential findings: none of the offline rules matched (see docs/NETWORK.md).")
        self._fill_connections()

    def _fill_connections(self) -> None:
        rows = self._view.connections if self._view else []
        mode = self.filter.currentText()
        if mode == "Listening":
            rows = [r for r in rows if r[1] == "Listening"]
        elif mode == "Established":
            rows = [r for r in rows if r[1] == "Established"]
        elif mode.startswith("Flagged"):
            rows = [r for r in rows if r[5]]
        self.conn_empty.setVisible(self._view is None)
        self.conn_table.setVisible(bool(rows))
        fill_table(self.conn_table, rows, max_visible=14)
        total = len(self._view.connections) if self._view else 0
        self.conn_count.setText(f"Showing {len(rows)} of {total} connection(s)." if self._view else "")

    def _show_scan(self, rows: list[tuple], summary: str, findings: list[tuple]) -> None:
        self.scan_summary.setText(summary)
        self.scan_empty.setVisible(not rows)
        self.scan_table.setVisible(bool(rows))
        fill_table(self.scan_table, rows, max_visible=14)
        self.scan_findings.set_findings(findings, "No open ports were found." if rows else "No scan has been run yet.")
