from __future__ import annotations

from dataclasses import dataclass, field

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QFormLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QSpinBox, QWidget

from cyberguard.analyzers.password_policy import CHECK_LIMITATIONS
from cyberguard.collectors.password_policy_collector import PolicyValues
from cyberguard.core.errors import InputError
from cyberguard.core.time_utils import format_local
from cyberguard.ui.pages.base_page import BasePage, empty_state, make_card, section_title
from cyberguard.ui.widgets.findings_panel import FindingsPanel
from cyberguard.ui.widgets.tables import fill_table, read_only_table

NOT_KNOWN = "Not known"
YES_NO = [NOT_KNOWN, "Yes", "No"]

# (attribute of PolicyValues, label, help text, kind) in the order shown. "spin" = a whole number, "yesno" = Yes / No / Not known.
FIELDS = [
    ("min_length", "Minimum password length", "characters", "spin"),
    ("max_length_allowed", "Longest password allowed", "characters; 0 = no limit", "spin"),
    ("complexity", "Mix of character types required", "", "yesno"),
    ("max_age_days", "Passwords must be changed every", "days; 0 = never expire", "spin"),
    ("min_age_days", "Passwords can be changed again after", "days", "spin"),
    ("history_count", "Earlier passwords remembered", "passwords", "spin"),
    ("lockout_threshold", "Lock the account after", "failed sign-ins; 0 = never lock", "spin"),
    ("lockout_minutes", "Locked account unlocks after", "minutes; 0 = until an administrator unlocks it", "spin"),
    ("mfa", "A second factor is required", "", "yesno"),
    ("blocklist", "Common and breached passwords are refused", "", "yesno"),
]


@dataclass
class AuditView:
    source: str
    captured_at: str
    status: str
    summary: str
    checks: list[tuple] = field(default_factory=list)  # name, result, severity, evidence, advice
    findings: list[tuple] = field(default_factory=list)  # severity, title, evidence, confidence, advice, limitations


def _finding_rows(findings) -> list[tuple]:
    return [(f.severity.value if hasattr(f.severity, "value") else f.severity, f.title, f.evidence,
             f.confidence.value if hasattr(f.confidence, "value") else f.confidence, f.recommendation, f.limitations) for f in findings]


def view_from_run(run) -> AuditView:
    ev = run.evaluation
    return AuditView(f"This session ({run.source})", run.captured_at, run.status, run.summary,
                     [(c.name, c.result, c.severity.value, c.evidence, c.recommendation) for c in ev.checks], _finding_rows(ev.findings))


def view_from_stored(stored) -> AuditView:
    return AuditView(f"Stored assessment ({stored.source})", stored.completed_at or stored.started_at, stored.status, stored.summary,
                     [(c.name, c.result, c.severity, c.evidence, c.recommendation) for c in stored.checks], _finding_rows(stored.findings))


class AuditPage(BasePage):
    KEY = "audit"

    def __init__(self, ctx, runner, parent=None):
        super().__init__(
            "Security Audit",
            "Reviews the password rules of this computer, or of a policy that you describe, against a documented baseline. A policy is a few "
            "numbers and Yes/No answers. This page never asks for, reads, shows or stores a password, and it only reads: it never changes a "
            "Windows setting.", parent)
        self._ctx = ctx
        self._runner = runner
        self._view: AuditView | None = None
        self._inputs: dict[str, QWidget] = {}
        self._build_local_card()
        self._build_entered_card()
        self._build_result_card()
        self._build_context_card()
        self._build_history_card()
        self.finish_layout()
        self._set_view(None)

    # -- layout ----------------------------------------------------------------------------------------------------
    def _build_local_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Password policy of this computer"))
        row = QWidget()
        rl = QHBoxLayout(row)
        rl.setContentsMargins(0, 0, 0, 0)
        self.run_button = QPushButton("Check this computer's password policy")
        self.run_button.clicked.connect(self.start_local)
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
        self.run_status = QLabel(
            "Shows the password and lockout policy that Windows reports for this computer (the read-only command \"net accounts\"). "
            "It takes a second or two. A policy set by an organization or a domain can differ from what is shown.")
        self.run_status.setWordWrap(True)
        cl.addWidget(self.run_status)
        self.body.addWidget(card)

    def _build_entered_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Check a policy you describe"))
        note = QLabel("Describe the rules of a policy (yours, or one you are reviewing) and press Assess. Enter settings only: numbers and Yes/No. "
                      "There is no field for a password, and you should never type one here. Leave a value as \"Not known\" if you do not know it: "
                      "it is then shown as Unavailable and is not assumed.")
        note.setWordWrap(True)
        cl.addWidget(note)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        for attr, label, help_text, kind in FIELDS:
            if kind == "spin":
                w: QWidget = QSpinBox()
                w.setRange(-1, 99999)
                w.setSpecialValueText(NOT_KNOWN)  # the lowest value (-1) means "not known"
                w.setValue(-1)
                w.setSuffix("")
            else:
                w = QComboBox()
                w.addItems(YES_NO)
            w.setObjectName(f"in_{attr}")
            self._inputs[attr] = w
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(0, 0, 0, 0)
            rl.addWidget(w)
            if help_text:
                hint = QLabel(help_text)
                hint.setObjectName("pageSubtitle")
                hint.setWordWrap(True)  # so the row can shrink instead of forcing the whole page wider than the window
                rl.addWidget(hint, 1)
            form.addRow(label, row)
        cl.addLayout(form)
        buttons = QHBoxLayout()
        self.assess_button = QPushButton("Assess this policy")
        self.assess_button.clicked.connect(self.assess_entered)
        self.reset_button = QPushButton("Reset values")
        self.reset_button.clicked.connect(self.reset_inputs)
        buttons.addWidget(self.assess_button)
        buttons.addWidget(self.reset_button)
        buttons.addStretch(1)
        cl.addLayout(buttons)
        self.entered_status = QLabel("")
        self.entered_status.setWordWrap(True)
        cl.addWidget(self.entered_status)
        self.body.addWidget(card)

    def _build_result_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Latest audit"))
        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.summary_label)
        self.checks_empty = empty_state("No audit has been run yet. Check this computer's policy, or describe a policy above.")
        self.checks_table = read_only_table(["Check", "Result", "Severity", "Evidence"])
        self.checks_table.itemSelectionChanged.connect(self._check_selected)
        self.check_detail = QLabel()
        self.check_detail.setWordWrap(True)
        self.check_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.checks_note = QLabel("Pass = fine against the baseline. Fail / Warning = worth reviewing. Not applicable = the setting has no effect "
                                  "here. Unavailable = the value is not known, so nothing is assumed. The baseline is a guide for a review, "
                                  "not a compliance test (see docs/SECURITY_AUDIT.md).")
        self.checks_note.setWordWrap(True)
        for w in (self.checks_empty, self.checks_table, self.check_detail, self.checks_note):
            cl.addWidget(w)
        cl.addWidget(section_title("Findings"))
        self.findings = FindingsPanel("No audit has been run yet.")
        cl.addWidget(self.findings)
        self.body.addWidget(card)

    def _build_context_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Security configuration (from your latest check)"))
        self.context_label = QLabel()
        self.context_label.setWordWrap(True)
        self.context_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cl.addWidget(self.context_label)
        self.body.addWidget(card)

    def _build_history_card(self) -> None:
        card, cl = make_card()
        cl.addWidget(section_title("Previous audits"))
        self.hist_empty = empty_state("No earlier audits.")
        self.hist_table = read_only_table(["Time (local)", "Source", "Status", "Summary"])
        cl.addWidget(self.hist_empty)
        cl.addWidget(self.hist_table)
        self.body.addWidget(card)

    # -- reading the form ------------------------------------------------------------------------------------------
    def entered_values(self) -> PolicyValues:
        values: dict[str, int | bool | None] = {}
        for attr, _label, _help, kind in FIELDS:
            w = self._inputs[attr]
            if kind == "spin":
                n = w.value()
                values[attr] = None if n < 0 else n
            else:
                text = w.currentText()
                values[attr] = None if text == NOT_KNOWN else text == "Yes"
        return PolicyValues(**values)

    def reset_inputs(self) -> None:
        for attr, _label, _help, kind in FIELDS:
            w = self._inputs[attr]
            w.setValue(-1) if kind == "spin" else w.setCurrentIndex(0)
        self.entered_status.setText("")

    # -- running ---------------------------------------------------------------------------------------------------
    def is_running(self) -> bool:
        return self._runner.is_running(self.KEY)

    def _update_buttons(self) -> None:
        running = self.is_running()
        self.run_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.busy.setVisible(running)

    def start_local(self) -> None:
        if self._runner.start(self.KEY, self._ctx.audit.run_local, on_success=self._done, on_failure=self._failed, on_cancel=self._cancelled,
                              on_progress=self.run_status.setText):
            self.run_status.setText("Starting...")
            self._update_buttons()

    def cancel_job(self) -> None:
        self._runner.cancel(self.KEY)
        self.cancel_button.setEnabled(False)
        self.run_status.setText("Cancelling...")

    def assess_entered(self) -> None:
        try:
            run = self._ctx.audit.assess_entered(self.entered_values())
        except InputError as exc:
            self.entered_status.setText(f"{exc} Nothing was saved.")
            return
        except Exception as exc:  # noqa: BLE001 - show the class only; details are in the log file
            self.entered_status.setText(f"The policy could not be assessed ({type(exc).__name__}). Nothing was saved. Details are in the log file.")
            return
        self.entered_status.setText(f"Finished ({run.status}). Saved to the local database.")
        self._set_view(view_from_run(run))
        self._load_history()

    def _done(self, run) -> None:
        self._update_buttons()
        self.run_status.setText(f"Finished ({run.status}). Saved to the local database.")
        self._set_view(view_from_run(run))
        self._load_history()

    def _failed(self, error: str) -> None:
        self._update_buttons()
        self.run_status.setText(f"The audit could not be completed ({error}). Nothing was saved. Details are in the log file.")

    def _cancelled(self) -> None:
        self._update_buttons()
        self.run_status.setText("Cancelled. Nothing was saved.")

    # -- showing ---------------------------------------------------------------------------------------------------
    def refresh(self) -> None:
        if self.is_running():
            return
        if self._view is None or not self._view.source.startswith("This session"):
            stored = self._ctx.audit_repo.latest()
            self._set_view(view_from_stored(stored) if stored else None)
        self._load_history()
        self._load_context()
        self._update_buttons()

    def reset_after_clear(self) -> None:
        self._set_view(None)
        self._load_history()
        self._load_context()

    def _load_history(self) -> None:
        rows = self._ctx.audit_repo.history(10)
        self.hist_empty.setVisible(not rows)
        self.hist_table.setVisible(bool(rows))
        fill_table(self.hist_table, [(format_local(r.started_at), r.source, r.status, r.summary) for r in rows], max_visible=8)

    def _load_context(self) -> None:
        ctx = self._ctx.audit.config_context()
        if not ctx.available:
            self.context_label.setText("No Security Configuration check has been run yet. Run one on the Security Configuration page; "
                                       "this page only shows its latest result and does not check anything again.")
        elif not ctx.attention:
            self.context_label.setText(f"Latest Security Configuration check ({format_local(ctx.checked_at)}): none of its {ctx.total} checks "
                                       "needs attention. Nothing is checked again here.")
        else:
            items = "; ".join(f"{name} ({result})" for name, result in ctx.attention)
            self.context_label.setText(f"Latest Security Configuration check ({format_local(ctx.checked_at)}): {len(ctx.attention)} of "
                                       f"{ctx.total} checks need attention: {items}. Nothing is checked again here.")

    def _set_view(self, view: AuditView | None) -> None:
        self._view = view
        has = view is not None
        self.checks_empty.setVisible(not has)
        self.checks_table.setVisible(has)
        self.check_detail.setText("")
        if not has:
            self.summary_label.setText("")
            self.findings.set_findings([], "No audit has been run yet.")
            fill_table(self.checks_table, [])
        else:
            self.summary_label.setText(f"{view.source}: {format_local(view.captured_at)}\n{view.summary}")
            fill_table(self.checks_table, [(c[0], c[1], c[2], c[3]) for c in view.checks], max_visible=12)
            self.check_detail.setText("Select a check to see the advice and its limitations.")
            self.findings.set_findings(view.findings, "No findings: every value that was known looked fine against the baseline.")

    def _check_selected(self) -> None:
        selected = self.checks_table.selectionModel().selectedRows()
        if not (selected and self._view and selected[0].row() < len(self._view.checks)):
            return
        name, result, _sev, _evidence, advice = self._view.checks[selected[0].row()]
        if not advice:
            advice = "Nothing to change." if result in ("Pass", "Not applicable") else "This could not be checked, so there is nothing to act on."
        self.check_detail.setText(f"Advice: {advice}\nLimitations: {CHECK_LIMITATIONS.get(name, '')}")
