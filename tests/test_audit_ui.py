import pytest
from PySide6.QtWidgets import QComboBox, QLineEdit, QSpinBox

from cyberguard.collectors.password_policy_collector import PasswordPolicyCollector
from cyberguard.ui.main_window import MainWindow
from tests.fakes_audit import NET_ACCOUNTS_DEFAULT, NET_ACCOUNTS_STRONG, FakeNetRunner


@pytest.fixture
def window(qtbot, ctx):
    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner())
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("audit")
    return w


def run_local(qtbot, page):
    page.run_button.click()
    qtbot.waitUntil(lambda: page.run_status.text().startswith(("Finished", "Cancelled", "The audit")), timeout=10000)


def test_page_is_real_and_has_no_text_box_at_all_only_numbers_and_choices(window):
    page = window.pages["audit"]
    assert page.run_button.isEnabled() and not page.cancel_button.isEnabled()
    edits = page.findChildren(QLineEdit)
    # the only line edits are the ones inside the number boxes; none can hold free text or a password
    assert all(isinstance(e.parent(), QSpinBox) for e in edits)
    assert all(e.echoMode() == QLineEdit.EchoMode.Normal for e in edits)
    assert len(page.findChildren(QSpinBox)) == 7 and len(page.findChildren(QComboBox)) == 3
    text = " ".join(w.text() for w in page.findChildren(__import__("PySide6.QtWidgets", fromlist=["QLabel"]).QLabel))
    assert "never asks for" in text and "no field for a password" in text


def test_empty_states_before_any_audit(window):
    page = window.pages["audit"]
    assert not page.checks_empty.isHidden() and page.checks_table.isHidden() and page.hist_table.isHidden()
    page.refresh()
    assert "No Security Configuration check has been run yet" in page.context_label.text()


def test_local_policy_check_fills_the_page(qtbot, window):
    page = window.pages["audit"]
    run_local(qtbot, page)
    assert "Finished (Completed)" in page.run_status.text()
    assert page.checks_table.rowCount() == 7 and page.findings.table.rowCount() == 3
    assert "This computer" in page.summary_label.text() and not page.hist_table.isHidden()
    page.checks_table.selectRow(0)
    assert "Advice:" in page.check_detail.text() and "Limitations:" in page.check_detail.text()


def test_unreadable_policy_shows_the_status_not_a_guess(qtbot, ctx, window):
    from cyberguard.collectors import windows_commands as wc

    ctx.audit.collector = PasswordPolicyCollector(FakeNetRunner(result=wc.CommandResult(wc.DENIED, None, "Windows refused.")))
    page = window.pages["audit"]
    run_local(qtbot, page)
    assert "Finished (Partial)" in page.run_status.text() and page.checks_table.rowCount() == 1
    assert page.checks_table.item(0, 1).text() == "Permission required" and page.findings.table.rowCount() == 0


def set_spin(page, attr, value):
    page._inputs[attr].setValue(value)


def test_entered_policy_flow(window):
    page = window.pages["audit"]
    set_spin(page, "min_length", 6)
    set_spin(page, "lockout_threshold", 0)
    page._inputs["mfa"].setCurrentText("No")
    page.assess_button.click()
    assert "Finished (Partial)" in page.entered_status.text() and "Entered policy" in page.summary_label.text()
    titles = [page.findings.table.item(r, 1).text() for r in range(page.findings.table.rowCount())]
    assert any(t.startswith("Minimum password length") for t in titles) and any(t.startswith("Multi-factor") for t in titles)


def test_not_known_is_the_default_and_means_unavailable_not_good(window):
    page = window.pages["audit"]
    vals = page.entered_values()
    assert vals.known_count() == 0
    page.assess_button.click()
    assert "at least one value" in page.entered_status.text() and "Nothing was saved" in page.entered_status.text()
    assert page.checks_table.isHidden()


def test_zero_is_a_real_value_and_not_the_same_as_not_known(window):
    page = window.pages["audit"]
    set_spin(page, "lockout_threshold", 0)
    assert page.entered_values().lockout_threshold == 0 and page.entered_values().min_length is None
    page._inputs["complexity"].setCurrentText("No")
    assert page.entered_values().complexity is False
    page._inputs["complexity"].setCurrentText("Yes")
    assert page.entered_values().complexity is True


def test_reset_returns_every_field_to_not_known(window):
    page = window.pages["audit"]
    set_spin(page, "min_length", 12)
    page._inputs["mfa"].setCurrentText("Yes")
    page.reset_button.click()
    assert page.entered_values().known_count() == 0


def test_out_of_range_number_is_refused_in_plain_words(window):
    page = window.pages["audit"]
    set_spin(page, "min_length", 500)
    page.assess_button.click()
    assert "must be between 0 and 128" in page.entered_status.text() and "Nothing was saved" in page.entered_status.text()


def test_stored_audit_is_shown_after_a_restart_and_clear_resets(qtbot, ctx, window):
    page = window.pages["audit"]
    run_local(qtbot, page)
    w2 = MainWindow(ctx)
    qtbot.addWidget(w2)
    w2.show()
    w2.navigate("audit")
    p2 = w2.pages["audit"]
    assert "Stored assessment" in p2.summary_label.text() and p2.findings.table.rowCount() == 3 and not p2.hist_table.isHidden()
    ctx.maintenance.clear_history()
    p2.reset_after_clear()
    assert p2.summary_label.text() == "" and p2.hist_table.isHidden() and p2.checks_table.isHidden()


def test_configuration_context_card_shows_the_latest_stored_check(window, ctx):
    ctx.config_repo.save_run(started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:05Z", status="Completed", summary="s",
                             checked_at="2026-01-01T00:00:05Z", checks=[("UAC", "Fail", "High", "off", "on"), ("Firewall", "Pass", "Info", "on", "")],
                             startup=[], findings=[])
    page = window.pages["audit"]
    page.refresh()
    assert "1 of 2 checks need attention" in page.context_label.text() and "UAC (Fail)" in page.context_label.text()


def test_clear_history_is_refused_while_an_audit_runs_and_a_second_start_is_ignored(qtbot, ctx, window):
    import threading

    gate = threading.Event()

    class Slow:
        def run(self):
            from cyberguard.collectors.windows_commands import OK, CommandResult

            gate.wait(10)
            return CommandResult(OK, {"text": NET_ACCOUNTS_STRONG})

    ctx.audit.collector = PasswordPolicyCollector(Slow())
    page = window.pages["audit"]
    page.run_button.click()
    assert page.is_running() and not page.run_button.isEnabled() and page.cancel_button.isEnabled()
    page.start_local()  # no duplicate job
    settings = window.pages["settings"]
    settings.clear_history()
    assert "An assessment is running" in settings.copy_status.text()
    gate.set()
    qtbot.waitUntil(lambda: page.run_status.text().startswith("Finished"), timeout=10000)
    assert page.findings.table.rowCount() == 0 and not page.is_running() and page.run_button.isEnabled()


def test_cancel_button_stops_a_running_audit_and_saves_nothing(qtbot, ctx, window):
    import threading

    gate = threading.Event()

    class Slow:
        def run(self):
            from cyberguard.collectors.windows_commands import OK, CommandResult

            gate.wait(10)
            return CommandResult(OK, {"text": NET_ACCOUNTS_STRONG})

    ctx.audit.collector = PasswordPolicyCollector(Slow())
    page = window.pages["audit"]
    page.run_button.click()
    page.cancel_button.click()
    gate.set()
    qtbot.waitUntil(lambda: page.run_status.text().startswith("Cancelled"), timeout=10000)
    assert ctx.audit_repo.latest() is None and page.run_button.isEnabled()
