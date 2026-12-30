import pytest
from PySide6.QtWidgets import QLineEdit, QPushButton

from cyberguard.collectors import security_config_collector as c
from cyberguard.ui.main_window import MainWindow
from tests.fakes_config import RUN_USER, good_values, make_collector


@pytest.fixture
def window(qtbot, ctx):
    ctx.config.collector = make_collector(lists={RUN_USER: [("Teams", "teams.exe"), ("Upd", "powershell -enc AAAA")]})[0]
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("config")
    return w


def run_check(qtbot, page):
    page.run_button.click()
    qtbot.waitUntil(lambda: page.run_status.text().startswith("Finished"), timeout=10000)


def test_page_is_real_and_has_no_inputs(window):
    page = window.pages["config"]
    assert [b.text() for b in page.findChildren(QPushButton)] == ["Run security configuration check", "Cancel"]
    assert page.findChildren(QLineEdit) == []
    assert page.cancel_button.isEnabled() is False
    from PySide6.QtWidgets import QLabel

    assert any("never changes a setting" in label.text() for label in page.findChildren(QLabel))


def test_empty_state_before_any_run(window):
    page = window.pages["config"]
    assert not page.checks_empty.isHidden() and page.checks_table.isHidden() and not page.startup_empty.isHidden()
    assert page.hist_table.isHidden()


def test_run_shows_checks_findings_startup_and_history(qtbot, window):
    page = window.pages["config"]
    run_check(qtbot, page)
    assert page.checks_table.rowCount() == 12 and page.checks_table.isVisible()
    assert page.startup_table.rowCount() == 2 and "Showing 2 of 2" in page.startup_count.text()
    titles = [page.findings.table.item(r, 1).text() for r in range(page.findings.table.rowCount())]
    assert any(t.startswith("Potential unusual startup entry: Upd") for t in titles)
    assert page.hist_table.rowCount() == 1 and "Completed" in page.hist_table.item(0, 1).text()
    assert "This session" in page.summary_label.text() and page.run_button.isEnabled()


def test_selecting_a_check_shows_advice_and_limitations(qtbot, ctx):
    values = good_values()
    values[("HKLM", c._SMB_SERVER, "SMB1")] = 1
    ctx.config.collector = make_collector(values=values)[0]
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("config")
    page = w.pages["config"]
    run_check(qtbot, page)
    row = next(r for r in range(page.checks_table.rowCount()) if page.checks_table.item(r, 0).text() == "SMBv1")
    assert page.checks_table.item(row, 1).text() == "Fail"
    page.checks_table.selectRow(row)
    assert "Advice:" in page.check_detail.text() and "does not change it" in page.check_detail.text() and "Limitations:" in page.check_detail.text()
    pass_row = next(r for r in range(page.checks_table.rowCount()) if page.checks_table.item(r, 1).text() == "Pass")
    page.checks_table.selectRow(pass_row)
    assert "Nothing to change" in page.check_detail.text()


def test_startup_filters(qtbot, window):
    page = window.pages["config"]
    run_check(qtbot, page)
    page.filter.setCurrentIndex(1)
    assert page.startup_table.rowCount() == 1 and page.startup_table.item(0, 1).text() == "Upd"
    page.filter.setCurrentIndex(2)
    assert page.startup_table.rowCount() == 0  # first run: nothing can be called new
    page.filter.setCurrentIndex(0)
    assert page.startup_table.rowCount() == 2


def test_second_run_marks_new_entries_and_filter_shows_them(qtbot, ctx):
    coll, reg, _ = make_collector(lists={RUN_USER: [("a", "a.exe")]})
    ctx.config.collector = coll
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("config")
    page = w.pages["config"]
    run_check(qtbot, page)
    reg.lists[RUN_USER] = [("a", "a.exe"), ("b", "b.exe")]
    page.run_status.setText("")
    run_check(qtbot, page)
    page.filter.setCurrentIndex(2)
    assert page.startup_table.rowCount() == 1 and page.startup_table.item(0, 1).text() == "b"


def test_stored_result_is_shown_after_a_restart(qtbot, ctx, window):
    run_check(qtbot, window.pages["config"])
    window.close()
    again = MainWindow(ctx)
    qtbot.addWidget(again)
    again.show()
    again.navigate("config")
    page = again.pages["config"]
    assert "Stored assessment" in page.summary_label.text() and page.checks_table.rowCount() == 12 and page.startup_table.rowCount() == 2


def test_cancel_returns_quickly_and_saves_nothing(qtbot, ctx):
    class Slow:
        def collect(self, token, progress):
            for _ in range(200):
                token.sleep(0.05)
                token.raise_if_cancelled()

    ctx.config.collector = Slow()
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("config")
    page = w.pages["config"]
    page.run_button.click()
    qtbot.waitUntil(lambda: page.cancel_button.isEnabled(), timeout=3000)
    page.cancel_button.click()
    qtbot.waitUntil(lambda: page.run_status.text().startswith("Cancelled"), timeout=5000)
    assert "Nothing was saved" in page.run_status.text() and page.run_button.isEnabled() and ctx.config_repo.latest() is None


def test_failure_shows_a_friendly_message_with_the_class_name_only(qtbot, ctx):
    class Broken:
        def collect(self, token, progress):
            raise RuntimeError("do not show this detail")

    ctx.config.collector = Broken()
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("config")
    page = w.pages["config"]
    page.run_button.click()
    qtbot.waitUntil(lambda: "could not be completed" in page.run_status.text(), timeout=5000)
    assert "RuntimeError" in page.run_status.text() and "do not show" not in page.run_status.text() and "Nothing was saved" in page.run_status.text()


def test_clear_history_resets_the_page(qtbot, window):
    page = window.pages["config"]
    run_check(qtbot, page)
    window._ctx.maintenance.clear_history()
    window._on_history_cleared()
    assert page.checks_table.isHidden() and not page.checks_empty.isHidden() and page.hist_table.isHidden() and page.summary_label.text() == ""


def test_dashboard_lists_the_module_as_available(window):
    d = window.pages["dashboard"]
    d.refresh()
    from cyberguard.ui.texts import MODULE_STATUS

    assert ("Security Configuration", "Available") == next((n, s) for n, s, _ in MODULE_STATUS if n == "Security Configuration")
