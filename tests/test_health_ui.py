import pytest
from PySide6.QtWidgets import QPushButton

from cyberguard.collectors.system_collector import SystemCollector
from cyberguard.services.health_service import HealthService
from cyberguard.ui.main_window import MainWindow
from tests.fakes import FakePsutil, FakeProc, part, usage


@pytest.fixture
def window(qtbot, ctx):
    ps = FakePsutil(mem_percent=60.0, mem_available=int(8 * 1024 ** 3 * 0.4), partitions=[part("C:\\")], usages={"C:\\": usage(100, 91)},
                    procs=[FakeProc(7, "alpha.exe", cpu=4.0, rss=200_000_000), FakeProc(9, "locked.exe", deny=True)])
    ctx.health = HealthService(SystemCollector(ps, cpu_samples=1, cpu_interval=0.05), ctx.health_repo, ctx.activity)
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("health")
    return w


def run_and_wait(qtbot, page):
    page.start_run()
    qtbot.waitUntil(lambda: not page.is_running() and "Finished" in page.run_status.text(), timeout=8000)


def test_health_page_is_real_and_has_run_and_cancel(window):
    page = window.pages["health"]
    labels = {b.text() for b in page.findChildren(QPushButton)}
    assert labels == {"Run assessment", "Cancel"}
    assert page.run_button.isEnabled() and not page.cancel_button.isEnabled()
    assert not page.result_empty.isHidden()  # honest empty state before any run


def test_run_shows_results_and_disables_buttons_while_running(window, qtbot):
    page = window.pages["health"]
    page.start_run()
    assert not page.run_button.isEnabled() and page.cancel_button.isEnabled() and page.is_running()
    qtbot.waitUntil(lambda: not page.is_running(), timeout=8000)
    qtbot.waitUntil(lambda: "Finished" in page.run_status.text(), timeout=3000)
    assert page.run_button.isEnabled() and not page.cancel_button.isEnabled()
    assert page.badge.status == "Warning"  # drive is 91% full
    assert page.storage_table.rowCount() == 1 and page.storage_table.item(0, 0).text() == "C:\\"
    assert page.proc_table.rowCount() == 2 and page.find_table.rowCount() == 1
    assert "could not be fully read" in page.proc_note.text()
    assert page.hist_table.rowCount() == 1


def test_selecting_finding_shows_advice_and_limitations(window, qtbot):
    page = window.pages["health"]
    run_and_wait(qtbot, page)
    page.find_table.selectRow(0)
    assert "Advice:" in page.find_detail.text() and "Limitations:" in page.find_detail.text()


def test_cancel_through_ui_saves_nothing(window, qtbot, ctx):
    page = window.pages["health"]
    ctx.health.collector._cpu_interval = 3.0
    page.start_run()
    qtbot.wait(150)
    page.cancel_run()
    qtbot.waitUntil(lambda: "Cancelled" in page.run_status.text(), timeout=5000)
    assert page.run_button.isEnabled()
    with ctx.db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 0


def test_failure_message_shown_without_details(window, qtbot, ctx):
    page = window.pages["health"]

    def boom(token, progress):
        raise RuntimeError("C:\\Users\\private\\thing")

    ctx.health.run = boom
    page.start_run()
    qtbot.waitUntil(lambda: "could not be completed" in page.run_status.text(), timeout=5000)
    assert "private" not in page.run_status.text() and "RuntimeError" in page.run_status.text()
    assert page.run_button.isEnabled()


def test_last_result_is_loaded_after_restart(window, qtbot, ctx):
    run_and_wait(qtbot, window.pages["health"])
    window.close()
    w2 = MainWindow(ctx)
    qtbot.addWidget(w2)
    w2.show()
    w2.navigate("health")
    page = w2.pages["health"]
    assert page.badge.status == "Warning" and "Stored assessment" in page.when_label.text()
    assert page.storage_table.rowCount() == 1


def test_dashboard_shows_health_after_run(window, qtbot):
    run_and_wait(qtbot, window.pages["health"])
    window.navigate("dashboard")
    d = window.pages["dashboard"]
    assert d.health_empty.isHidden() and d.health_badge.status == "Warning"
    assert "Memory 60.0%" in d.health_label.text()


def test_closing_window_during_run_does_not_hang(window, qtbot, ctx):
    ctx.health.collector._cpu_interval = 5.0
    window.pages["health"].start_run()
    qtbot.wait(150)
    import time

    start = time.time()
    window.close()
    assert time.time() - start < 5  # the 5 s CPU wait is cancelled immediately
    qtbot.waitUntil(lambda: not window.jobs.is_running("health"), timeout=3000)
    with ctx.db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 0
    assert "health_assessment_cancelled" in [e.action for e in ctx.activity.recent(10)]
