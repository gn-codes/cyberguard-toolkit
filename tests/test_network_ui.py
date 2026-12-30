import socket

import pytest
from PySide6.QtWidgets import QApplication

from cyberguard.collectors.network_collector import NetworkCollector
from cyberguard.collectors.port_scanner import PortScanner
from cyberguard.services.network_service import NetworkService, PortScanService
from cyberguard.ui.main_window import MainWindow
from tests.fakes_net import FakeNetPsutil, FakeSocketModule, conn


@pytest.fixture
def setup(qtbot, ctx):
    fake_sock = FakeSocketModule({23: 0, 80: 0}, delay=0.01)
    ps = FakeNetPsutil(conns=[conn(("0.0.0.0", 23), pid=10), conn(("127.0.0.1", 5000), pid=10),
                              conn(("192.168.1.20", 50000), ("93.184.216.34", 443), status="ESTABLISHED", pid=11)])
    ctx.network = NetworkService(NetworkCollector(ps, socket), ctx.network_repo, ctx.activity)
    ctx.portscan = PortScanService(PortScanner(fake_sock), ctx.network_repo, ctx.activity)
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("network")
    return w, fake_sock


def finish(qtbot, page, text):
    qtbot.waitUntil(lambda: not page.is_running(), timeout=8000)
    qtbot.waitUntil(lambda: text in (page.run_status.text() + page.scan_status.text()), timeout=3000)


def test_scan_button_disabled_until_authorization_ticked(setup):
    w, fake = setup
    p = w.pages["network"]
    assert not p.scan_button.isEnabled()
    p.auth_check.setChecked(True)
    assert p.scan_button.isEnabled()
    p.auth_check.setChecked(False)
    assert not p.scan_button.isEnabled()


def test_defaults_are_safe(setup):
    p = setup[0].pages["network"]
    assert p.target_edit.text() == "127.0.0.1" and not p.auth_check.isChecked()


def test_assessment_shows_connections_findings_and_filters(setup, qtbot):
    w, _ = setup
    p = w.pages["network"]
    p.start_assessment()
    assert not p.run_button.isEnabled() and p.cancel_button.isEnabled()
    finish(qtbot, p, "Finished")
    assert p.findings.table.rowCount() == 1 and "Telnet" in p.findings.table.item(0, 1).text()
    p.findings.table.selectRow(0)
    assert "Advice:" in p.findings.detail.text() and "Limitations:" in p.findings.detail.text()
    assert p.conn_table.rowCount() == 3
    p.filter.setCurrentText("Listening")
    assert p.conn_table.rowCount() == 2
    p.filter.setCurrentText("Established")
    assert p.conn_table.rowCount() == 1
    p.filter.setCurrentText("Flagged as potential")
    assert p.conn_table.rowCount() == 1 and "Telnet" in p.conn_table.item(0, 5).text()
    assert p.adapter_table.rowCount() == 2 and p.hist_table.rowCount() == 1


def test_scan_runs_and_shows_results(setup, qtbot):
    w, fake = setup
    p = w.pages["network"]
    p.target_edit.setText("192.168.1.10")
    p.ports_edit.setText("23,80,81")
    p.auth_check.setChecked(True)
    p.start_scan()
    finish(qtbot, p, "Finished")
    states = {p.scan_table.item(r, 0).text(): p.scan_table.item(r, 1).text() for r in range(p.scan_table.rowCount())}
    assert states == {"23": "open", "80": "open", "81": "closed"}
    assert "2 open" in p.scan_summary.text() and p.scan_findings.table.rowCount() == 2
    assert set(a[0] for a in fake.attempts) == {"192.168.1.10"}


def test_public_target_refused_with_message_and_no_connection(setup, qtbot):
    w, fake = setup
    p = w.pages["network"]
    p.target_edit.setText("8.8.8.8")
    p.auth_check.setChecked(True)
    p.start_scan()
    qtbot.waitUntil(lambda: "not allowed" in p.scan_status.text(), timeout=5000)
    assert fake.attempts == [] and p.scan_button.isEnabled()


def test_cidr_and_too_many_ports_refused(setup, qtbot):
    w, fake = setup
    p = w.pages["network"]
    p.auth_check.setChecked(True)
    p.target_edit.setText("192.168.1.0/24")
    p.start_scan()
    qtbot.waitUntil(lambda: "single" in p.scan_status.text().lower(), timeout=5000)
    p.target_edit.setText("127.0.0.1")
    p.ports_edit.setText("1-500")
    p.start_scan()
    qtbot.waitUntil(lambda: "At most 100" in p.scan_status.text(), timeout=5000)
    assert fake.attempts == []


def test_cancel_scan_via_ui(setup, qtbot):
    w, fake = setup
    fake.delay = 0.2
    p = w.pages["network"]
    p.ports_edit.setText("1-100")
    p.auth_check.setChecked(True)
    p.start_scan()
    qtbot.wait(300)
    p.cancel_job()
    qtbot.waitUntil(lambda: "Cancelled" in p.scan_status.text(), timeout=8000)
    assert p.scan_table.rowCount() == 0 and p.scan_button.isEnabled()


def test_stored_results_shown_after_restart_and_cleared_with_history(setup, qtbot, ctx, monkeypatch):
    w, _ = setup
    p = w.pages["network"]
    p.start_assessment()
    finish(qtbot, p, "Finished")
    p.auth_check.setChecked(True)
    p.start_scan()
    finish(qtbot, p, "Finished")
    w.close()
    w2 = MainWindow(ctx)
    qtbot.addWidget(w2)
    w2.show()
    w2.navigate("network")
    p2 = w2.pages["network"]
    assert "Stored assessment" in p2.summary_label.text() and p2.conn_table.rowCount() == 3 and p2.scan_table.rowCount() > 0
    s = w2.pages["settings"]
    monkeypatch.setattr(s, "confirm_clear", lambda n: True)
    s.clear_button.click()
    assert p2.conn_table.rowCount() == 0 and p2.scan_table.rowCount() == 0 and p2.findings.table.rowCount() == 0


def test_closing_window_during_scan_is_clean(setup, qtbot, ctx):
    w, fake = setup
    fake.delay = 0.3
    p = w.pages["network"]
    p.ports_edit.setText("1-100")
    p.auth_check.setChecked(True)
    p.start_scan()
    qtbot.wait(200)
    w.close()
    qtbot.waitUntil(lambda: not w.jobs.is_running("network"), timeout=5000)
    with ctx.db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 0
