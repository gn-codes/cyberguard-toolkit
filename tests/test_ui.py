import pytest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QSpinBox

from cyberguard.ui.main_window import NAV_ITEMS, MainWindow

EXPECTED = ["Dashboard", "Network Security", "System Health", "Security Configuration", "Log Analyzer",
            "Security Audit", "Reports & History", "Settings / About"]


@pytest.fixture
def window(qtbot, ctx):
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    return w


def test_eight_screens_in_order(window):
    assert [window.nav.item(i).text() for i in range(window.nav.count())] == EXPECTED
    assert len(NAV_ITEMS) == 8 and window.stack.count() == 8


def test_navigation_switches_pages(window):
    for key, _ in NAV_ITEMS:
        window.navigate(key)
        assert window.stack.currentWidget() is window.pages[key]


def test_test_mode_banner_and_statusbar(window):
    assert window.findChild(QLabel, "banner") is not None
    texts = [w.text() for w in window.statusBar().findChildren(QLabel)]
    assert "Read-only mode" in texts and any("no data leaves" in t for t in texts)


def test_dashboard_empty_states(window):
    d = window.pages["dashboard"]
    d.refresh()
    assert "No assessments" in d.latest_label.text()
    assert d.activity_table.rowCount() >= 2
    assert not d.sev_empty.isHidden()


def test_dashboard_shows_seeded_findings(window, ctx):
    with ctx.db.connect() as c:
        a = c.execute("INSERT INTO assessments(assessment_type,started_at,status) VALUES ('Demo','2026-01-01T00:00:00Z','Completed')").lastrowid
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at) VALUES (?,?,?,?,?)", (a, "m", "t", "Critical", "x"))
    d = window.pages["dashboard"]
    d.refresh()
    assert d.sev_empty.isHidden()
    assert "Demo" in d.latest_label.text()


def test_settings_page_content(window, ctx):
    s = window.pages["settings"]
    window.navigate("settings")
    assert s.data_form.rowCount() == 7
    text = " ".join(l.text() for l in s.findChildren(QLabel))
    assert str(ctx.paths.data_dir) in text and "read-only" in text and "v1" in text
    diag = s.diagnostics_text()
    assert str(ctx.paths.data_dir) in diag and "password" not in diag.lower()


def test_copy_diagnostics_button(window):
    s = window.pages["settings"]
    window.navigate("settings")
    s.copy_button.click()
    assert "Copied" in s.copy_status.text()
    assert "CyberGuard" in QApplication.clipboard().text()


def test_every_navigation_page_is_a_working_page(window):
    assert all(hasattr(p, "refresh") for p in window.pages.values()) and len(window.pages) == 8


def test_no_password_style_inputs_anywhere(window):
    for page in window.pages.values():
        edits = page.findChildren(QLineEdit)
        for edit in edits:
            assert edit.echoMode() == QLineEdit.EchoMode.Normal
            assert "password" not in (edit.placeholderText() + edit.toolTip() + edit.objectName()).lower()
        if page is window.pages["logs"]:
            assert [e.objectName() for e in edits] == ["logFilter"]  # the only free-text box besides the port scanner's
        elif page is window.pages["audit"]:
            # the audit page only has number boxes; their inner line edits cannot take free text (see test_audit_ui.py)
            assert all(isinstance(e.parent(), QSpinBox) for e in edits)
        elif page is not window.pages["network"]:
            assert edits == []  # only the port scanner's boxes and the log filter exist; no other free-text input anywhere


def test_close_logs_activity(window, ctx):
    window.close()
    assert any(e.action == "app_closed" for e in ctx.activity.recent(10))


def _seed(ctx):
    with ctx.db.connect() as c:
        a = c.execute("INSERT INTO assessments(assessment_type,started_at,status) VALUES ('System Health','2026-01-01T00:00:00Z','Completed')").lastrowid
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at) VALUES (?,?,?,?,?)", (a, "m", "t", "High", "x"))


def test_clear_history_button_confirm_yes_deletes_and_refreshes(window, ctx, monkeypatch):
    _seed(ctx)
    s = window.pages["settings"]
    monkeypatch.setattr(s, "confirm_clear", lambda n: n == 1)
    s.clear_button.click()
    assert "Cleared 1" in s.copy_status.text() and ctx.maintenance.assessment_count() == 0
    assert window.pages["dashboard"].sev_empty.isHidden() is False


def test_clear_history_confirm_no_keeps_everything(window, ctx, monkeypatch):
    _seed(ctx)
    s = window.pages["settings"]
    monkeypatch.setattr(s, "confirm_clear", lambda n: False)
    s.clear_button.click()
    assert "Nothing was deleted" in s.copy_status.text() and ctx.maintenance.assessment_count() == 1


def test_clear_history_with_nothing_stored(window, ctx):
    s = window.pages["settings"]
    s.clear_button.click()
    assert "no assessment history" in s.copy_status.text()


def test_clear_history_resets_health_page(window, ctx, monkeypatch):
    _seed(ctx)
    with ctx.db.connect() as c:
        aid = c.execute("SELECT id FROM assessments").fetchone()[0]
        c.execute("INSERT INTO system_snapshots(assessment_id,captured_at,health_status) VALUES (?,?,?)", (aid, "2026-01-01T00:00:00Z", "Healthy"))
    window.navigate("health")
    window.pages["health"].refresh()
    assert window.pages["health"]._view is not None
    s = window.pages["settings"]
    monkeypatch.setattr(s, "confirm_clear", lambda n: True)
    s.clear_button.click()
    assert window.pages["health"]._view is None and not window.pages["health"].result_empty.isHidden()
