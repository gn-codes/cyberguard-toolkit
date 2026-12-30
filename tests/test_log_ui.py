from pathlib import Path

import pytest
from PySide6.QtWidgets import QFileDialog, QLineEdit

from cyberguard.ui.main_window import MainWindow
from cyberguard.ui.pages import log_page

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.fixture
def window(qtbot, ctx):
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("logs")
    return w


def analyze(qtbot, page, path):
    page.analyze_path(str(path))
    qtbot.waitUntil(lambda: page.run_status.text().startswith(("Finished", "Cancelled")) or "Nothing was saved" in page.run_status.text(), timeout=20000)


def test_page_is_real_with_one_filter_box_and_no_password_style_input(window):
    page = window.pages["logs"]
    edits = page.findChildren(QLineEdit)
    assert [e.objectName() for e in edits] == ["logFilter"] and edits[0].echoMode() == QLineEdit.EchoMode.Normal
    assert not page.choose_button.isHidden() and not page.analyze_button.isEnabled() and not page.cancel_button.isEnabled()


def test_empty_states_before_any_import(window):
    page = window.pages["logs"]
    assert not page.entries_empty.isHidden() and page.entries_table.isHidden() and not page.timeline_empty.isHidden() and page.hist_table.isHidden()
    assert page.page_label.text() == ""


def test_choose_button_uses_the_dialog_and_enables_analyze_without_reading_the_file(window, monkeypatch, ctx):
    seen = {}

    def fake(parent, title, folder, flt):
        seen.update(title=title, flt=flt)
        return str(SAMPLES / "sample_auth.log"), flt

    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(fake))
    page = window.pages["logs"]
    page.choose_button.click()
    assert "*.log" in seen["flt"] and "*.csv" in seen["flt"] and "*.txt" in seen["flt"]
    assert page.analyze_button.isEnabled() and "sample_auth.log" in page.file_label.text()
    assert ctx.log_repo.latest() is None  # choosing alone reads nothing


def test_cancelled_dialog_changes_nothing(window, monkeypatch):
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a: ("", "")))
    page = window.pages["logs"]
    page.choose_button.click()
    assert not page.analyze_button.isEnabled() and page.file_label.text() == "No file chosen."


def test_analysis_fills_every_tab(qtbot, window):
    page = window.pages["logs"]
    analyze(qtbot, page, SAMPLES / "sample_auth.log")
    assert page.run_status.text().startswith("Finished (Completed)")
    assert "This session" in page.summary_label.text() and "13 line(s) read" in page.summary_label.text()
    titles = [page.findings.table.item(r, 1).text() for r in range(page.findings.table.rowCount())]
    assert any("repeated failed sign-ins" in t for t in titles)
    assert page.entries_table.rowCount() == 13 and "13 matching" in page.page_label.text()
    assert page.timeline_table.rowCount() == 10 and page.timeline_table.item(0, 0).text() <= page.timeline_table.item(9, 0).text()
    assert page.hist_table.rowCount() == 1 and page.hist_table.item(0, 1).text() == "sample_auth.log"
    assert "Z" in page.timeline_note.text() and page.analyze_button.isEnabled()


def test_filters_by_level_text_and_flag(qtbot, window):
    page = window.pages["logs"]
    analyze(qtbot, page, SAMPLES / "sample_web_access.log")
    assert page.entries_table.rowCount() == 17
    page.flagged_only.setChecked(True)
    assert page.entries_table.rowCount() == 4
    page.flagged_only.setChecked(False)
    page.level_filter.setCurrentText("Warning")
    assert page.entries_table.rowCount() == 3
    page.level_filter.setCurrentText("All")
    page.text_filter.setText("SQLMAP")
    assert page.entries_table.rowCount() == 1 and "sqlmap" in page.entries_table.item(0, 6).text()
    page.text_filter.setText("no such text anywhere")
    assert page.entries_table.rowCount() == 0 and "No entries match" in page.page_label.text()


def test_pagination(qtbot, window, tmp_path):
    p = tmp_path / "many.log"
    p.write_text("".join(f"2026-03-10 10:00:{i % 60:02d} INFO line number {i}\n" for i in range(450)), encoding="utf-8")
    page = window.pages["logs"]
    analyze(qtbot, page, p)
    assert page.entries_table.rowCount() == log_page.PAGE_SIZE and "Page 1 of 3" in page.page_label.text()
    assert not page.prev_button.isEnabled() and page.next_button.isEnabled()
    page.next_button.click()
    page.next_button.click()
    assert page.entries_table.rowCount() == 50 and "Page 3 of 3" in page.page_label.text() and not page.next_button.isEnabled()
    assert page.entries_table.item(0, 0).text() == "401"
    page.prev_button.click()
    assert "Page 2 of 3" in page.page_label.text()


def test_timeline_lists_flagged_and_error_lines_in_time_order_and_counts_untimed(qtbot, window, tmp_path):
    p = tmp_path / "t.log"
    p.write_text("2026-03-10 10:05:00 ERROR late\n2026-03-10 10:01:00 ERROR early\nplain no time\nERROR no time here\n", encoding="utf-8")
    page = window.pages["logs"]
    analyze(qtbot, page, p)
    assert [page.timeline_table.item(r, 5).text() for r in range(page.timeline_table.rowCount())] == [
        "2026-03-10 10:01:00 ERROR early", "2026-03-10 10:05:00 ERROR late"]
    assert "1 flagged or error entry has no readable time" in page.timeline_note.text()


def test_refusals_show_a_friendly_message_and_save_nothing(qtbot, window, ctx, tmp_path):
    page = window.pages["logs"]
    bad = tmp_path / "x.exe"
    bad.write_bytes(b"MZ")
    analyze(qtbot, page, bad)
    assert "Only .log, .txt and .csv" in page.run_status.text() and "Nothing was saved" in page.run_status.text()
    assert ctx.log_repo.latest() is None and page.analyze_button.isEnabled()
    binary = tmp_path / "b.log"
    binary.write_bytes(b"\x00\x01\x02" * 100)
    analyze(qtbot, page, binary)
    assert "does not look like a text log" in page.run_status.text()


def test_unexpected_failure_shows_the_class_name_only(qtbot, window, ctx, tmp_path):
    def boom(path, token):
        raise RuntimeError("do not show this")

    ctx.logs._reader = boom
    page = window.pages["logs"]
    analyze(qtbot, page, tmp_path / "a.log")
    assert "RuntimeError" in page.run_status.text() and "do not show" not in page.run_status.text()


def test_cancel_returns_quickly_and_saves_nothing(qtbot, window, ctx, tmp_path):
    p = tmp_path / "big.log"
    p.write_text("2026-03-10 10:00:00 INFO a line of text\n" * 200000, encoding="utf-8")
    page = window.pages["logs"]
    page.analyze_path(str(p))
    qtbot.waitUntil(lambda: page.cancel_button.isEnabled(), timeout=3000)
    page.cancel_button.click()
    qtbot.waitUntil(lambda: not page.is_running(), timeout=15000)
    assert ctx.log_repo.latest() is None or page.run_status.text().startswith("Finished")  # a very fast machine may finish first


def test_stored_import_is_shown_after_a_restart_and_history_resets_on_clear(qtbot, ctx, window):
    page = window.pages["logs"]
    analyze(qtbot, page, SAMPLES / "sample_events.csv")
    window.close()
    again = MainWindow(ctx)
    qtbot.addWidget(again)
    again.show()
    again.navigate("logs")
    p2 = again.pages["logs"]
    assert "Stored import" in p2.summary_label.text() and p2.entries_table.rowCount() == 10 and p2.findings.table.rowCount() == 3
    ctx.maintenance.clear_history()
    again._on_history_cleared()
    assert p2.summary_label.text() == "" and p2.entries_table.isHidden() and p2.hist_table.isHidden() and p2.findings.table.isHidden()


def test_flag_labels_are_shown_in_the_table(qtbot, window):
    page = window.pages["logs"]
    analyze(qtbot, page, SAMPLES / "sample_app.log")
    flags = {page.entries_table.item(r, 5).text() for r in range(page.entries_table.rowCount())}
    assert "Encoded PowerShell" in flags and "Secret in log" in flags


def test_refused_file_does_not_leave_the_previous_summary_next_to_it(qtbot, window, tmp_path):
    page = window.pages["logs"]
    analyze(qtbot, page, SAMPLES / "sample_web_access.log")
    assert "sample_web_access.log" in page.summary_label.text() and page.findings.table.rowCount() == 4
    bad = tmp_path / "x.exe"
    bad.write_bytes(b"MZ")
    analyze(qtbot, page, bad)
    assert page.summary_label.text() == "" and page.findings.table.rowCount() == 0
    assert "not analysed" in page.findings.empty.text()


def test_findings_table_shows_every_column_in_full_at_a_normal_window_size(qtbot, window):
    page = window.pages["logs"]
    window.resize(1100, 720)
    analyze(qtbot, page, SAMPLES / "sample_web_access.log")
    table = page.findings.table
    qtbot.wait(100)
    widths = [table.columnWidth(c) for c in range(4)]
    assert sum(widths) <= table.viewport().width() + 2          # nothing is pushed off to the right
    header = table.horizontalHeader()
    assert widths[3] >= header.sectionSizeHint(3)                # "Confidence" is not cut
    assert not table.horizontalScrollBar().isVisible()
