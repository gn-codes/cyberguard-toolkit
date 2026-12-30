"""Phase 7: findings repository, risk summary, CSV/PDF export safety, demo data, service logging, Reports page."""
import csv
import io
import shutil
import subprocess

import pytest

from cyberguard.core.errors import InputError
from cyberguard.reports import csv_export
from cyberguard.reports.safe_output import csv_safe, safe_filename, with_extension, write_file
from cyberguard.repository.report_repo import SCOPE_ALL, SCOPE_CURRENT, FindingFilter
from cyberguard.ui.main_window import MainWindow


def add(ctx, kind="Log Analysis", target="x.log", demo=0, status="Completed", when="2026-01-01T00:00:00Z", findings=()):
    with ctx.db.connect() as c:
        a = c.execute("INSERT INTO assessments(assessment_type,target_label,started_at,completed_at,status,is_demo) VALUES (?,?,?,?,?,?)",
                      (kind, target, when, when, status, demo)).lastrowid
        for sev, st, title, evidence in findings:
            c.execute("INSERT INTO findings(assessment_id,module,title,severity,status,detected_at,evidence,recommendation,confidence,limitations) "
                      "VALUES (?,?,?,?,?,?,?,?,?,?)", (a, "Log Analyzer", title, sev, st, when, evidence, "rec", "Low", "lim"))
    return a


# -- repository ----------------------------------------------------------------------------------------------------------
def test_current_scope_is_latest_non_demo_non_whatif(ctx):
    add(ctx, when="2026-01-01T00:00:00Z", findings=[("High", "Open", "old", "e")])
    add(ctx, when="2026-02-01T00:00:00Z", findings=[("Low", "Open", "new", "e")])
    add(ctx, kind="Security Audit", target="Entered policy", when="2026-03-01T00:00:00Z", findings=[("Critical", "Open", "whatif", "e")])
    add(ctx, demo=1, when="2026-04-01T00:00:00Z", findings=[("Critical", "Open", "demo", "e")])
    cur = [f.title for f in ctx.report_repo.findings(FindingFilter(SCOPE_CURRENT))]
    assert cur == ["new"]
    allf = {f.title for f in ctx.report_repo.findings(FindingFilter(SCOPE_ALL))}
    assert allf == {"old", "new", "whatif", "demo"}


def test_filters_and_order(ctx):
    add(ctx, findings=[("Low", "Open", "l", "e"), ("High", "Acknowledged", "h", "e"), ("High", "Open", "h2", "e")])
    r = ctx.report_repo
    assert [f.title for f in r.findings(FindingFilter())][0].startswith("h")
    assert r.count_findings(FindingFilter(severity="High")) == 2
    assert r.count_findings(FindingFilter(status="Acknowledged")) == 1
    assert r.count_findings(FindingFilter(module="nope")) == 0
    assert len(r.findings(FindingFilter(), limit=1, offset=1)) == 1


def test_sql_injection_in_filter_values_is_inert(ctx):
    add(ctx, findings=[("Low", "Open", "l", "e")])
    assert ctx.report_repo.count_findings(FindingFilter(severity="' OR 1=1 --")) == 0
    assert ctx.report_repo.count_findings(FindingFilter()) == 1


def test_set_status_and_risk_summary(ctx):
    add(ctx, findings=[("High", "Open", "a", "e"), ("Low", "Open", "b", "e")])
    fid = ctx.report_repo.findings(FindingFilter())[0].id
    assert ctx.report_repo.set_status(fid, "Resolved") is True
    r = ctx.reports.risk_summary()
    assert r.by_severity["High"] == 0 and r.by_severity["Low"] == 1 and r.highest == "Low" and r.open_total == 1
    assert ctx.report_repo.set_status(99999, "Open") is False
    assert "Log Analyzer" not in r.not_run and "Network Security" in r.not_run


def test_status_validation_and_activity(ctx):
    add(ctx, findings=[("High", "Open", "a", "e")])
    fid = ctx.report_repo.findings(FindingFilter())[0].id
    with pytest.raises(InputError):
        ctx.reports.set_status(fid, "Deleted")
    with pytest.raises(InputError):
        ctx.reports.set_status(99999, "Open")
    ctx.reports.set_status(fid, "Acknowledged")
    assert any(e.action == "finding_status_changed" for e in ctx.report_repo.activity(10))


def test_demo_add_remove_and_isolation(ctx):
    assert ctx.reports.add_demo() > 0
    with pytest.raises(InputError):
        ctx.reports.add_demo()
    assert ctx.summary.open_findings_by_severity()["High"] == 0  # not counted on the Dashboard
    assert ctx.reports.risk_summary().open_total == 0 and ctx.reports.risk_summary().demo_present
    rows, total = ctx.reports.findings(FindingFilter(SCOPE_ALL))
    assert total > 0 and all(f.is_demo and "[DEMO]" in f.source + f.kind + f.title + f.evidence or f.is_demo for f in rows)
    add(ctx, findings=[("Low", "Open", "real", "e")])
    assert ctx.reports.remove_demo() >= 1
    assert [f.title for f in ctx.report_repo.findings(FindingFilter(SCOPE_ALL))] == ["real"]  # real data untouched


def test_demo_data_is_synthetic_only():
    from cyberguard.reports.demo_data import demo_records
    text = repr(demo_records())
    assert "exampleuser" not in text and "C:\\Users" not in text and "/home/" not in text
    import re
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))


def test_clear_history_removes_demo_and_keeps_activity(ctx):
    ctx.reports.add_demo()
    ctx.maintenance.clear_history()
    assert not ctx.report_repo.has_demo() and ctx.report_repo.count_assessments() == 0
    assert any(e.action == "history_cleared" for e in ctx.report_repo.activity(20))


# -- CSV safety ----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw", ['=HYPERLINK("http://x")', "+1+1", "-2+3", "@SUM(A1)", "  =1+1", "\t=1", "\n=cmd"])
def test_csv_formula_injection_is_neutralised(raw):
    out = csv_safe(raw)
    assert out.lstrip().startswith("'") or not out.lstrip()[:1] in "=+-@"


def test_csv_safe_masks_secrets():
    assert "Notarealpw" not in csv_safe("password=Notarealpwxyz")


def test_findings_csv_roundtrip(ctx):
    add(ctx, findings=[("High", "Open", '=HYPERLINK("http://x","click")', 'a,b "quoted"\nline2'), ("Low", "Open", "plain", "password=Secret123")])
    data = csv_export.findings_csv(ctx.report_repo.findings(FindingFilter()))
    assert data.startswith(b"\xef\xbb\xbf") and b"\r\n" in data
    rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    assert len(rows) == 3
    for row in rows[1:]:
        for cell in row:
            assert not cell.lstrip().startswith(("=", "+", "@")) and not (cell.lstrip().startswith("-") and len(cell.strip()) > 1)
    assert b"Secret123" not in data


def test_assessments_and_activity_csv_have_headers(ctx):
    add(ctx)
    ctx.reports.add_demo()
    a = list(csv.reader(io.StringIO(csv_export.assessments_csv(ctx.report_repo.assessments(50, 0)).decode("utf-8-sig"))))
    assert a[0] and len(a) >= 2
    b = list(csv.reader(io.StringIO(csv_export.activity_csv(ctx.report_repo.activity(50, 0)).decode("utf-8-sig"))))
    assert b[0] and len(b) >= 2


# -- file safety ---------------------------------------------------------------------------------------------------------
def test_safe_filename_and_extension():
    assert "/" not in safe_filename("a/b\\c:d?.csv") and "\\" not in safe_filename("a/b\\c:d?.csv")
    assert safe_filename("").endswith("report") or safe_filename("")
    assert str(with_extension("x/report", ".csv")).endswith("report.csv")
    assert str(with_extension("x/report.csv", ".csv")).endswith("report.csv")


def test_write_file_atomic_and_errors(tmp_path):
    p = write_file(tmp_path / "a.csv", b"hello", ".csv")
    assert p.read_bytes() == b"hello" and not list(tmp_path.glob("*.tmp")) and [x.name for x in tmp_path.iterdir()] == ["a.csv"]
    with pytest.raises(InputError):
        write_file(tmp_path / "missing" / "a.csv", b"x", ".csv")
    (tmp_path / "d.csv").mkdir()
    with pytest.raises(InputError):
        write_file(tmp_path / "d.csv", b"x", ".csv")
    with pytest.raises(InputError):
        write_file(tmp_path / "big.csv", b"x" * (26 * 1024 * 1024), ".csv")
    assert not (tmp_path / "big.csv").exists()


def test_write_file_replaces_and_keeps_old_on_failure(tmp_path, monkeypatch):
    p = tmp_path / "a.csv"
    p.write_bytes(b"old")
    import os
    def boom(*a, **k):
        raise PermissionError("nope")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(InputError):
        write_file(p, b"new", ".csv")
    assert p.read_bytes() == b"old" and not list(tmp_path.glob("*.tmp"))


# -- PDF -----------------------------------------------------------------------------------------------------------------
def pdf_of(ctx, flt=None, tmp=None):
    res = ctx.reports.export("pdf", str(tmp / "r.pdf"), flt)
    return res, res.path.read_bytes()


def test_pdf_builds_and_is_valid(ctx, tmp_path):
    ctx.reports.add_demo()
    add(ctx, findings=[("High", "Open", "<b>bold</b> & <script>", "x &amp; <i>y</i> password=Sekret99")])
    res, data = pdf_of(ctx, FindingFilter(SCOPE_ALL), tmp_path)
    assert data.startswith(b"%PDF") and b"%%EOF" in data[-1024:] and res.items > 0
    if shutil.which("qpdf"):
        assert subprocess.run(["qpdf", "--check", str(res.path)], capture_output=True).returncode == 0
    if shutil.which("pdftotext"):
        text = subprocess.run(["pdftotext", str(res.path), "-"], capture_output=True, text=True).stdout
        assert "<b>bold</b>" in text and "x &amp; <i>y</i>" in text and "Sekret99" not in text and "DEMO" in text
        assert "exampleuser" not in text and "/home/" not in text


def test_pdf_empty_database_still_valid(ctx, tmp_path):
    _, data = pdf_of(ctx, None, tmp_path)
    assert data.startswith(b"%PDF")


def test_pdf_caps_findings(ctx, tmp_path):
    from cyberguard.reports.pdf_export import MAX_FINDINGS
    add(ctx, findings=[("Low", "Open", f"t{i}", "e") for i in range(MAX_FINDINGS + 20)])
    res, _ = pdf_of(ctx, None, tmp_path)
    assert res.items == MAX_FINDINGS and res.truncated


def test_pdf_unicode_does_not_crash(ctx, tmp_path):
    add(ctx, findings=[("Low", "Open", "日本語 ✓ ünï \x00 \u202e", "e")])
    _, data = pdf_of(ctx, None, tmp_path)
    assert data.startswith(b"%PDF")


# -- service export -----------------------------------------------------------------------------------------------------
def test_export_logs_file_name_only_and_adds_extension(ctx, tmp_path):
    add(ctx, findings=[("Low", "Open", "t", "e")])
    folder = tmp_path / "private-folder-name"
    folder.mkdir()
    res = ctx.reports.export("findings_csv", str(folder / "out"))
    assert res.name == "out.csv" and (folder / "out.csv").exists()
    logged = " ".join(e.details for e in ctx.report_repo.activity(20) if e.action == "report_exported")
    assert "out.csv" in logged and "private-folder-name" not in logged


def test_export_failure_is_friendly_and_logged(ctx, tmp_path):
    with pytest.raises(InputError):
        ctx.reports.export("pdf", str(tmp_path / "nope" / "r.pdf"))
    with pytest.raises(InputError):
        ctx.reports.export("exe", str(tmp_path / "r"))
    assert any(e.action == "report_export_failed" for e in ctx.report_repo.activity(20))


def test_export_follows_filter(ctx, tmp_path):
    add(ctx, findings=[("Low", "Open", "keepme", "e"), ("High", "Open", "dropme", "e")])
    res = ctx.reports.export("findings_csv", str(tmp_path / "f.csv"), FindingFilter(severity="Low"))
    text = res.path.read_text("utf-8-sig")
    assert "keepme" in text and "dropme" not in text and res.items == 1


def test_findings_persist_after_restart(tmp_path):
    from cyberguard.bootstrap import build_context
    c1 = build_context(tmp_path / "d2", console_log=False)
    add(c1, findings=[("High", "Open", "kept", "e")])
    c1.reports.set_status(c1.report_repo.findings(FindingFilter())[0].id, "Acknowledged")
    c2 = build_context(tmp_path / "d2", console_log=False)
    f = c2.report_repo.findings(FindingFilter())
    assert [(x.title, x.status) for x in f] == [("kept", "Acknowledged")]


# -- UI ------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def window(qtbot, ctx):
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.show()
    w.navigate("reports")
    return w


def test_reports_page_empty_state(window):
    p = window.pages["reports"]
    assert "No assessment is stored" in p.risk_text.text()
    assert not p.findings_table.isVisible() and p.findings_empty.isVisible()
    assert p.add_demo_button.isEnabled() and not p.remove_demo_button.isEnabled()


def test_reports_page_demo_status_and_export(window, ctx, tmp_path):
    p = window.pages["reports"]
    p.add_demo()
    assert "Added" in p.demo_message.text() and p.remove_demo_button.isEnabled() and not p.add_demo_button.isEnabled()
    p.scope_box.setCurrentIndex(1)
    assert p.findings_table.rowCount() > 0
    p.findings_table.selectRow(0)
    assert "DEMO" in p.detail.toPlainText() and "Limitations" in p.detail.toPlainText()
    p.mark("Resolved")
    assert "nothing in Windows was changed" in p.status_message.text()
    assert p.export_to("pdf", str(tmp_path / "ui.pdf")) and "Saved ui.pdf" in p.export_message.text()
    assert not p.export_to("findings_csv", str(tmp_path / "x" / "ui.csv")) and "folder" in p.export_message.text().lower()
    p.remove_demo()
    assert p.findings_table.rowCount() == 0


def test_reports_page_mark_without_selection(window):
    p = window.pages["reports"]
    p.mark("Resolved")
    assert "Select a finding" in p.status_message.text()


def test_reports_clear_shortcut_stays_on_reports_and_reports_the_outcome(window, monkeypatch):
    p = window.pages["reports"]
    p.clear_button.click()
    assert window.stack.currentWidget() is p and "no assessment history" in p.demo_message.text().lower()
    p.add_demo()
    monkeypatch.setattr(window.pages["settings"], "confirm_clear", lambda n: True)
    p.clear_button.click()
    assert window.stack.currentWidget() is p and "Cleared" in p.demo_message.text() and p.findings_table.rowCount() == 0
    assert not window._ctx.report_repo.has_demo()


def test_demo_rows_are_labelled_once_and_never_called_older_runs(window):
    p = window.pages["reports"]
    p.add_demo()
    p.scope_box.setCurrentIndex(1)
    titles = [p.findings_table.item(r, 3).text() for r in range(p.findings_table.rowCount())]
    assert titles and all(t.count("[DEMO]") == 1 and "older run" not in t for t in titles)


def test_pagination_labels(window, ctx):
    add(ctx, findings=[("Low", "Open", f"t{i}", "e") for i in range(130)])
    p = window.pages["reports"]
    p.refresh()
    assert p.findings_table.rowCount() == 100 and p.f_next.isEnabled() and not p.f_prev.isEnabled()
    p.f_next.click()
    assert p.findings_table.rowCount() == 30 and not p.f_next.isEnabled()


def test_reports_page_after_clear_resets(window, ctx):
    p = window.pages["reports"]
    p.add_demo()
    ctx.maintenance.clear_history()
    window._on_history_cleared()
    assert p.findings_table.rowCount() == 0 and "No assessment is stored" in p.risk_text.text()


def test_filter_change_leaves_nothing_selected_and_first_click_shows_detail(window, ctx):
    add(ctx, findings=[("Low", "Open", "a", "e1"), ("High", "Open", "b", "e2")])
    p = window.pages["reports"]
    p.refresh()
    p.findings_table.selectRow(0)
    assert p.detail.toPlainText()
    p.status_box.setCurrentIndex(1)  # Open: same rows again
    assert p.findings_table.selectedItems() == [] and p.detail.toPlainText() == ""
    p.findings_table.selectRow(0)
    assert p.detail.toPlainText() and p.status_buttons["Resolved"].isEnabled()


def test_demo_only_database_does_not_claim_a_clean_computer(window, ctx):
    p = window.pages["reports"]
    p.add_demo()
    text = p.risk_text.text()
    assert "No assessment is stored yet" in text and "needs attention" not in text and p.demo_notice.isVisible()
    assert ctx.reports.risk_summary().stored_assessments == 0


def test_activity_and_assessment_tabs_pack_widgets_at_the_top(window, ctx):
    p = window.pages["reports"]
    p.tabs.setCurrentIndex(2)
    window.resize(1100, 900)
    from PySide6.QtWidgets import QApplication
    QApplication.processEvents()
    assert p.activity_table.isVisible()
    gap = p.activity_table.mapTo(p.tabs.currentWidget(), p.activity_table.rect().topLeft()).y() - (
        p.activity_module.mapTo(p.tabs.currentWidget(), p.activity_module.rect().bottomLeft()).y())
    assert 0 <= gap < 40


def test_dashboard_empty_wording_does_not_mention_future_modules(window):
    window.navigate("dashboard")
    assert "once those modules" not in window.pages["dashboard"].latest_label.text()


def test_export_card_sits_between_the_summary_and_the_tabs(window):
    p = window.pages["reports"]
    from PySide6.QtWidgets import QApplication
    QApplication.processEvents()
    y = lambda w: w.mapTo(p, w.rect().topLeft()).y()  # noqa: E731
    assert y(p.risk_text) < y(p.export_buttons["pdf"]) < y(p.tabs) < y(p.add_demo_button)


def test_no_page_needs_sideways_scrolling_at_the_smallest_window(qtbot, ctx):
    from PySide6.QtWidgets import QApplication, QScrollArea
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.resize(900, 600)
    w.show()
    for key, page in w.pages.items():
        w.navigate(key)
        QApplication.processEvents()
        assert page.findChild(QScrollArea).horizontalScrollBar().maximum() == 0, key
