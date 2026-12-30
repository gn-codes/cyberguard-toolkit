from cyberguard.ui.widgets.tables import MIN_LAST_COLUMN, fill_table, read_only_table

LONG = "Assessed the policy you entered: 1 passed, 0 need attention, 9 could not be checked. " * 2


def make(qtbot):
    table = read_only_table(["Time", "Source", "Status", "Summary"])
    qtbot.addWidget(table)
    fill_table(table, [("2026-12-26 22:20:18 (UTC+08:00)", "Entered policy", "Partial", LONG)] * 3, max_visible=8)  # filled before it is shown
    return table


def test_rows_are_re_fitted_when_the_table_gets_its_real_width(qtbot):
    table = make(qtbot)
    table.resize(1300, 400)
    table.show()
    qtbot.waitUntil(lambda: table.viewport().width() > 1000)
    qtbot.wait(50)
    wide = table.rowHeight(0)
    table.resize(700, 400)
    qtbot.wait(100)
    narrow = table.rowHeight(0)
    assert narrow > wide  # narrower = more wrapped lines = taller rows; both are re-fitted after the width changed
    table.resize(1300, 400)
    qtbot.wait(100)
    assert table.rowHeight(0) == wide


def test_the_last_column_is_not_squeezed_when_the_table_is_narrow(qtbot):
    table = make(qtbot)
    table.resize(900, 400)
    table.show()
    qtbot.wait(100)
    last = table.viewport().width() - sum(table.columnWidth(c) for c in range(3))
    assert last >= MIN_LAST_COLUMN - 2


def test_wide_columns_give_way_so_the_last_column_keeps_its_room(qtbot):
    table = read_only_table(["Check", "Result", "Severity", "Evidence"])
    qtbot.addWidget(table)
    wide = "some words that can wrap " * 4  # would otherwise take the 320-pixel cap in each of the first three columns
    fill_table(table, [(wide, wide, wide, LONG)])
    table.resize(800, 300)
    table.show()
    qtbot.wait(100)
    assert table.viewport().width() - sum(table.columnWidth(c) for c in range(3)) >= MIN_LAST_COLUMN - 2


def test_short_last_column_does_not_take_room_from_the_others_and_nothing_overlaps(qtbot):
    """The Dashboard's Recent activity: the Outcome column is short, so no column may be squeezed and unbreakable words must fit."""
    table = read_only_table(["Time (local)", "Module", "Action", "Outcome"])
    qtbot.addWidget(table)
    rows = [("2026-12-26 22:24:40 (UTC+08:00)", "Security Configuration", "config_assessment_completed", "success")] * 4
    fill_table(table, rows)
    table.resize(820, 400)
    table.show()
    qtbot.wait(100)
    metrics = table.fontMetrics()
    assert table.columnWidth(2) >= metrics.horizontalAdvance("config_assessment_completed")  # no text runs over its neighbour
    assert table.columnWidth(1) >= metrics.horizontalAdvance("Configuration")
    assert table.columnWidth(0) >= metrics.horizontalAdvance("2026-12-26")


def test_unbreakable_words_are_never_squeezed_below_their_width_even_in_a_very_narrow_table(qtbot):
    table = read_only_table(["A", "B", "Summary"])
    qtbot.addWidget(table)
    word = "config_assessment_completed"
    fill_table(table, [(word, word, LONG)])
    table.resize(420, 300)
    table.show()
    qtbot.wait(100)
    assert table.columnWidth(0) >= table.fontMetrics().horizontalAdvance(word)


def test_dashboard_tables_are_laid_out_by_the_shared_table_code(qtbot, ctx):
    """Regression: the Dashboard's Recent activity once squeezed its columns and clipped the wrapped text (v0.6.1)."""
    from cyberguard.ui.main_window import MainWindow

    ctx.activity.log("config_assessment_completed", __import__("cyberguard.core.models", fromlist=["Module"]).Module.CONFIG,
                     __import__("cyberguard.core.models", fromlist=["Outcome"]).Outcome.SUCCESS, "x")
    w = MainWindow(ctx)
    qtbot.addWidget(w)
    w.resize(900, 700)
    w.show()
    qtbot.wait(150)
    page = w.pages["dashboard"]
    for table in (page.activity_table, page.modules_table):
        assert table.property("autoFit")
        for r in range(table.rowCount()):  # every row is tall enough for its (wrapped) text: nothing is clipped
            wanted = max(table.sizeHintForRow(r), 20)
            assert table.rowHeight(r) >= wanted - 1
    metrics = page.activity_table.fontMetrics()
    assert page.activity_table.columnWidth(2) >= metrics.horizontalAdvance("config_assessment_completed")


def test_a_long_unbreakable_last_column_value_is_never_cut_off(qtbot):
    addr = "2001:db8:8200:3f19:34df:e329:29a2:f1b3"
    t = read_only_table(["Adapter", "Status", "Speed", "IPv4", "IPv6"])
    qtbot.addWidget(t)
    t.resize(590, 300)
    t.show()
    fill_table(t, [("Wi-Fi", "Up", "573 Mbps", "192.0.2.5", addr), ("Local Area Connection* 1", "Down", "n/a", "169.254.0.78", "fe80::db8:6f54:f846:d1b1")])
    qtbot.wait(50)
    assert t.columnWidth(4) >= t.fontMetrics().horizontalAdvance(addr)


def test_findings_panel_never_runs_past_its_edge_on_a_narrow_window(qtbot):
    from cyberguard.ui.widgets.findings_panel import FindingsPanel
    panel = FindingsPanel("none")
    qtbot.addWidget(panel)
    panel.resize(520, 400)
    panel.show()
    panel.set_findings([("Medium", "Potential SQL injection attempt in web requests (1 line)",
                         "1 matching line(s); lines 13. First match: 198.51.100.7 - - GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users", "Low",
                         "advice", "limits")])
    qtbot.wait(50)
    t = panel.table
    assert sum(t.columnWidth(i) for i in range(t.columnCount())) <= t.viewport().width() + 2


def test_the_last_row_is_not_cut_by_the_sideways_scrollbar(qtbot):
    multi = "2001:db8:8200:3f19:34df:e329:29a2:f1b3\n2001:db8:8200:3f19:ccad:f103:4d2c:9a11\nfe80::db8:e275:aee6:dc0f"
    t = read_only_table(["Adapter", "Status", "Speed", "IPv4", "IPv6"])
    qtbot.addWidget(t)
    t.resize(560, 300)
    t.show()
    fill_table(t, [("Wi-Fi", "Up", "441 Mbps", "192.0.2.5", multi)])
    qtbot.wait(50)
    bar = t.horizontalScrollBar()
    shown = t.height() - t.horizontalHeader().height() - (bar.height() if bar.isVisible() else 0)
    assert shown >= t.rowHeight(0)
