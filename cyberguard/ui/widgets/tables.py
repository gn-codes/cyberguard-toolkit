from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, QTimer
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem


def read_only_table(headers: list[str], stretch_last: bool = True) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.setAlternatingRowColors(True)
    table.horizontalHeader().setStretchLastSection(stretch_last)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.setTextElideMode(Qt.TextElideMode.ElideNone)
    return table


MIN_LAST_COLUMN = 260   # the last (stretching) column keeps at least this much room, or its own natural width if that is smaller
MIN_COLUMN = 80
MAX_LAST_COLUMN = 380   # but never reserve more than this for the last column


def _longest_word_width(table: QTableWidget, col: int) -> int:
    """Width of the longest unbreakable word in a column (header included): a column must never be narrower than this, because text
    that cannot wrap would run over its neighbour."""
    metrics = table.fontMetrics()
    longest = 0
    header = table.horizontalHeaderItem(col)
    texts = [header.text()] if header else []
    texts += [it.text() for r in range(table.rowCount()) if (it := table.item(r, col)) is not None]
    for text in texts:
        for word in text.split():
            longest = max(longest, metrics.horizontalAdvance(word))
    return longest


def fit_columns(table: QTableWidget, padding: int = 32, max_width: int = 320) -> None:
    """Size every column except the last to its full text (plus padding, capped) so short values are never cut off with '...'.

    When the table is narrow, the widest of those columns give up room (their text wraps at spaces) so that the last column, if it
    holds long text, is not squeezed into a thin strip. A column is never made narrower than its longest unbreakable word, and
    when that is not possible the table scrolls sideways instead of cutting text.
    """
    header = table.horizontalHeader()
    count = table.columnCount() - 1
    natural = [min(max(table.sizeHintForColumn(c), header.sectionSizeHint(c)) + padding, max_width) for c in range(count)]
    floors = [min(natural[c], max(MIN_COLUMN, _longest_word_width(table, c) + padding // 2 + 4)) for c in range(count)] if count > 0 else []
    widths = list(natural)
    available = table.viewport().width()
    if widths and header.stretchLastSection() and available > 300:
        last_natural = max(table.sizeHintForColumn(count), header.sectionSizeHint(count)) + padding
        # the last column keeps room for its own longest unbreakable word (a long IPv6 address, say), up to a sensible cap
        last_need = min(last_natural, max(MIN_LAST_COLUMN, min(_longest_word_width(table, count) + padding, MAX_LAST_COLUMN)))
        budget = available - last_need
        while sum(widths) > budget:
            room = [c for c in range(count) if widths[c] > floors[c]]
            if not room:
                break
            widest = max(room, key=widths.__getitem__)
            widths[widest] = max(floors[widest], widths[widest] - 10)
    for col, width in enumerate(widths):
        table.setColumnWidth(col, width)
    if widths and header.stretchLastSection() and available > 300:
        need = min(_longest_word_width(table, count) + padding, MAX_LAST_COLUMN + 40)
        if need > available - sum(widths):
            table.setColumnWidth(count, need)  # a little sideways scrolling is better than cutting a long address in half


class _Refit(QObject):
    """Re-fits a table when its width really changes (the first fill happens before the page is shown, with a guessed width)."""

    def __init__(self, table: QTableWidget):
        super().__init__(table)
        self._table = table
        self._width = -1
        self._timer = QTimer(self)  # owned by this object, which is owned by the table: it can never fire after the table is gone
        self._timer.setSingleShot(True)
        self._timer.setInterval(0)
        self._timer.timeout.connect(self._refit)

    def eventFilter(self, obj, event):  # noqa: N802 (Qt name)
        if event.type() in (QEvent.Type.Resize, QEvent.Type.Show):
            width = self._table.viewport().width()
            if width != self._width and self._table.rowCount():
                self._width = width
                self._timer.start()
        return False

    def _refit(self) -> None:
        table = self._table
        if table.property("autoFit"):
            fit_columns(table)
            fit_height(table, int(table.property("maxVisible") or 16))


def fill_table(table: QTableWidget, rows: list[tuple], max_visible: int = 16) -> None:
    """Fill a read-only table. It grows with its rows up to `max_visible` rows, then scrolls inside itself."""
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            table.setItem(r, c, QTableWidgetItem(str(value)))
    fit_columns(table)
    fit_height(table, max_visible)
    table.setProperty("maxVisible", max_visible)
    if table.horizontalHeader().stretchLastSection() and not table.property("autoFit"):
        table.setProperty("autoFit", True)  # tables whose columns are laid out by their own panel (stretch_last=False) are left alone
        table.viewport().installEventFilter(_Refit(table))


def fit_height(table: QTableWidget, max_visible: int = 16) -> None:
    """Make every row as tall as its (wrapped) text needs, then size the table to show up to `max_visible` rows."""
    table.resizeRowsToContents()
    count = table.rowCount()
    shown = min(count, max_visible)
    table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff if count <= max_visible else Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    height = table.horizontalHeader().height() + sum(table.rowHeight(r) for r in range(shown)) + 8
    header = table.horizontalHeader()
    if sum(header.sectionSize(c) for c in range(table.columnCount())) > table.viewport().width() > 0:
        height += table.horizontalScrollBar().sizeHint().height()  # the sideways scrollbar sits inside the table: give it its own room so the last row is not cut
    table.setFixedHeight(max(height, 60))


def item(text: str) -> QTableWidgetItem:
    return QTableWidgetItem(text)
