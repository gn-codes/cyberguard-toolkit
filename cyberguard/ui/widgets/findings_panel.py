from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from cyberguard.ui.pages.base_page import empty_state
from cyberguard.ui.widgets.tables import fill_table, fit_height, read_only_table


class FindingsPanel(QWidget):
    """Findings table; selecting a row shows the advice and the limitations. Rows are (severity, title, evidence, confidence, advice, limitations)."""

    def __init__(self, empty_text: str, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.empty = empty_state(empty_text)
        self.table = read_only_table(["Severity", "Finding", "Evidence", "Confidence"], stretch_last=False)
        self.table.itemSelectionChanged.connect(self._selected)
        self.detail = QLabel()
        self.detail.setWordWrap(True)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for w in (self.empty, self.table, self.detail):
            layout.addWidget(w)
        self._rows: list[tuple] = []
        self.set_findings([])

    def set_findings(self, rows: list[tuple], empty_text: str | None = None) -> None:
        self._rows = rows
        if empty_text:
            self.empty.setText(empty_text)
        self.empty.setVisible(not rows)
        self.table.setVisible(bool(rows))
        fill_table(self.table, [(r[0], r[1], r[2], r[3]) for r in rows], max_visible=8)
        self.detail.setText("Select a finding to see the advice and its limitations." if rows else "")
        self._layout_columns()

    MAX_VISIBLE = 8
    MIN_FINDING = 180
    MIN_EVIDENCE = 240

    def _layout_columns(self) -> None:
        """Severity and Confidence keep the width of their text; Finding and Evidence share the rest, so no column is cut off."""
        t = self.table
        if t.rowCount() == 0:
            return
        header = t.horizontalHeader()
        fixed = {}
        for col in (0, 3):
            fixed[col] = max(t.sizeHintForColumn(col), header.sectionSizeHint(col)) + 24
            t.setColumnWidth(col, fixed[col])
        free = t.viewport().width() - fixed[0] - fixed[3]
        finding = int(free * 0.38)
        if free >= self.MIN_FINDING + self.MIN_EVIDENCE:
            finding = max(self.MIN_FINDING, finding)
        evidence = free - finding  # on a narrow window the two share what there is, so the table never runs past its edge
        t.setColumnWidth(1, finding)
        t.setColumnWidth(2, evidence)
        fit_height(t, self.MAX_VISIBLE)

    def resizeEvent(self, event) -> None:  # noqa: N802 (Qt name)
        super().resizeEvent(event)
        self._layout_columns()

    def showEvent(self, event) -> None:  # noqa: N802 (Qt name)
        super().showEvent(event)
        self._layout_columns()

    def _selected(self) -> None:
        selected = self.table.selectionModel().selectedRows()
        if selected and selected[0].row() < len(self._rows):
            r = self._rows[selected[0].row()]
            self.detail.setText(f"Advice: {r[4]}\nLimitations: {r[5]}")
