from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from cyberguard.ui.theme import SEVERITY_COLORS


class SeverityBadge(QLabel):
    """A small colored label that always spells out the severity."""

    def __init__(self, severity: str, count: int | None = None, parent=None):
        super().__init__(parent)
        background, text_color = SEVERITY_COLORS[severity]
        self.severity = severity
        self.setText(severity if count is None else f"{severity}: {count}")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setStyleSheet(
            f"background:{background}; color:{text_color}; border-radius:10px; padding:3px 12px; font-weight:600;"
        )
