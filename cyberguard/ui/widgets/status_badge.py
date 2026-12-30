from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from cyberguard.ui.theme import STATUS_COLORS


class StatusBadge(QLabel):
    """Health/check status as a colored pill. The text always says the status, so color is never the only signal."""

    def __init__(self, status: str = "", parent=None):
        super().__init__(parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_status(status)

    def set_status(self, status: str) -> None:
        background, text_color = STATUS_COLORS.get(status, STATUS_COLORS["Unavailable"])
        self.status = status
        self.setText(status)
        self.setStyleSheet(
            f"background:{background}; color:{text_color}; border-radius:10px; padding:3px 14px; font-weight:600;"
        )
