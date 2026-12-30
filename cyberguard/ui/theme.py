"""Look and feel. Colors come from the system palette where possible so Windows light/dark mode stays readable."""
from __future__ import annotations

from cyberguard.core.models import Severity

# (background, text) pairs. Every badge also shows the severity as text, so color is never the only signal.
SEVERITY_COLORS: dict[str, tuple[str, str]] = {
    Severity.INFO.value: ("#DCEBFA", "#0B3D75"),
    Severity.LOW.value: ("#DDF0DD", "#1B5A1F"),
    Severity.MEDIUM.value: ("#FBEFC4", "#6B4B00"),
    Severity.HIGH.value: ("#FAD7BC", "#8A2D00"),
    Severity.CRITICAL.value: ("#F7C9C9", "#8A1111"),
}

STATUS_COLORS: dict[str, tuple[str, str]] = {
    "Healthy": ("#DDF0DD", "#1B5A1F"),
    "Warning": ("#FBEFC4", "#6B4B00"),
    "Critical": ("#F7C9C9", "#8A1111"),
    "Unavailable": ("#E3E3E3", "#333333"),
    "Permission required": ("#E3E3E3", "#333333"),
}

STYLESHEET = """
QListWidget#nav { background: palette(alternate-base); border: none; border-right: 1px solid palette(mid); font-size: 10.5pt; outline: 0; }
QListWidget#nav::item { padding: 11px 18px; }
QListWidget#nav::item:selected { background: #2563a8; color: #ffffff; }
QListWidget#nav::item:hover:!selected { background: palette(midlight); }
QLabel#pageTitle { font-size: 19pt; font-weight: 600; }
QLabel#pageSubtitle { color: palette(placeholder-text); }
QLabel#sectionTitle { font-size: 11.5pt; font-weight: 600; }
QLabel#emptyState { color: palette(placeholder-text); font-style: italic; padding: 6px 0; }
QLabel#banner { background: #FFF4CE; color: #4D3B00; padding: 8px 14px; border-bottom: 1px solid #E0C36A; }
QFrame#card { border: 1px solid palette(mid); border-radius: 6px; background: palette(base); }
QTableWidget { selection-background-color: #2563a8; selection-color: #ffffff; }
QLineEdit, QSpinBox { selection-background-color: #2563a8; selection-color: #ffffff; }
QTableWidget::item:selected { background: #2563a8; color: #ffffff; }
QProgressBar { border: 1px solid palette(mid); border-radius: 4px; text-align: center; min-height: 18px; }
QProgressBar::chunk { background: #2563a8; border-radius: 3px; }
QLabel#kvKey { color: palette(placeholder-text); }
"""
