"""Last-resort handler: an unexpected error is logged and explained, and the window stays open."""
from __future__ import annotations

import logging
import sys
import traceback

from PySide6.QtWidgets import QMessageBox

from cyberguard.core.models import Module, Outcome


def install_exception_hook(ctx, logger: logging.Logger) -> None:
    def hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)
            return
        logger.error("Unhandled error: %s", "".join(traceback.format_exception(exc_type, exc, tb)))
        try:
            ctx.activity.log("unhandled_error", Module.CORE, Outcome.FAILURE, exc_type.__name__)  # class name only
        except Exception:  # noqa: BLE001 - never let the handler itself crash
            pass
        QMessageBox.critical(
            None,
            "CyberGuard",
            "An unexpected error occurred. Your data was not changed by this error.\n\n"
            f"Details were written to the log file:\n{ctx.paths.log_file}\n\n"
            "You can keep using CyberGuard or restart it.",
        )

    sys.excepthook = hook
