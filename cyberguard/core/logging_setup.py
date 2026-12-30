"""Rotating log file in the local data folder. Every message passes through the redaction filter."""
from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from cyberguard.core.paths import AppPaths
from cyberguard.core.redaction import sanitize_text

LOGGER_NAME = "cyberguard"


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = sanitize_text(record.getMessage(), 2000)
        record.args = ()
        return True


def get_logger(name: str = "") -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)


def setup_logging(paths: AppPaths, *, console: bool = True) -> logging.Logger:
    logger = get_logger()
    shutdown_logging()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    file_handler = RotatingFileHandler(paths.log_file, maxBytes=512_000, backupCount=3, encoding="utf-8")
    handlers: list[logging.Handler] = [file_handler]
    if console and sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))
    for handler in handlers:
        handler.setFormatter(fmt)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
    return logger


def shutdown_logging() -> None:
    logger = get_logger()
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
