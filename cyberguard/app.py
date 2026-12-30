"""Command-line entry point: `python -m cyberguard` (window), `--version`, `--check`."""
from __future__ import annotations

import argparse
import platform as py_platform
import sqlite3
import struct
import sys

from cyberguard import APP_NAME, __version__
from cyberguard.core.errors import CyberGuardError, UnsupportedPlatformError

EXIT_OK, EXIT_FAILED, EXIT_UNSUPPORTED, EXIT_STARTUP_ERROR = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m cyberguard", description=f"{APP_NAME} - defensive assessment toolkit (Windows 11).")
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    parser.add_argument("--check", action="store_true",
                        help="check the setup (Python, PySide6, SQLite, data folder, database) without opening a window")
    return parser


def run_check() -> int:
    """Read-only diagnostics for setup problems. Creates the local data folder and database if they do not exist yet."""
    print(f"{APP_NAME} {__version__}")
    print(f"Python: {sys.version.split()[0]} ({struct.calcsize('P') * 8}-bit)")
    failed = False
    try:
        from cyberguard.core.platform_guard import check_platform
        info = check_platform()
        print(f"Platform: {info.description}")
        if info.warning:
            print(f"  Warning: {info.warning}")
    except UnsupportedPlatformError as exc:
        print(f"Platform: NOT SUPPORTED - {exc.user_message}")
        return EXIT_UNSUPPORTED
    try:
        import PySide6
        from PySide6 import QtCore
        print(f"PySide6: {PySide6.__version__} (Qt {QtCore.qVersion()})")
    except Exception as exc:  # noqa: BLE001 - any import problem must be reported, not raised
        print(f"PySide6: FAILED to import ({type(exc).__name__}: {exc}). Run the pip install step again.")
        failed = True
    for name in ("psutil", "reportlab"):
        try:
            module = __import__(name)
            print(f"{name}: {getattr(module, '__version__', None) or getattr(module, 'Version', 'installed')}")
        except Exception as exc:  # noqa: BLE001
            print(f"{name}: FAILED to import ({type(exc).__name__}: {exc}). Run the pip install step again.")
            failed = True
    print(f"SQLite: {sqlite3.sqlite_version}")
    try:
        from cyberguard.bootstrap import build_context
        ctx = build_context(console_log=False)
        print(f"Data folder: {ctx.paths.data_dir}")
        print(f"Database: {ctx.paths.db_file} (schema v{ctx.migration.new_version})")
    except CyberGuardError as exc:
        print(f"Database/data folder: FAILED\n{exc.user_message}")
        failed = True
    print("Result: " + ("FAILED" if failed else "OK"))
    return EXIT_FAILED if failed else EXIT_OK


def run_gui() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox

    from cyberguard import APP_TITLE
    from cyberguard.bootstrap import build_context
    from cyberguard.core.logging_setup import get_logger
    from cyberguard.ui.error_handler import install_exception_hook
    from cyberguard.ui.main_window import MainWindow

    from cyberguard.core.platform_guard import check_platform

    try:  # checked before any window exists, so an unsupported system gets a plain message instead of a Qt error
        check_platform()
    except UnsupportedPlatformError as exc:
        print(exc.user_message, file=sys.stderr)
        return EXIT_UNSUPPORTED

    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_TITLE)
    try:
        ctx = build_context()
    except CyberGuardError as exc:
        QMessageBox.critical(None, f"{APP_NAME} could not start", exc.user_message)
        print(exc.user_message, file=sys.stderr)
        if exc.detail:
            print(f"Detail: {exc.detail}", file=sys.stderr)
        return EXIT_STARTUP_ERROR
    install_exception_hook(ctx, get_logger("ui"))
    window = MainWindow(ctx)
    app.aboutToQuit.connect(window.jobs.shutdown)  # never leave a worker thread running when the app exits
    window.show()
    return app.exec()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.version:
        print(f"{APP_NAME} {__version__} (Python {py_platform.python_version()})")
        return EXIT_OK
    if args.check:
        return run_check()
    return run_gui()
