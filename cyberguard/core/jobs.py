"""Runs slow work (collecting data) off the window thread so the UI never freezes, with Cancel support.

One job per key (for example one per module). Callbacks always run on the UI thread.
"""
from __future__ import annotations

import threading
from typing import Callable

from PySide6.QtCore import QObject, QThread, Signal, Slot

from cyberguard.core.errors import InputError
from cyberguard.core.logging_setup import get_logger

log = get_logger("jobs")

USER_MESSAGE_PREFIX = "!"  # a failure text starting with this is a plain-language message, not an exception class name


class JobCancelled(Exception):
    """Raised inside a job when the user pressed Cancel."""


class CancelToken:
    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise JobCancelled()

    def sleep(self, seconds: float) -> None:
        """Wait up to `seconds`, but wake immediately (and raise) if cancelled."""
        if self._event.wait(seconds):
            raise JobCancelled()


JobFn = Callable[[CancelToken, Callable[[str], None]], object]


class _Worker(QObject):
    progress = Signal(str)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()
    finished = Signal()

    def __init__(self, fn: JobFn, token: CancelToken):
        super().__init__()
        self._fn = fn
        self._token = token

    @Slot()
    def run(self) -> None:
        try:
            result = self._fn(self._token, self.progress.emit)
        except JobCancelled:
            self.cancelled.emit()
        except InputError as exc:  # a message written for the user; shown as is (marked with USER_MESSAGE_PREFIX)
            self.failed.emit(USER_MESSAGE_PREFIX + exc.user_message)
        except Exception as exc:  # noqa: BLE001 - reported to the UI, never allowed to kill the thread silently
            log.exception("job failed")
            self.failed.emit(type(exc).__name__)
        else:
            self.succeeded.emit(result)
        finally:
            self.finished.emit()


class _Job(QObject):
    """Lives on the UI thread; receives the worker's signals and calls the callbacks there."""

    closed = Signal(object)

    def __init__(self, key, fn, on_success, on_failure, on_cancel, on_progress):
        super().__init__()
        self.key = key
        self.token = CancelToken()
        self.done = False
        self._cb = (on_success, on_failure, on_cancel, on_progress)
        self.thread = QThread()
        self.worker = _Worker(fn, self.token)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.progress.connect(self._progress)
        self.worker.succeeded.connect(self._succeeded)
        self.worker.failed.connect(self._failed)
        self.worker.cancelled.connect(self._cancelled)
        self.worker.finished.connect(self.thread.quit)
        self.thread.finished.connect(self._thread_finished)

    @Slot()
    def _thread_finished(self) -> None:
        self.closed.emit(self)

    @Slot(str)
    def _progress(self, text: str) -> None:
        if self._cb[3]:
            self._cb[3](text)

    @Slot(object)
    def _succeeded(self, result) -> None:
        self.done = True
        if self._cb[0]:
            self._cb[0](result)

    @Slot(str)
    def _failed(self, error_name: str) -> None:
        self.done = True
        if self._cb[1]:
            self._cb[1](error_name)

    @Slot()
    def _cancelled(self) -> None:
        self.done = True
        if self._cb[2]:
            self._cb[2]()


class JobRunner(QObject):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._jobs: dict[str, _Job] = {}

    def is_running(self, key: str) -> bool:
        job = self._jobs.get(key)
        return job is not None and not job.done

    def start(self, key: str, fn: JobFn, *, on_success=None, on_failure=None, on_cancel=None, on_progress=None) -> bool:
        """Start a job. Returns False (and does nothing) if a job with this key is still running."""
        if self.is_running(key):
            return False
        job = _Job(key, fn, on_success, on_failure, on_cancel, on_progress)
        self._jobs[key] = job
        job.closed.connect(self._cleanup)
        job.thread.start()
        return True

    def cancel(self, key: str) -> None:
        job = self._jobs.get(key)
        if job is not None:
            job.token.cancel()

    @Slot(object)
    def _cleanup(self, job: _Job) -> None:
        if self._jobs.get(job.key) is job:
            del self._jobs[job.key]
        job.worker.deleteLater()
        job.thread.deleteLater()
        job.deleteLater()

    def shutdown(self, timeout_ms: int = 5000) -> None:
        """Cancel everything and wait briefly so the application can close cleanly."""
        jobs = list(self._jobs.values())
        for job in jobs:
            job.token.cancel()
        for job in jobs:
            job.thread.quit()
            job.thread.wait(timeout_ms)
