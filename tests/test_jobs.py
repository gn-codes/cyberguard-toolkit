import threading
import time

from PySide6.QtCore import QThread
from PySide6.QtWidgets import QApplication

from cyberguard.core.jobs import CancelToken, JobCancelled, JobRunner


import pytest


@pytest.fixture(autouse=True)
def _no_leaked_threads(monkeypatch):
    """Every runner created in a test is shut down at the end, so no QThread is destroyed while running."""
    runners = []
    original = JobRunner.__init__

    def tracking(self, *a, **k):
        original(self, *a, **k)
        runners.append(self)

    monkeypatch.setattr(JobRunner, "__init__", tracking)
    yield
    for r in runners:
        r.shutdown()


def wait_until(qtbot, predicate, timeout=5000):
    qtbot.waitUntil(lambda: bool(predicate()), timeout=timeout)


def test_success_callback_runs_on_ui_thread(qtbot):
    runner = JobRunner()
    got = {}
    ui_thread = QThread.currentThread()

    def job(token, progress):
        got["worker_thread"] = QThread.currentThread()
        progress("halfway")
        return 42

    def on_success(result):
        got["result"], got["cb_thread"] = result, QThread.currentThread()

    progress = []
    assert runner.start("k", job, on_success=on_success, on_progress=progress.append)
    wait_until(qtbot, lambda: "result" in got)
    assert got["result"] == 42 and got["cb_thread"] is ui_thread and got["worker_thread"] is not ui_thread
    assert progress == ["halfway"]
    wait_until(qtbot, lambda: not runner.is_running("k"))


def test_second_start_with_same_key_refused_while_running(qtbot):
    runner = JobRunner()
    release = threading.Event()
    done = []
    assert runner.start("k", lambda t, p: release.wait(5), on_success=lambda r: done.append(r))
    assert runner.is_running("k")
    assert runner.start("k", lambda t, p: 1) is False
    release.set()
    wait_until(qtbot, lambda: done)
    wait_until(qtbot, lambda: runner.start("k", lambda t, p: 2))


def test_cancel_reaches_job_and_cancel_callback_fires(qtbot):
    runner = JobRunner()
    flags = []

    def job(token, progress):
        token.sleep(5)  # raises JobCancelled as soon as cancel() is called
        return "finished"

    runner.start("k", job, on_success=lambda r: flags.append("success"), on_cancel=lambda: flags.append("cancel"))
    time.sleep(0.1)
    runner.cancel("k")
    wait_until(qtbot, lambda: flags)
    assert flags == ["cancel"]


def test_failure_reports_only_exception_class(qtbot):
    runner = JobRunner()
    errors = []

    def job(token, progress):
        raise KeyError("sensitive text")

    runner.start("k", job, on_failure=errors.append)
    wait_until(qtbot, lambda: errors)
    assert errors == ["KeyError"]


def test_shutdown_cancels_and_waits(qtbot):
    runner = JobRunner()
    runner.start("k", lambda t, p: t.sleep(30))
    time.sleep(0.1)
    start = time.time()
    runner.shutdown()
    assert time.time() - start < 5


def test_cancel_token_basics():
    t = CancelToken()
    assert not t.cancelled
    t.cancel()
    assert t.cancelled
    try:
        t.raise_if_cancelled()
    except JobCancelled:
        pass
    else:
        raise AssertionError
