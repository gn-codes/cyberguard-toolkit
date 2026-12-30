"""Shared fixtures. Tests run headless and never touch the real data folder."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["CYBERGUARD_TEST_MODE"] = "1"

import pytest  # noqa: E402

from cyberguard.core.logging_setup import shutdown_logging  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERGUARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CYBERGUARD_TEST_MODE", "1")
    yield
    shutdown_logging()


@pytest.fixture
def ctx(tmp_path):
    from cyberguard.bootstrap import build_context

    return build_context(tmp_path / "data", console_log=False)
