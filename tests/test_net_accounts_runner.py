from types import SimpleNamespace

import pytest

from cyberguard.collectors import windows_commands as wc


@pytest.fixture
def win(monkeypatch):
    monkeypatch.setattr(wc.sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", "C:\\Windows")


def stub(monkeypatch, **kw):
    seen = []

    def fake(args, **k):
        seen.append((args, k))
        return SimpleNamespace(**{"returncode": 0, "stdout": "x: 1", "stderr": "", **kw})

    monkeypatch.setattr(wc.subprocess, "run", fake)
    return seen


def test_not_windows_means_unavailable():
    if wc.sys.platform == "win32":
        pytest.skip("real Windows")
    assert wc.NetAccountsRunner().run().state == wc.UNAVAILABLE


def test_command_is_the_fixed_read_only_net_accounts_without_a_shell(win, monkeypatch):
    seen = stub(monkeypatch, stdout="Minimum password length: 0")
    res = wc.NetAccountsRunner().run()
    args, kw = seen[0]
    assert res.state == wc.OK and res.data == {"text": "Minimum password length: 0"}
    assert isinstance(args, list) and len(args) == 2 and args[0].lower().endswith("net.exe") and args[1] == "accounts"
    assert kw["shell"] is False and kw["timeout"] == wc.NET_TIMEOUT_SECONDS


def test_problems_are_reported_not_filled_in(win, monkeypatch):
    stub(monkeypatch, returncode=2, stderr="System error 5 has occurred. Access is denied.")
    assert wc.NetAccountsRunner().run().state == wc.DENIED
    stub(monkeypatch, returncode=1, stderr="something else")
    assert wc.NetAccountsRunner().run().state == wc.UNAVAILABLE
    stub(monkeypatch, stdout="")
    assert wc.NetAccountsRunner().run().state == wc.UNAVAILABLE

    def timeout(args, **k):
        raise wc.subprocess.TimeoutExpired(args, 1)

    monkeypatch.setattr(wc.subprocess, "run", timeout)
    assert wc.NetAccountsRunner().run().state == wc.TIMEOUT

    def missing(args, **k):
        raise FileNotFoundError

    monkeypatch.setattr(wc.subprocess, "run", missing)
    assert wc.NetAccountsRunner().run().state == wc.UNAVAILABLE
