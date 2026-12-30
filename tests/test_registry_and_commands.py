"""The real registry reader and PowerShell runner, tested with fake system modules. Nothing real is read or run."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from cyberguard.collectors import registry_reader as rr
from cyberguard.collectors import windows_commands as wc


class FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeWinreg:
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER = "HKLM-handle", "HKCU-handle"
    KEY_READ, KEY_WOW64_64KEY = 0x20019, 0x100

    def __init__(self, tree=None, error=None):
        self.tree = tree or {}
        self.error = error
        self.opened = []

    def OpenKey(self, root, path, reserved, access):  # noqa: N802 (matches winreg)
        self.opened.append((root, path, access))
        if self.error:
            raise self.error
        if path not in self.tree:
            raise FileNotFoundError(path)
        return FakeKey(self.tree[path])

    def QueryValueEx(self, key, name):  # noqa: N802
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name], 1

    def EnumValue(self, key, index):  # noqa: N802
        items = list(key.values.items())
        if index >= len(items):
            raise OSError("no more")
        return items[index][0], items[index][1], 1


def reader(**kw):
    r = rr.WindowsRegistryReader()
    r._winreg = FakeWinreg(**kw)
    return r


def test_without_winreg_every_read_is_an_error_and_never_a_guess():
    r = rr.WindowsRegistryReader()
    if r.available:  # only on a real Windows machine
        pytest.skip("winreg exists here")
    assert r.read_value(rr.HKLM, "X", "Y").state == rr.ERROR and r.list_values(rr.HKLM, "X").state == rr.ERROR


def test_keys_are_always_opened_with_read_access_only():
    r = reader(tree={"K": {"V": 1}})
    r.read_value(rr.HKLM, "K", "V")
    r.list_values(rr.HKCU, "K")
    for _root, _path, access in r._winreg.opened:
        assert access == FakeWinreg.KEY_READ | FakeWinreg.KEY_WOW64_64KEY
    assert [o[0] for o in r._winreg.opened] == ["HKLM-handle", "HKCU-handle"]


def test_found_missing_denied_and_error_are_different_states():
    assert reader(tree={"K": {"V": 5}}).read_value(rr.HKLM, "K", "V") == rr.RegRead(rr.FOUND, 5)
    assert reader(tree={"K": {}}).read_value(rr.HKLM, "K", "V").state == rr.MISSING
    assert reader().read_value(rr.HKLM, "NoKey", "V").state == rr.MISSING
    assert reader(error=PermissionError()).read_value(rr.HKLM, "K", "V").state == rr.DENIED
    assert reader(error=OSError("boom")).read_value(rr.HKLM, "K", "V").state == rr.ERROR
    assert reader(error=PermissionError()).list_values(rr.HKLM, "K").state == rr.DENIED


def test_binary_data_is_never_returned():
    got = reader(tree={"K": {"V": b"\x01\x02secret"}}).read_value(rr.HKLM, "K", "V")
    assert got.found and got.value == "<binary data, 8 bytes>" and "secret" not in got.value


def test_list_values_returns_pairs_and_cuts_off_at_the_limit():
    ok = reader(tree={"K": {"a": "1", "b": "2"}}).list_values(rr.HKLM, "K")
    assert ok.state == rr.FOUND and ok.items == (("a", "1"), ("b", "2")) and not ok.truncated
    big = reader(tree={"K": {f"v{i}": i for i in range(rr.MAX_VALUES + 5)}}).list_values(rr.HKLM, "K")
    assert len(big.items) == rr.MAX_VALUES and big.truncated


# -- PowerShell runner -----------------------------------------------------------------------------------------------
@pytest.fixture
def win(monkeypatch):
    monkeypatch.setattr(wc, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setenv("SystemRoot", "SYSROOT")
    calls = []
    monkeypatch.setattr(wc.subprocess, "run", lambda args, **kw: calls.append((args, kw)) or SimpleNamespace(returncode=0, stdout="{}", stderr=""))
    return calls


def set_result(monkeypatch, **kw):
    monkeypatch.setattr(wc.subprocess, "run", lambda args, **k: SimpleNamespace(**{"returncode": 0, "stdout": "", "stderr": "", **kw}))


def test_not_windows_means_unavailable():
    if wc.sys.platform == "win32":
        pytest.skip("real Windows")
    assert wc.PowerShellRunner().run("defender").state == wc.UNAVAILABLE


def test_unknown_query_is_refused():
    assert wc.PowerShellRunner().run("rm -rf").state == wc.UNAVAILABLE and wc.PowerShellRunner().run("").state == wc.UNAVAILABLE


def test_command_is_a_fixed_argument_list_without_a_shell(win, monkeypatch):
    set_result(monkeypatch, stdout='{"Enabled": false}')
    seen = []
    orig = wc.subprocess.run

    def spy(args, **kw):
        seen.append((args, kw))
        return orig(args, **kw)

    monkeypatch.setattr(wc.subprocess, "run", spy)
    assert wc.PowerShellRunner().run("guest").data == {"Enabled": False}
    args, kw = seen[0]
    assert isinstance(args, list) and args[0].endswith("powershell.exe") and args[-1] == wc.QUERIES["guest"]
    assert kw["shell"] is False and kw["timeout"] == wc.TIMEOUT_SECONDS and "-NonInteractive" in args


def test_answers_are_parsed_or_reported(win, monkeypatch):
    run = lambda: wc.PowerShellRunner().run("defender")  # noqa: E731
    set_result(monkeypatch, stdout=json.dumps([{"RealTimeProtectionEnabled": True}]))
    assert run().data == {"RealTimeProtectionEnabled": True}  # a one-item list is unwrapped
    set_result(monkeypatch, stdout="not json")
    assert run().state == wc.UNAVAILABLE
    set_result(monkeypatch, stdout="")
    assert run().state == wc.UNAVAILABLE
    set_result(monkeypatch, stdout="5")
    assert run().state == wc.UNAVAILABLE
    set_result(monkeypatch, returncode=1, stderr="Access is denied")
    assert run().state == wc.DENIED
    set_result(monkeypatch, returncode=1, stderr="other failure")
    assert run().state == wc.UNAVAILABLE


def test_timeout_and_start_failure_are_reported(win, monkeypatch):
    def slow(args, **kw):
        raise subprocess.TimeoutExpired(args, 1)

    monkeypatch.setattr(wc.subprocess, "run", slow)
    assert wc.PowerShellRunner().run("defender").state == wc.TIMEOUT

    def broken(args, **kw):
        raise FileNotFoundError

    monkeypatch.setattr(wc.subprocess, "run", broken)
    assert wc.PowerShellRunner().run("defender").state == wc.UNAVAILABLE


def test_queries_are_read_only_get_commands():
    import re

    allowed = {"Get-MpComputerStatus", "Get-LocalUser", "Get-SmbServerConfiguration", "Select-Object", "Where-Object", "ConvertTo-Json"}
    for key, text in wc.QUERIES.items():
        assert not re.search(r"[;&`]|\bInvoke-|\bSet-|\bRemove-|\bNew-|\bDisable-|\bEnable-|\bStart-|\bStop-|\bAdd-", text), key
        assert {t for t in re.findall(r"\b[A-Z][a-z]+-[A-Za-z]+\b", text)} <= allowed, key
        assert text.split()[0].startswith("Get-")
