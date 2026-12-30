"""Read-only access to the Windows registry. Nothing in CyberGuard writes to the registry.

Every read goes through the `RegistryReader` interface so tests can use a fake and the application never needs
`winreg` outside this file. Keys are always opened with read access only (KEY_READ); a missing key, a denied key and
any other error are reported as different states so the caller never has to guess.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

HKLM = "HKLM"
HKCU = "HKCU"

FOUND, MISSING, DENIED, ERROR = "found", "missing", "denied", "error"
MAX_VALUES = 300  # more than this under one key is cut off; the caller is told


@dataclass(frozen=True)
class RegRead:
    """One value. `state` is found / missing / denied / error. `value` is only set when found."""

    state: str
    value: object = None

    @property
    def found(self) -> bool:
        return self.state == FOUND


@dataclass(frozen=True)
class RegList:
    """All values under one key: `items` is (name, data) pairs, text or numbers only."""

    state: str
    items: tuple[tuple[str, object], ...] = ()
    truncated: bool = False


class RegistryReader(Protocol):
    def read_value(self, hive: str, path: str, name: str) -> RegRead: ...

    def list_values(self, hive: str, path: str) -> RegList: ...


class WindowsRegistryReader:
    """The real reader. On any system without `winreg` every call answers `error`, so nothing is invented."""

    def __init__(self) -> None:
        try:
            import winreg  # only exists on Windows
        except ImportError:
            winreg = None
        self._winreg = winreg

    @property
    def available(self) -> bool:
        return self._winreg is not None  # the module only exists on Windows

    def _open(self, hive: str, path: str):
        w = self._winreg
        root = {HKLM: w.HKEY_LOCAL_MACHINE, HKCU: w.HKEY_CURRENT_USER}[hive]
        return w.OpenKey(root, path, 0, w.KEY_READ | w.KEY_WOW64_64KEY)  # read access only

    @staticmethod
    def _classify(exc: OSError) -> str:
        if isinstance(exc, FileNotFoundError):
            return MISSING
        if isinstance(exc, PermissionError):
            return DENIED
        return ERROR

    @staticmethod
    def _plain(data: object) -> object:
        if isinstance(data, (int, str)):
            return data
        if isinstance(data, (bytes, bytearray)):
            return f"<binary data, {len(data)} bytes>"  # raw bytes are never shown or stored
        if isinstance(data, list):
            return "; ".join(str(x) for x in data)
        return str(data)

    def read_value(self, hive: str, path: str, name: str) -> RegRead:
        if not self.available:
            return RegRead(ERROR)
        try:
            with self._open(hive, path) as key:
                data, _kind = self._winreg.QueryValueEx(key, name)
        except OSError as exc:
            return RegRead(self._classify(exc))
        except (KeyError, ValueError):
            return RegRead(ERROR)
        return RegRead(FOUND, self._plain(data))

    def list_values(self, hive: str, path: str) -> RegList:
        if not self.available:
            return RegList(ERROR)
        items: list[tuple[str, object]] = []
        truncated = False
        try:
            with self._open(hive, path) as key:
                index = 0
                while True:
                    try:
                        name, data, _kind = self._winreg.EnumValue(key, index)
                    except OSError:  # no more values
                        break
                    if len(items) >= MAX_VALUES:
                        truncated = True
                        break
                    items.append((name, self._plain(data)))
                    index += 1
        except OSError as exc:
            return RegList(self._classify(exc))
        except (KeyError, ValueError):
            return RegList(ERROR)
        return RegList(FOUND, tuple(items), truncated)
