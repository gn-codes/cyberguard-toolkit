"""Gathers the raw facts for the Security Configuration module. Everything here is a read; nothing is changed and
nothing is concluded: the analyzer decides what the facts mean, and says so honestly when a fact could not be read.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable

from cyberguard.collectors.registry_reader import DENIED, FOUND, HKCU, HKLM, RegRead, RegistryReader, WindowsRegistryReader
from cyberguard.collectors.windows_commands import CommandResult, CommandRunner, PowerShellRunner
from cyberguard.core.jobs import CancelToken
from cyberguard.core.time_utils import utc_now_iso

MAX_STARTUP_ENTRIES = 200

_FIREWALL_ROOT = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_PROFILES = (("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile"))
_POLICIES_SYSTEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
_TERMINAL_SERVER = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
_SMB1_CLIENT_DRIVER = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
_SAC = r"SYSTEM\CurrentControlSet\Control\CI\Policy"

# (display name, hive, key path)
RUN_KEYS = (
    ("Registry Run (current user)", HKCU, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("Registry RunOnce (current user)", HKCU, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("Registry Run (all users)", HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("Registry RunOnce (all users)", HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("Registry Run (all users, 32-bit)", HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
)
FOLDER_USER, FOLDER_ALL = "Startup folder (current user)", "Startup folder (all users)"


@dataclass(frozen=True)
class StartupEntry:
    location: str
    name: str
    command: str  # for a folder entry this is the shortcut or file name only; its content is never opened


@dataclass(frozen=True)
class StartupReading:
    entries: tuple[StartupEntry, ...] = ()
    unreadable: tuple[str, ...] = ()  # locations that could not be read, with the reason
    truncated: bool = False


@dataclass(frozen=True)
class ConfigSample:
    captured_at: str
    firewall: dict[str, RegRead]  # profile name -> EnableFirewall
    defender: CommandResult
    uac: dict[str, RegRead]  # EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop
    sac: RegRead
    rdp: dict[str, RegRead]  # fDenyTSConnections, UserAuthentication
    autologon: RegRead
    guest: CommandResult
    smb: dict[str, RegRead]  # server, client_driver
    startup: StartupReading = field(default_factory=StartupReading)
    smb1_query: CommandResult | None = None  # only asked when the registry holds no explicit SMBv1 setting


def _scan_folder(path: str | None) -> tuple[str, list[str]]:
    """File names inside a Startup folder: ('ok', names), ('missing', []) or ('denied'/'error', [])."""
    if not path:
        return "error", []
    try:
        with os.scandir(path) as it:
            names = sorted(e.name for e in it if e.is_file() and e.name.lower() != "desktop.ini")
    except FileNotFoundError:
        return "missing", []
    except PermissionError:
        return DENIED, []
    except OSError:
        return "error", []
    return "ok", names


def default_startup_folders() -> dict[str, str | None]:
    sub = os.path.join("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    appdata, program_data = os.environ.get("APPDATA"), os.environ.get("PROGRAMDATA")
    return {FOLDER_USER: os.path.join(appdata, sub) if appdata else None,
            FOLDER_ALL: os.path.join(program_data, sub) if program_data else None}


class SecurityConfigCollector:
    def __init__(self, registry: RegistryReader | None = None, commands: CommandRunner | None = None,
                 folders: Callable[[], dict[str, str | None]] | None = None,
                 folder_scanner: Callable[[str | None], tuple[str, list[str]]] | None = None):
        self.registry = registry or WindowsRegistryReader()
        self.commands = commands or PowerShellRunner()
        self._folders = folders or default_startup_folders
        self._scan = folder_scanner or _scan_folder

    def collect(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> ConfigSample:
        reg = self.registry
        token.raise_if_cancelled()
        progress("Reading Windows Firewall settings...")
        firewall = {label: reg.read_value(HKLM, f"{_FIREWALL_ROOT}\\{key}", "EnableFirewall") for label, key in FIREWALL_PROFILES}
        token.raise_if_cancelled()
        progress("Asking Windows about Microsoft Defender...")
        defender = self.commands.run("defender")
        token.raise_if_cancelled()
        progress("Reading account control, Remote Desktop and sign-in settings...")
        uac = {n: reg.read_value(HKLM, _POLICIES_SYSTEM, n) for n in ("EnableLUA", "ConsentPromptBehaviorAdmin", "PromptOnSecureDesktop")}
        sac = reg.read_value(HKLM, _SAC, "VerifiedAndReputablePolicyState")
        rdp = {"fDenyTSConnections": reg.read_value(HKLM, _TERMINAL_SERVER, "fDenyTSConnections"),
               "UserAuthentication": reg.read_value(HKLM, _TERMINAL_SERVER + r"\WinStations\RDP-Tcp", "UserAuthentication")}
        autologon = reg.read_value(HKLM, _WINLOGON, "AutoAdminLogon")  # only this one value; no other Winlogon value is read
        token.raise_if_cancelled()
        progress("Checking the Guest account...")
        guest = self.commands.run("guest")
        token.raise_if_cancelled()
        smb = {"server": reg.read_value(HKLM, _SMB_SERVER, "SMB1"), "client_driver": reg.read_value(HKLM, _SMB1_CLIENT_DRIVER, "Start")}
        smb1_query = None
        if not smb["server"].found:  # no explicit registry setting: ask Windows itself (a read-only Get- query)
            token.raise_if_cancelled()
            progress("Asking Windows about SMBv1...")
            smb1_query = self.commands.run("smb1")
        token.raise_if_cancelled()
        progress("Listing startup entries...")
        startup = self._collect_startup(token)
        return ConfigSample(utc_now_iso(), firewall, defender, uac, sac, rdp, autologon, guest, smb, startup, smb1_query)

    def _collect_startup(self, token: CancelToken) -> StartupReading:
        entries: list[StartupEntry] = []
        unreadable: list[str] = []
        truncated = False
        for location, hive, path in RUN_KEYS:
            token.raise_if_cancelled()
            listing = self.registry.list_values(hive, path)
            if listing.state == FOUND:
                truncated = truncated or listing.truncated
                entries.extend(StartupEntry(location, name or "(default)", str(data)) for name, data in listing.items)
            elif listing.state == DENIED:
                unreadable.append(f"{location}: Windows did not allow it to be read")
            elif listing.state != "missing":  # a missing key simply has no entries
                unreadable.append(f"{location}: could not be read")
        for location, folder in self._folders().items():
            token.raise_if_cancelled()
            state, names = self._scan(folder)
            if state == "ok":
                entries.extend(StartupEntry(location, n, n) for n in names)
            elif state == DENIED:
                unreadable.append(f"{location}: Windows did not allow it to be read")
            elif state != "missing":
                unreadable.append(f"{location}: could not be read")
        if len(entries) > MAX_STARTUP_ENTRIES:
            entries, truncated = entries[:MAX_STARTUP_ENTRIES], True
        return StartupReading(tuple(entries), tuple(unreadable), truncated)
