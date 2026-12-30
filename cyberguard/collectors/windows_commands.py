"""Runs a small, fixed set of read-only Windows queries. The command text is fixed in this file: no user input, no
file content and no setting ever becomes part of a command, and no shell is used.

Each query only *reads* (every one begins with Get-). Output is JSON, so it does not depend on the Windows display language.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Protocol

OK, UNAVAILABLE, TIMEOUT, DENIED = "ok", "unavailable", "timeout", "denied"
TIMEOUT_SECONDS = 25

# key -> the complete PowerShell text. Fixed and read-only (asserted by tests/test_safety_invariants.py).
QUERIES: dict[str, str] = {
    "defender": (
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected "
        "| ConvertTo-Json -Compress"
    ),
    "guest": (
        "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object Enabled | ConvertTo-Json -Compress"
    ),
    "smb1": "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress",
}


@dataclass(frozen=True)
class CommandResult:
    state: str  # ok / unavailable / timeout / denied
    data: dict | None = None
    message: str = ""


class CommandRunner(Protocol):
    def run(self, key: str) -> CommandResult: ...


class PowerShellRunner:
    """Runs one of QUERIES with Windows PowerShell. Anything that goes wrong is reported, never filled in."""

    def run(self, key: str) -> CommandResult:
        script = QUERIES.get(key)
        if script is None:
            return CommandResult(UNAVAILABLE, None, "Unknown query.")
        root = os.environ.get("SystemRoot")
        if sys.platform != "win32" or not root:
            return CommandResult(UNAVAILABLE, None, "Windows PowerShell is not available on this system.")
        exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        args = [exe, "-NoProfile", "-NonInteractive", "-Command", script]  # fixed argument list, shell is never used
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            done = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=TIMEOUT_SECONDS, creationflags=flags, shell=False, check=False)
        except subprocess.TimeoutExpired:
            return CommandResult(TIMEOUT, None, f"Windows did not answer within {TIMEOUT_SECONDS} seconds.")
        except OSError:
            return CommandResult(UNAVAILABLE, None, "Windows PowerShell could not be started.")
        text = (done.stdout or "").strip()
        if done.returncode != 0 or not text:
            err = (done.stderr or "").lower()
            if "access" in err and "denied" in err:
                return CommandResult(DENIED, None, "Windows refused to answer without administrator rights.")
            return CommandResult(UNAVAILABLE, None, "Windows returned no usable answer.")
        try:
            data = json.loads(text)
        except ValueError:
            return CommandResult(UNAVAILABLE, None, "Windows returned an answer that could not be read.")
        if isinstance(data, list) and len(data) == 1:
            data = data[0]
        if not isinstance(data, dict):
            return CommandResult(UNAVAILABLE, None, "Windows returned an answer that could not be read.")
        return CommandResult(OK, data)


NET_TIMEOUT_SECONDS = 15


class AccountPolicyRunner(Protocol):
    def run(self) -> CommandResult: ...


class NetAccountsRunner:
    """Runs the fixed, read-only Windows command `net accounts`, which only *displays* the password and lockout policy of this
    computer. The two arguments are fixed in this file (no user input, no shell). It shows policy numbers, never a password.
    """

    def run(self) -> CommandResult:
        root = os.environ.get("SystemRoot")
        if sys.platform != "win32" or not root:
            return CommandResult(UNAVAILABLE, None, "The Windows account policy command is not available on this system.")
        args = [os.path.join(root, "System32", "net.exe"), "accounts"]  # fixed argument list, shell is never used
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            done = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=NET_TIMEOUT_SECONDS, creationflags=flags, shell=False, check=False)
        except subprocess.TimeoutExpired:
            return CommandResult(TIMEOUT, None, f"Windows did not answer within {NET_TIMEOUT_SECONDS} seconds.")
        except OSError:
            return CommandResult(UNAVAILABLE, None, "The Windows account policy command could not be started.")
        text = (done.stdout or "").strip()
        if done.returncode != 0 or not text:
            err = ((done.stderr or "") + text).lower()
            if "access" in err and "denied" in err:
                return CommandResult(DENIED, None, "Windows refused to show the account policy without administrator rights.")
            return CommandResult(UNAVAILABLE, None, "Windows returned no usable answer.")
        return CommandResult(OK, {"text": text})
