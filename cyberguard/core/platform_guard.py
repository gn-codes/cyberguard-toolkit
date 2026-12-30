"""CyberGuard supports Windows 11 only. A test mode lets automated tests run elsewhere."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from cyberguard.core.errors import UnsupportedPlatformError

TEST_MODE_ENV = "CYBERGUARD_TEST_MODE"
WINDOWS_11_MIN_BUILD = 22000


@dataclass(frozen=True)
class PlatformInfo:
    description: str
    warning: str | None = None
    test_mode: bool = False


def is_test_mode() -> bool:
    return os.environ.get(TEST_MODE_ENV, "") == "1"


def windows_build() -> int | None:
    getter = getattr(sys, "getwindowsversion", None)
    if sys.platform != "win32" or getter is None:
        return None
    return int(getter().build)


def check_platform() -> PlatformInfo:
    if sys.platform == "win32":
        build = windows_build()
        if build is not None and build < WINDOWS_11_MIN_BUILD:
            return PlatformInfo(
                f"Windows 10 or older (build {build})",
                warning=(
                    f"Windows 10 or older was detected (build {build}). CyberGuard supports Windows 11 only, "
                    "so some checks may be unavailable or inaccurate."
                ),
            )
        return PlatformInfo(f"Windows 11 (build {build})" if build else "Windows")
    if is_test_mode():
        return PlatformInfo(
            f"{sys.platform} (automated test mode)",
            warning="TEST MODE: running on a non-Windows system for automated testing only. This is not a supported setup.",
            test_mode=True,
        )
    raise UnsupportedPlatformError(
        "CyberGuard supports Windows 11 only. This computer is not running Windows, so the application will not start."
    )
