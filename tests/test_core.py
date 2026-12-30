import sys

import pytest

from cyberguard.core import platform_guard
from cyberguard.core.errors import UnsupportedPlatformError
from cyberguard.core.paths import default_data_dir, ensure_dirs, resolve_paths
from cyberguard.core.redaction import sanitize_text
from cyberguard.core.time_utils import format_local, parse_iso, utc_now_iso


def test_unsupported_platform_refused_without_test_mode(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("CYBERGUARD_TEST_MODE", raising=False)
    with pytest.raises(UnsupportedPlatformError) as exc:
        platform_guard.check_platform()
    assert "Windows 11" in exc.value.user_message


def test_test_mode_requires_exact_value(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("CYBERGUARD_TEST_MODE", "true")
    with pytest.raises(UnsupportedPlatformError):
        platform_guard.check_platform()


def test_test_mode_gives_warning(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    info = platform_guard.check_platform()
    assert info.test_mode and "not a supported setup" in info.warning


def test_old_windows_build_warns_but_runs(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(platform_guard, "windows_build", lambda: 19045)
    info = platform_guard.check_platform()
    assert info.warning and "19045" in info.warning and not info.test_mode


def test_windows_11_no_warning(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(platform_guard, "windows_build", lambda: 22631)
    info = platform_guard.check_platform()
    assert info.warning is None and "22631" in info.description


def test_default_data_dir_windows_uses_localappdata(monkeypatch, tmp_path):
    monkeypatch.delenv("CYBERGUARD_DATA_DIR", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    assert default_data_dir() == tmp_path / "Local" / "CyberGuard"


def test_ensure_dirs_creates_layout(tmp_path):
    paths = resolve_paths(tmp_path / "x")
    ensure_dirs(paths)
    assert paths.log_dir.is_dir() and paths.backup_dir.is_dir()
    assert paths.db_file.name == "cyberguard.db"


@pytest.mark.parametrize(
    "raw",
    ["password=notarealpw", "PASSWORD: notarealpw", "pwd = 'my secret'", "token=abc123def456", "api_key=XYZ",
     "Authorization: Bearer abcdefghijklmnop", "https://user:pa55word@example.test/x"],
)
def test_redaction_masks_secrets(raw):
    out = sanitize_text(raw)
    for leaked in ("notarealpw", "my secret", "abc123def456", "XYZ", "abcdefghijklmnop", "pa55word"):
        assert leaked not in out
    assert "[REDACTED]" in out


def test_redaction_private_key_block():
    out = sanitize_text("x -----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY----- y")
    assert "MIIabc" not in out and "REDACTED PRIVATE KEY" in out


def test_redaction_control_chars_and_length():
    out = sanitize_text("a\r\nb\x00c" + "z" * 1000, max_length=50)
    assert "\n" not in out and "\x00" not in out and len(out) <= 50


def test_redaction_keeps_normal_text_and_none():
    assert sanitize_text("Scan finished: 3 ports open") == "Scan finished: 3 ports open"
    assert sanitize_text(None) == ""


def test_time_roundtrip_and_display():
    now = utc_now_iso()
    assert now.endswith("Z") and parse_iso(now) is not None
    assert "(UTC" in format_local(now)
    assert format_local(None) == "-" and format_local("garbage") == "-"
