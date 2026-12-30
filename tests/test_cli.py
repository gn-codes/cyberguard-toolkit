import os
import subprocess
import sys

from cyberguard import __version__


def run(args, tmp_path, test_mode=True):
    env = dict(os.environ, CYBERGUARD_DATA_DIR=str(tmp_path / "cli"), QT_QPA_PLATFORM="offscreen")
    env.pop("CYBERGUARD_TEST_MODE", None)
    if test_mode:
        env["CYBERGUARD_TEST_MODE"] = "1"
    return subprocess.run([sys.executable, "-m", "cyberguard", *args], capture_output=True, text=True, env=env, timeout=60)


def test_version(tmp_path):
    r = run(["--version"], tmp_path)
    assert r.returncode == 0 and f"CyberGuard {__version__}" in r.stdout


def test_check_ok_creates_db(tmp_path):
    r = run(["--check"], tmp_path)
    assert r.returncode == 0 and "Result: OK" in r.stdout, r.stdout + r.stderr
    assert (tmp_path / "cli" / "cyberguard.db").exists()


def test_refuses_outside_windows_without_test_mode(tmp_path):
    r = run(["--check"], tmp_path, test_mode=False)
    assert r.returncode == 2 and "Windows 11 only" in (r.stdout + r.stderr)
    assert not (tmp_path / "cli").exists()


def test_check_reports_failure_for_bad_db(tmp_path):
    d = tmp_path / "cli"
    d.mkdir()
    (d / "cyberguard.db").write_text("not a database " * 10)
    r = run(["--check"], tmp_path)
    assert r.returncode != 0
    assert (d / "cyberguard.db").read_text().startswith("not a database")
