"""Importing a file: only the chosen file, only allowed types, size and encoding checked, nothing changed or copied."""
import codecs
import hashlib
import os

import pytest

from cyberguard.collectors import log_reader as lr
from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled


def write(tmp_path, name, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return p


@pytest.mark.parametrize("name", ["a.exe", "a.docx", "a.log.exe", "a", "a.json", "a.evtx", "a.LOG.bak"])
def test_unsupported_types_are_refused(tmp_path, name):
    with pytest.raises(InputError, match="Only .log, .txt and .csv"):
        lr.load_log(write(tmp_path, name, b"hello"))


@pytest.mark.parametrize("name", ["a.log", "A.LOG", "b.txt", "c.CSV"])
def test_supported_types_are_accepted_in_any_case(tmp_path, name):
    got = lr.load_log(write(tmp_path, name, b"hello\n"))
    assert got.text == "hello\n" and got.filename == name and got.size == 6 and got.extension == name[name.rindex("."):].lower()


def test_missing_file_directory_and_empty_file(tmp_path):
    with pytest.raises(InputError, match="could not be opened"):
        lr.load_log(tmp_path / "nope.log")
    folder = tmp_path / "folder.log"
    folder.mkdir()
    with pytest.raises(InputError, match="regular file"):
        lr.load_log(folder)
    with pytest.raises(InputError, match="empty"):
        lr.load_log(write(tmp_path, "e.log", b""))


def test_size_limit_is_20_mb_exactly(tmp_path):
    assert lr.MAX_BYTES == 20 * 1024 * 1024
    ok = write(tmp_path, "ok.log", b"a\n" * (lr.MAX_BYTES // 2))
    assert lr.load_log(ok).size == lr.MAX_BYTES
    big = write(tmp_path, "big.log", b"a\n" * (lr.MAX_BYTES // 2) + b"x")
    with pytest.raises(InputError, match="larger than the 20 MB limit"):
        lr.load_log(big)


def test_a_file_that_grows_after_the_size_check_is_still_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(lr, "MAX_BYTES", 100)
    p = write(tmp_path, "g.log", b"a" * 50)
    real_stat = type(p).stat

    class FakeStat:
        st_size, st_mode = 50, os.stat(p).st_mode

    monkeypatch.setattr(type(p), "stat", lambda self, **k: FakeStat if self == p else real_stat(self, **k))
    p.write_bytes(b"a" * 500)  # grew
    with pytest.raises(InputError, match="larger than"):
        lr.load_log(p)


def test_permission_problem_gives_a_friendly_message(tmp_path, monkeypatch):
    p = write(tmp_path, "locked.log", b"x\n")
    monkeypatch.setattr(type(p), "open", lambda self, *a, **k: (_ for _ in ()).throw(PermissionError()))
    with pytest.raises(InputError, match="did not allow CyberGuard to read"):
        lr.load_log(p)


def test_file_is_only_read_never_changed(tmp_path):
    p = write(tmp_path, "keep.log", b"line\n" * 100)
    before = (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns, sorted(os.listdir(tmp_path)))
    lr.load_log(p)
    assert (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns, sorted(os.listdir(tmp_path))) == before


def test_only_the_file_name_is_kept_not_the_folder(tmp_path):
    got = lr.load_log(write(tmp_path, "n.log", b"x\n"))
    assert got.filename == "n.log" and str(tmp_path) not in repr(got)


@pytest.mark.parametrize("data,encoding", [
    ("héllo wörld\n".encode("utf-8"), "utf-8"),
    (codecs.BOM_UTF8 + "héllo\n".encode("utf-8"), "utf-8-sig"),
    ("héllo\n".encode("utf-16"), "utf-16"),
    (codecs.BOM_UTF16_BE + "héllo\n".encode("utf-16-be"), "utf-16"),
    (codecs.BOM_UTF32_LE + "héllo\n".encode("utf-32-le"), "utf-32"),
])
def test_encodings_with_and_without_bom(tmp_path, data, encoding):
    got = lr.load_log(write(tmp_path, "e.log", data))
    assert got.encoding == encoding and got.text.startswith("héllo") and "\ufeff" not in got.text


def test_utf16_without_bom_is_recognised_and_noted(tmp_path):
    got = lr.load_log(write(tmp_path, "w.log", "2026-01-01 error happened\nsecond line\n".encode("utf-16-le")))
    assert got.encoding == "utf-16-le" and "second line" in got.text and any("UTF-16" in n for n in got.notes)


def test_non_utf8_falls_back_to_windows_1252_and_says_so(tmp_path):
    got = lr.load_log(write(tmp_path, "w.log", "caf\xe9 \x93quoted\x94\n".encode("latin-1")))
    assert got.encoding == "windows-1252" and "café" in got.text and any("Windows-1252" in n for n in got.notes)


@pytest.mark.parametrize("data", [b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 100, b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 200,
                                  b"abc\x00def\n", bytes(range(1, 32)) * 50])
def test_binary_files_are_refused(tmp_path, data):
    with pytest.raises(InputError, match="does not look like a text log"):
        lr.load_log(write(tmp_path, "b.log", data))


def test_broken_utf16_is_refused_not_crashed(tmp_path):
    with pytest.raises(InputError):
        lr.load_log(write(tmp_path, "b.log", codecs.BOM_UTF16_LE + b"\x00\xd8\x41"))  # lone surrogate


def test_cancel_is_honoured(tmp_path):
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        lr.load_log(write(tmp_path, "c.log", b"x\n"), token)
