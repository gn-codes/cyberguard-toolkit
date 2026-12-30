"""Reads ONE log file that the user chose. It never looks anywhere else, never copies the file and never keeps it:
the text lives in memory for the analysis and is then dropped.

Checks before anything is parsed: allowed type (.log, .txt, .csv), a regular file, not empty, at most 20 MB (also checked on the
bytes actually read, in case the file grew), and that it decodes to text. Nothing is written or changed.
"""
from __future__ import annotations

import codecs
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken

MAX_BYTES = 20 * 1024 * 1024
ALLOWED_EXTENSIONS = (".log", ".txt", ".csv")
_BINARY_CONTROL_RATIO = 0.02  # more than 2 % control characters: not a text log


@dataclass(frozen=True)
class LoadedLog:
    filename: str  # the file name only, never the folder
    extension: str
    size: int
    encoding: str
    text: str
    notes: tuple[str, ...] = field(default_factory=tuple)


def _looks_utf16_without_bom(raw: bytes) -> str | None:
    sample = raw[:4096]
    if len(sample) < 4:
        return None
    even, odd = sample[0::2], sample[1::2]
    if odd.count(0) > 0.3 * len(odd) and even.count(0) < 0.05 * len(even):
        return "utf-16-le"
    if even.count(0) > 0.3 * len(even) and odd.count(0) < 0.05 * len(odd):
        return "utf-16-be"
    return None


def decode_bytes(raw: bytes) -> tuple[str, str, list[str]]:
    """Return (text, encoding name, notes). Raises InputError when the bytes are not a text log."""
    notes: list[str] = []
    encoding = ""
    if raw.startswith(codecs.BOM_UTF8):
        encoding, payload = "utf-8-sig", raw
    elif raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding, payload = "utf-32", raw
    elif raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding, payload = "utf-16", raw
    else:
        guessed = _looks_utf16_without_bom(raw)
        if guessed:
            encoding, payload = guessed, raw
            notes.append("The file has no byte-order mark; it was read as UTF-16.")
        elif b"\x00" in raw[:65536]:
            raise InputError("This file does not look like a text log (it contains binary data).")
        else:
            payload = raw
    if encoding:
        try:
            text = payload.decode(encoding)
        except UnicodeError:
            raise InputError("The file could not be decoded as text. It may be damaged or not a text log.") from None
    else:
        try:
            text, encoding = payload.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            text, encoding = payload.decode("cp1252", errors="replace"), "windows-1252"
            notes.append("The file is not valid UTF-8; it was read as Windows-1252, so some characters may be wrong.")
    if "\x00" in text:
        raise InputError("This file does not look like a text log (it contains binary data).")
    if text:
        control = sum(1 for ch in text[:200000] if ord(ch) < 32 and ch not in "\t\r\n\f")
        if control / min(len(text), 200000) > _BINARY_CONTROL_RATIO:
            raise InputError("This file does not look like a text log (too many control characters).")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text, encoding, notes


def load_log(path: str | os.PathLike, token: CancelToken | None = None) -> LoadedLog:
    p = Path(path)
    ext = p.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise InputError("Only .log, .txt and .csv files can be imported.")
    try:
        info = p.stat()
    except OSError:
        raise InputError("The file could not be opened. Check that it still exists and that you are allowed to read it.") from None
    if not stat.S_ISREG(info.st_mode):
        raise InputError("Choose a regular file, not a folder or a device.")
    if info.st_size == 0:
        raise InputError("The file is empty.")
    if info.st_size > MAX_BYTES:
        raise InputError(f"The file is larger than the {MAX_BYTES // (1024 * 1024)} MB limit ({info.st_size / (1024 * 1024):.1f} MB).")
    if token:
        token.raise_if_cancelled()
    try:
        with p.open("rb") as handle:  # read-only
            raw = handle.read(MAX_BYTES + 1)
    except PermissionError:
        raise InputError("Windows did not allow CyberGuard to read this file. It may be open in another program or protected.") from None
    except OSError:
        raise InputError("The file could not be read.") from None
    if len(raw) > MAX_BYTES:
        raise InputError(f"The file is larger than the {MAX_BYTES // (1024 * 1024)} MB limit.")
    if token:
        token.raise_if_cancelled()
    text, encoding, notes = decode_bytes(raw)
    return LoadedLog(p.name, ext, len(raw), encoding, text, tuple(notes))
