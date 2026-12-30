"""Making text safe to put into a file the person will open in another program, and writing that file safely."""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from cyberguard.core.errors import InputError
from cyberguard.core.redaction import sanitize_text

FORMULA_STARTERS = ("=", "+", "-", "@")
_FILENAME_BAD = re.compile(r"[^\w .-]", re.UNICODE)
MAX_CELL = 2000
MAX_FILE_BYTES = 25 * 1024 * 1024  # an export is never larger than this


def csv_safe(value: object, max_length: int = MAX_CELL) -> str:
    """Text for one spreadsheet cell: single line, secrets masked, and never read as a formula.

    A cell that starts with = + - @ (also after leading spaces) is treated as a formula by Excel and LibreOffice, so a harmless-looking log
    line such as `=HYPERLINK(...)` could run when the file is opened. A single quote in front turns it back into plain text.
    """
    text = sanitize_text(value, max_length)
    if text.lstrip().startswith(FORMULA_STARTERS):
        return "'" + text
    return text


def pdf_text(value: object, max_length: int = MAX_CELL) -> str:
    """Text for the PDF: masked, single line, and limited to characters the built-in PDF fonts can show (anything else becomes ?)."""
    return sanitize_text(value, max_length).encode("cp1252", "replace").decode("cp1252")


def safe_filename(name: str, default: str = "report") -> str:
    """A file name made only of letters, digits, spaces and . _ - (no path parts, no reserved characters)."""
    base = os.path.basename(str(name).replace("\\", "/"))
    cleaned = _FILENAME_BAD.sub("-", base).strip(" .-")
    return (cleaned or default)[:100]


def with_extension(path: str | os.PathLike, extension: str) -> Path:
    """The chosen path, with the required extension (added when it is missing or different, so "report.txt" becomes "report.txt.csv" and nothing is silently renamed)."""
    p = Path(path)
    return p if p.suffix.lower() == extension else p.with_name(p.name + extension)


def write_file(path: str | os.PathLike, data: bytes, extension: str) -> Path:
    """Write `data` to the chosen path, all or nothing: a temporary file in the same folder is moved into place at the end."""
    if len(data) > MAX_FILE_BYTES:
        raise InputError("The export is larger than 25 MB, so it was not written. Filter the data and try again.")
    target = with_extension(path, extension)
    folder = target.parent
    if not folder.is_dir():
        raise InputError("The folder you chose does not exist.")
    if target.is_dir():
        raise InputError("That name is a folder. Choose a file name.")
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".cyberguard-", suffix=".tmp", dir=folder)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, target)
        tmp_name = None
    except PermissionError:
        raise InputError("Windows did not allow CyberGuard to write that file. It may be open in another program (close it first), or the folder is protected. Choose another name or a folder such as Documents.") from None
    except OSError:
        raise InputError("The file could not be written. Check that the disk has room and that the name is valid.") from None
    finally:
        if tmp_name and os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return target
