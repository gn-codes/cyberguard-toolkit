"""Removes secrets and control characters from any text before it is logged or stored."""
from __future__ import annotations

import re

MAX_DETAILS_LENGTH = 500

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(r"""(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth)\b(\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)"""),
        r"\1\2[REDACTED]",
    ),
]


def sanitize_text(value: object, max_length: int = MAX_DETAILS_LENGTH) -> str:
    """Return single-line text with secrets masked and a length limit."""
    text = "" if value is None else str(value)
    text = _CONTROL.sub(" ", text)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    text = re.sub(r" {2,}", " ", text).strip()
    if len(text) > max_length:
        text = text[: max_length - 1].rstrip() + "…"
    return text


def has_secret(value: object) -> bool:
    """True if the text contains something sanitize_text would mask (a password, token, key or credential in a URL)."""
    text = "" if value is None else str(value)
    return any(pattern.search(text) for pattern, _ in _PATTERNS)
