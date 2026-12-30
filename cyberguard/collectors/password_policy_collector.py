"""Reads the password and lockout policy of this computer (numbers only) and defines the policy values the analyzer judges.

The only source is the read-only Windows command `net accounts` (see windows_commands.NetAccountsRunner). Nothing here asks
for, reads, shows or stores a password: a policy is a handful of numbers and yes/no answers.

`net accounts` prints nine labelled lines in a fixed order. The labels are translated by Windows, so this module goes by the
position of the line and reads only the number after the last colon. A word instead of a number ("Never", "Unlimited",
"None") means "no limit / not set" in every language. If the answer does not look as expected, the policy is reported as
Unavailable and nothing is guessed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from cyberguard.collectors.windows_commands import DENIED, OK, AccountPolicyRunner, NetAccountsRunner
from cyberguard.core.jobs import CancelToken
from cyberguard.core.time_utils import utc_now_iso


@dataclass(frozen=True)
class PolicyValues:
    """None always means "not known". 0 for max_age_days means passwords never expire; 0 for lockout_threshold means accounts
    never lock; 0 for lockout_minutes means locked until an administrator unlocks."""

    min_length: int | None = None
    complexity: bool | None = None
    max_age_days: int | None = None
    min_age_days: int | None = None
    history_count: int | None = None
    lockout_threshold: int | None = None
    lockout_minutes: int | None = None
    max_length_allowed: int | None = None  # 0 = no limit
    mfa: bool | None = None
    blocklist: bool | None = None  # passwords are screened against common / breached passwords

    def known_count(self) -> int:
        return sum(1 for v in self.__dict__.values() if v is not None)


@dataclass(frozen=True)
class PolicyReading:
    state: str  # ok / unavailable / timeout / denied
    values: PolicyValues
    message: str
    captured_at: str


_NUMBER = re.compile(r"\d{1,6}")
LIMITS = {"min_length": 128, "min_age": 999, "max_age": 999, "history": 999, "threshold": 999, "minutes": 99999}


def _after_colon(line: str) -> str:
    return line.rsplit(":", 1)[1].strip()


def _number(text: str) -> int | None:
    return int(text) if _NUMBER.fullmatch(text) else None


def parse_net_accounts(text: str) -> PolicyValues | None:
    """The policy values in `net accounts` output, or None when the output does not look like what is expected."""
    lines = [ln for ln in (text or "").splitlines() if ":" in ln]
    if len(lines) < 8:
        return None
    _force, min_age, max_age, min_len, history, threshold, duration, window = (_after_colon(ln) for ln in lines[:8])
    if not all((min_age, max_age, min_len, history, threshold, duration, window)):
        return None
    length, minimum_age = _number(min_len), _number(min_age)
    if length is None or minimum_age is None:
        return None
    max_age_n = _number(max_age)
    history_n = _number(history)
    threshold_n = _number(threshold)
    values = PolicyValues(
        min_length=length,
        min_age_days=minimum_age,
        max_age_days=0 if max_age_n is None else max_age_n,  # "Unlimited" -> never expires
        history_count=0 if history_n is None else history_n,  # "None" -> no history kept
        lockout_threshold=0 if threshold_n is None else threshold_n,  # "Never" -> no lockout
        lockout_minutes=_number(duration),
    )
    ok = (length <= LIMITS["min_length"] and minimum_age <= LIMITS["min_age"] and (values.max_age_days or 0) <= LIMITS["max_age"]
          and (values.history_count or 0) <= LIMITS["history"] and (values.lockout_threshold or 0) <= LIMITS["threshold"])
    return values if ok else None


class PasswordPolicyCollector:
    def __init__(self, runner: AccountPolicyRunner | None = None):
        self.runner = runner or NetAccountsRunner()

    def collect(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> PolicyReading:
        token.raise_if_cancelled()
        progress("Asking Windows for the password policy of this computer...")
        result = self.runner.run()
        token.raise_if_cancelled()
        now = utc_now_iso()
        if result.state != OK or not result.data:
            state = DENIED if result.state == DENIED else result.state
            return PolicyReading(state, PolicyValues(), result.message or "Windows did not report the password policy.", now)
        values = parse_net_accounts(str(result.data.get("text", "")))
        if values is None:
            return PolicyReading("unavailable", PolicyValues(), "Windows returned an answer that could not be read reliably, so nothing is assumed.", now)
        return PolicyReading(OK, values, "", now)
