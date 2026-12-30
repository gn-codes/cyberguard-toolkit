"""Judges a password policy (numbers and yes/no answers only) with fixed, documented rules (docs/SECURITY_AUDIT.md).

The baseline is CyberGuard's own, informed by NIST SP 800-63B-4 (2025): length matters more than composition, passwords
need not be changed on a schedule, long passwords and passphrases must be accepted, and common or breached passwords
should be blocked. It is a guide for a review, not a compliance test. A value that is not known is shown as Unavailable:
it is never assumed to be good or bad.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cyberguard.analyzers.health import FindingDraft
from cyberguard.analyzers.security_config import FAIL, NOT_APPLICABLE, PASS, PERMISSION, UNAVAILABLE, WARNING, CheckResult
from cyberguard.collectors.password_policy_collector import PolicyReading, PolicyValues
from cyberguard.collectors.windows_commands import DENIED
from cyberguard.core.models import Confidence, Severity

MODULE = "Security Audit"
LOCAL, ENTERED = "local", "entered"

MIN_LENGTH_FAIL = 8       # below this: Fail (High)
MIN_LENGTH_GOOD = 15      # NIST SP 800-63B-4: single-factor passwords
MIN_LENGTH_WITH_MFA = 8   # NIST SP 800-63B-4: when part of multi-factor authentication
MAX_LENGTH_WANTED = 64    # NIST SP 800-63B-4: accept at least 64 characters
LOCKOUT_GOOD = range(3, 11)
LOCKOUT_ABOVE = 100
LOCKOUT_MINUTES_WANTED = 15
FREQUENT_CHANGE_DAYS = 30
HISTORY_WANTED = 5

NAMES = {
    "length": "Minimum password length",
    "complexity": "Password complexity rule",
    "max_age": "Maximum password age",
    "history": "Password history",
    "min_age": "Minimum password age",
    "threshold": "Account lockout threshold",
    "duration": "Account lockout duration",
    "max_length": "Longest password allowed",
    "mfa": "Multi-factor authentication",
    "blocklist": "Common and breached password screening",
}
ORDER = list(NAMES)
LOCAL_KEYS = ("length", "complexity", "max_age", "history", "min_age", "threshold", "duration")

_BASELINE = "CyberGuard's baseline is informed by NIST SP 800-63B-4 (2025) and is a guide for a review, not a compliance test."
CHECK_LIMITATIONS: dict[str, str] = {
    NAMES["length"]: "Reads one number. A long minimum does not stop users choosing predictable passwords, and CyberGuard cannot see whether "
                     "another factor is also required. " + _BASELINE,
    NAMES["complexity"]: "Shown for information and not scored: current NIST guidance advises against composition rules and favours length. "
                         "Windows does not show this setting to the read-only command CyberGuard uses.",
    NAMES["max_age"]: "Current NIST guidance advises against forcing regular changes; passwords should be changed when there is evidence of "
                      "compromise. CyberGuard cannot see whether compromised passwords are detected.",
    NAMES["history"]: "Only matters when passwords are changed on a schedule. It says nothing about how users pick new passwords.",
    NAMES["min_age"]: "Only matters together with password history. A policy set by an organization can differ from the one shown.",
    NAMES["threshold"]: "Counts failed sign-ins before an account is locked. It does not cover attacks that stay below the threshold or that "
                        "use many accounts (password spraying).",
    NAMES["duration"]: "Reads how long a locked account stays locked. A longer lock also slows down real users who are locked out.",
    NAMES["max_length"]: "Reads one number you entered. CyberGuard cannot test the real sign-in form. " + _BASELINE,
    NAMES["mfa"]: "Reads your Yes/No answer. CyberGuard cannot verify it.",
    NAMES["blocklist"]: "Reads your Yes/No answer. CyberGuard cannot verify it or see which list is used.",
}


@dataclass
class AuditEvaluation:
    checks: list[CheckResult] = field(default_factory=list)
    findings: list[FindingDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    partial: bool = False

    def count(self, *results: str) -> int:
        return sum(1 for c in self.checks if c.result in results)


def _unknown(key: str, source: str) -> CheckResult:
    why = ("Windows does not show this setting to the read-only command CyberGuard uses. Check it in Local Security Policy "
           "(secpol.msc) > Account Policies > Password Policy." if key == "complexity" and source == LOCAL
           else "Windows did not report this value, so this check cannot say." if source == LOCAL
           else "Not entered, so this check cannot say.")
    return CheckResult(NAMES[key], UNAVAILABLE, Severity.INFO, why, confidence=Confidence.LOW)


def _length(v: PolicyValues, source: str) -> CheckResult:
    n, name = v.min_length, NAMES["length"]
    if n is None:
        return _unknown("length", source)
    if n < MIN_LENGTH_FAIL:
        return CheckResult(name, FAIL, Severity.HIGH, ("No minimum length is set (0), so even an empty or one-letter password may be accepted." if n == 0
                            else f"Passwords need only {n} character(s); {MIN_LENGTH_FAIL} is the lowest NIST allows."),
                           f"Require at least {MIN_LENGTH_GOOD} characters, or at least {MIN_LENGTH_WITH_MFA} if every sign-in also needs a second factor. "
                           "Change it yourself in Local Security Policy or your organization's policy tool; CyberGuard changes nothing.")
    if n < MIN_LENGTH_GOOD:
        if v.mfa is True:
            return CheckResult(name, PASS, Severity.INFO, f"Minimum length is {n}. That meets the {MIN_LENGTH_WITH_MFA}-character minimum NIST allows when "
                               "the password is only one of several factors (you said multi-factor authentication is used).", confidence=Confidence.MEDIUM)
        seen = "you did not say multi-factor authentication is used" if source == ENTERED else "CyberGuard cannot see whether another factor is used"
        return CheckResult(name, WARNING, Severity.MEDIUM, f"Minimum length is {n}. NIST asks for {MIN_LENGTH_GOOD} when the password is the only "
                           f"factor ({MIN_LENGTH_WITH_MFA} when combined with another factor); {seen}.",
                           f"Consider requiring at least {MIN_LENGTH_GOOD} characters, or make sure a second factor is required. CyberGuard changes nothing.",
                           Confidence.MEDIUM)
    return CheckResult(name, PASS, Severity.INFO, f"Minimum length is {n} (at least {MIN_LENGTH_GOOD}).")


def _complexity(v: PolicyValues, source: str) -> CheckResult:
    name = NAMES["complexity"]
    if v.complexity is None:
        return _unknown("complexity", source)
    state = "required" if v.complexity else "not required"
    return CheckResult(name, PASS, Severity.INFO, f"A mix of character types is {state}. This is shown for information and is not scored: "
                       "current NIST guidance favours length over composition rules.", confidence=Confidence.MEDIUM)


def _max_age(v: PolicyValues, source: str) -> CheckResult:
    d, name = v.max_age_days, NAMES["max_age"]
    if d is None:
        return _unknown("max_age", source)
    if d == 0:
        return CheckResult(name, PASS, Severity.INFO, "Passwords never expire. That matches current NIST guidance as long as passwords that are known "
                           "to be compromised are replaced; CyberGuard cannot see that.", confidence=Confidence.MEDIUM)
    if d < FREQUENT_CHANGE_DAYS:
        return CheckResult(name, WARNING, Severity.LOW, f"Passwords must be changed every {d} day(s). Very frequent forced changes tend to make people "
                           "choose small, predictable variations.", "Consider a longer period, or no scheduled change together with a way to "
                           "replace passwords that are known to be compromised. CyberGuard changes nothing.", Confidence.MEDIUM)
    return CheckResult(name, PASS, Severity.INFO, f"Passwords must be changed every {d} days. This is not a weakness by itself.", confidence=Confidence.MEDIUM)


def _history(v: PolicyValues, source: str) -> CheckResult:
    n, name = v.history_count, NAMES["history"]
    if n is None:
        return _unknown("history", source)
    if v.max_age_days == 0:
        return CheckResult(name, NOT_APPLICABLE, Severity.INFO, f"{n} earlier password(s) are remembered. Passwords never expire, so reuse is not forced.")
    if n < HISTORY_WANTED:
        return CheckResult(name, WARNING, Severity.LOW, f"Only {n} earlier password(s) are remembered while passwords are changed on a schedule, "
                           "so people can soon go back to an old one.", f"Remember at least {HISTORY_WANTED} earlier passwords. CyberGuard changes nothing.")
    return CheckResult(name, PASS, Severity.INFO, f"{n} earlier passwords are remembered.")


def _min_age(v: PolicyValues, source: str) -> CheckResult:
    d, name = v.min_age_days, NAMES["min_age"]
    if d is None:
        return _unknown("min_age", source)
    if v.max_age_days == 0 or (v.history_count in (None, 0)):
        return CheckResult(name, NOT_APPLICABLE, Severity.INFO, f"A password can be changed again after {d} day(s). Without scheduled changes and a "
                           "history, this setting has little effect.")
    if d == 0:
        return CheckResult(name, WARNING, Severity.LOW, "A password can be changed again at once, so people can change it several times to "
                           "get past the password history and reuse the old one.", "Require a minimum age of at least 1 day. CyberGuard changes nothing.")
    return CheckResult(name, PASS, Severity.INFO, f"A password must be at least {d} day(s) old before it can be changed again.")


def _threshold(v: PolicyValues, source: str) -> CheckResult:
    n, name = v.lockout_threshold, NAMES["threshold"]
    if n is None:
        return _unknown("threshold", source)
    if n == 0:
        return CheckResult(name, FAIL, Severity.MEDIUM, "Accounts never lock, so someone can keep guessing passwords without being stopped.",
                           "Lock an account after a small number of failed sign-ins, for example 5 to 10. CyberGuard changes nothing.")
    if n > LOCKOUT_ABOVE:
        return CheckResult(name, FAIL, Severity.MEDIUM, f"Accounts lock only after {n} failed sign-ins, more than the {LOCKOUT_ABOVE} NIST allows.",
                           "Lower the number, for example to 5 to 10. CyberGuard changes nothing.")
    if n > LOCKOUT_GOOD[-1]:
        return CheckResult(name, WARNING, Severity.LOW, f"Accounts lock after {n} failed sign-ins. That gives an attacker many guesses.",
                           "Consider a lower number, for example 5 to 10. CyberGuard changes nothing.", Confidence.MEDIUM)
    if n < LOCKOUT_GOOD[0]:
        return CheckResult(name, WARNING, Severity.LOW, f"Accounts lock after only {n} failed sign-in(s), so ordinary typing mistakes can lock people out.",
                           "Consider 3 to 10. CyberGuard changes nothing.", Confidence.MEDIUM)
    return CheckResult(name, PASS, Severity.INFO, f"Accounts lock after {n} failed sign-ins.")


def _duration(v: PolicyValues, source: str) -> CheckResult:
    n, name = v.lockout_minutes, NAMES["duration"]
    if v.lockout_threshold == 0:
        return CheckResult(name, NOT_APPLICABLE, Severity.INFO, "Accounts never lock, so there is no lockout duration.")
    if n is None:
        return _unknown("duration", source)
    if n == 0:
        return CheckResult(name, PASS, Severity.INFO, "A locked account stays locked until an administrator unlocks it.", confidence=Confidence.MEDIUM)
    if n < LOCKOUT_MINUTES_WANTED:
        return CheckResult(name, WARNING, Severity.LOW, f"A locked account unlocks again after {n} minute(s), which gives a guesser a new set of "
                           "attempts quickly.", f"Consider at least {LOCKOUT_MINUTES_WANTED} minutes. CyberGuard changes nothing.", Confidence.MEDIUM)
    return CheckResult(name, PASS, Severity.INFO, f"A locked account unlocks again after {n} minutes.")


def _max_length(v: PolicyValues, source: str) -> CheckResult:
    n, name = v.max_length_allowed, NAMES["max_length"]
    if n is None:
        return _unknown("max_length", source)
    if n == 0 or n >= MAX_LENGTH_WANTED:
        return CheckResult(name, PASS, Severity.INFO, "Long passwords and passphrases are accepted (" + ("no length limit" if n == 0 else f"up to {n} characters") + ").")
    return CheckResult(name, WARNING, Severity.LOW, f"Passwords longer than {n} characters are refused. That blocks passphrases and many password-manager passwords.",
                       f"Accept at least {MAX_LENGTH_WANTED} characters. CyberGuard changes nothing.")


def _yes_no(key: str, value: bool | None, source: str, good: str, bad: str, advice: str) -> CheckResult:
    name = NAMES[key]
    if value is None:
        return _unknown(key, source)
    if value:
        return CheckResult(name, PASS, Severity.INFO, good, confidence=Confidence.MEDIUM)
    return CheckResult(name, WARNING, Severity.MEDIUM, bad, advice, Confidence.MEDIUM)


def _mfa(v: PolicyValues, source: str) -> CheckResult:
    return _yes_no("mfa", v.mfa, source, "A second factor is required in addition to the password.", "No second factor is required, so a stolen or guessed "
                   "password is enough to sign in.", "Require multi-factor authentication where possible. CyberGuard changes nothing.")


def _blocklist(v: PolicyValues, source: str) -> CheckResult:
    return _yes_no("blocklist", v.blocklist, source, "Common and breached passwords are refused.", "Common or breached passwords are not refused, "
                   "so people can still pick passwords that attackers try first.", "Screen new passwords against a list of common and breached passwords. "
                   "CyberGuard changes nothing.")


_CHECKS = {"length": _length, "complexity": _complexity, "max_age": _max_age, "history": _history, "min_age": _min_age,
           "threshold": _threshold, "duration": _duration, "max_length": _max_length, "mfa": _mfa, "blocklist": _blocklist}


def _finding(check: CheckResult) -> FindingDraft:
    return FindingDraft(MODULE, f"{check.name}: {'weak' if check.result == FAIL else 'worth reviewing'}", check.evidence, check.severity, check.evidence,
                        check.recommendation, check.confidence, CHECK_LIMITATIONS.get(check.name, ""))


def _finish(ev: AuditEvaluation) -> AuditEvaluation:
    ev.findings = [_finding(c) for c in ev.checks if c.result in (FAIL, WARNING) and c.severity.rank >= Severity.LOW.rank]
    ev.findings.sort(key=lambda f: -f.severity.rank)
    return ev


def evaluate_local(reading: PolicyReading) -> AuditEvaluation:
    """The policy read from this computer. Rules about multi-factor authentication and breached-password screening are not part of the
    Windows password policy, so they are only assessed for an entered policy."""
    ev = AuditEvaluation()
    if reading.state != "ok":
        result = PERMISSION if reading.state == DENIED else UNAVAILABLE
        ev.checks.append(CheckResult("Local password policy", result, Severity.INFO, reading.message or "The policy could not be read.",
                                     confidence=Confidence.LOW))
        ev.partial = True
        return ev
    for key in LOCAL_KEYS:
        ev.checks.append(_CHECKS[key](reading.values, LOCAL))
    ev.partial = any(c.result == UNAVAILABLE and c.name != NAMES["complexity"] for c in ev.checks)
    ev.notes.append("This is the policy of this computer as Windows reports it. A policy set by your organization or a domain can differ. "
                    "Multi-factor authentication and breached-password screening are not part of it: use \"Check a policy you describe\" for them.")
    return _finish(ev)


def evaluate_entered(values: PolicyValues) -> AuditEvaluation:
    ev = AuditEvaluation()
    for key in ORDER:
        ev.checks.append(_CHECKS[key](values, ENTERED))
    ev.partial = any(c.result == UNAVAILABLE for c in ev.checks)
    if ev.partial:
        ev.notes.append("Values that were not entered are shown as Unavailable and are not assumed to be good or bad.")
    return _finish(ev)
