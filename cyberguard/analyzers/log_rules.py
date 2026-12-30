"""The fixed, documented rules that mark a log line as worth a look (docs/LOGS.md). Every rule is a transparent text or
event-code match. A match is a lead, never proof: titles say "Potential" and each rule carries confidence and limitations.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from cyberguard.core.models import Confidence, Severity
from cyberguard.core.redaction import has_secret

REDACTED_MARK = "[REDACTED"


@dataclass(frozen=True)
class LineRule:
    id: str
    label: str  # short name shown in the table
    title: str  # finding title (without the count)
    severity: Severity
    confidence: Confidence
    advice: str
    limitations: str
    needles: tuple[str, ...] = ()  # cheap pre-check on the lower-case line
    pattern: re.Pattern[str] | None = None
    codes: frozenset[str] = frozenset()  # Windows event IDs


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


_WEB_LIMIT = ("Matches text in the request line only. A scanner or a harmless test can look the same, and a blocked attempt is not "
              "a successful one. The log does not show whether the website was affected.")
_CMD_LIMIT = "Matches the command text in the log only. Administrators and some software use these commands legitimately."
_EVENT_LIMIT = "Based on the event ID or wording in this file only. It does not show who did it or whether it was authorised."

RULES: tuple[LineRule, ...] = (
    LineRule("failed_login", "Failed sign-in", "Potential failed sign-ins", Severity.INFO, Confidence.MEDIUM,
             "A few failed sign-ins are normal. See the repeated-failure findings for patterns.",
             "A single failed sign-in is usually a typing mistake.",
             needles=("failed", "failure", "invalid user", "incorrect password", "bad password", "access denied for user", "denied"),
             pattern=_rx(r"failed (?:password|login|logon|log-in|sign-?in)|(?:login|logon|sign-?in) failed|logon failure|"
                         r"authentication (?:fail|error)|invalid user|incorrect password|bad password|access denied for user"),
             codes=frozenset({"4625"})),
    LineRule("cleared_log", "Log cleared", "Potential clearing of an audit or event log", Severity.HIGH, Confidence.MEDIUM,
             "If you did not clear this log yourself, find out who did and why. Clearing logs can hide earlier activity.", _EVENT_LIMIT,
             needles=("cleared",), pattern=_rx(r"(?:audit|event|security|system) log (?:file )?(?:was |has been )?cleared|log (?:file )?cleared"),
             codes=frozenset({"1102", "104"})),
    LineRule("new_account", "Account created", "Potential creation of a user account", Severity.LOW, Confidence.LOW,
             "Check that you recognise the new account.", _EVENT_LIMIT,
             needles=("user", "account"), pattern=_rx(r"new user (?:account )?(?:was )?created|a user account was created|\buseradd\b"),
             codes=frozenset({"4720"})),
    LineRule("group_add", "Group membership added", "Potential addition to a privileged or security group", Severity.MEDIUM, Confidence.LOW,
             "Check that the change was expected, especially for Administrators.", _EVENT_LIMIT,
             needles=("group",), pattern=_rx(r"added to (?:the )?(?:administrators|sudo|wheel|domain admins) group|member was added to a security-enabled"),
             codes=frozenset({"4728", "4732", "4756"})),
    LineRule("audit_policy", "Audit policy changed", "Potential change to the audit policy", Severity.MEDIUM, Confidence.LOW,
             "Check that the change was expected. A weaker audit policy means less is recorded.", _EVENT_LIMIT,
             needles=("audit policy",), pattern=_rx(r"audit policy (?:was )?(?:changed|modified)"), codes=frozenset({"4719"})),
    LineRule("service_install", "Service installed", "Potential installation of a service", Severity.LOW, Confidence.LOW,
             "Check that you recognise the service.", _EVENT_LIMIT,
             needles=("service",), pattern=_rx(r"a service was installed|service installed"), codes=frozenset({"7045"})),
    LineRule("cmd_credential_theft", "Credential-theft command", "Potential credential-dumping command", Severity.HIGH, Confidence.MEDIUM,
             "If you did not run this yourself, treat it seriously: check the computer with your security software and change the "
             "affected passwords from a trusted device.", _CMD_LIMIT,
             needles=("mimikatz", "sekurlsa", "lsadump", "lsass", "minidump", "reg save", "reg.exe save"),
             pattern=_rx(r"mimikatz|sekurlsa|lsadump|procdump[^\n]{0,60}lsass|comsvcs\.dll[^\n]{0,40}minidump|reg(?:\.exe)? +save +hklm\\(?:sam|security|system)")),
    LineRule("cmd_encoded_powershell", "Encoded PowerShell", "Potential encoded PowerShell command", Severity.MEDIUM, Confidence.LOW,
             "Check what the command does. Encoded commands hide their content, which is also why attackers use them.", _CMD_LIMIT,
             needles=("powershell",),
             pattern=_rx(r"powershell(?:\.exe)?\b[^\n]{0,200}\s-(?:e|enc|ec|encodedcommand)\s+[A-Za-z0-9+/=]{8,}")),
    LineRule("cmd_download_tool", "Download tool", "Potential file download with a system tool", Severity.MEDIUM, Confidence.LOW,
             "Check where the file came from and whether you expected the download.", _CMD_LIMIT,
             needles=("certutil", "bitsadmin", "downloadstring", "invoke-webrequest", "iwr", "iex"),
             pattern=_rx(r"certutil[^\n]{0,80}-urlcache|bitsadmin[^\n]{0,80}/transfer|downloadstring|(?:invoke-webrequest|\biwr\b|\biex\b|invoke-expression)[^\n]{0,100}https?://")),
    LineRule("cmd_account_or_task_change", "Account/task command", "Potential command that adds an account, service or scheduled task",
             Severity.MEDIUM, Confidence.LOW, "Check that you or an administrator ran it.", _CMD_LIMIT,
             needles=("net user", "net1 user", "net localgroup", "schtasks", "sc create", "sc.exe create"),
             pattern=_rx(r"net1?(?:\.exe)? +(?:user|localgroup) +[^\n]{0,60}/add|schtasks(?:\.exe)? +/create|\bsc(?:\.exe)? +create\b")),
    LineRule("web_sqli", "SQL injection text", "Potential SQL injection attempt in web requests", Severity.MEDIUM, Confidence.LOW,
             "Check that the website validates input. Blocked attempts are common on public sites.", _WEB_LIMIT,
             needles=("select", "union", "sleep(", "information_schema", "xp_cmdshell", "%27", "' or", "'or"),
             pattern=_rx(r"union(?:\s|%20|\+)+select|(?:'|%27)\s*(?:or|and)\s*(?:'|%27)?\d+(?:'|%27)?\s*=\s*(?:'|%27)?\d|sleep\(\d+\)|information_schema|xp_cmdshell")),
    LineRule("web_traversal", "Path traversal text", "Potential path traversal attempt in web requests", Severity.MEDIUM, Confidence.LOW,
             "Check that the website does not serve files outside its folder.", _WEB_LIMIT,
             needles=("../", "..%2f", "%2e%2e", "/etc/passwd", "win.ini", "boot.ini", "..%5c"),
             pattern=_rx(r"(?:\.\./|\.\.%2f|%2e%2e/){2,}|/etc/passwd|\\windows\\win\.ini|boot\.ini|%5c\.\.%5c")),
    LineRule("web_xss", "Script injection text", "Potential script injection attempt in web requests", Severity.LOW, Confidence.LOW,
             "Check that the website encodes user input.", _WEB_LIMIT,
             needles=("<script", "%3cscript", "javascript:", "onerror"), pattern=_rx(r"<script\b|%3cscript|javascript:|onerror\s*=")),
    LineRule("web_scanner", "Scanner signature", "Potential security-scanner activity in web requests", Severity.LOW, Confidence.MEDIUM,
             "Scanners probe public sites all day. Check that only expected systems run them against yours.", _WEB_LIMIT,
             needles=("sqlmap", "nikto", "nessus", "acunetix", "masscan", "wpscan", "dirbuster", "gobuster", "nmap"),
             pattern=_rx(r"sqlmap|nikto|nessus|acunetix|masscan|wpscan|dirbuster|gobuster|nmap scripting")),
    LineRule("secret_exposed", "Secret in log", "Potential password, token or key written to the log", Severity.MEDIUM, Confidence.MEDIUM,
             "Logs that contain secrets can leak them. Change the exposed secret and configure the program not to log it. "
             "CyberGuard masked the value and does not store it.",
             "Based on wording such as password= or token= followed by a value; some matches may be harmless examples."),
)
RULES_BY_ID = {r.id: r for r in RULES}
_SUCCESS = re.compile(r"(?i)accepted (?:password|publickey)|login successful|successful (?:login|logon)|logon success|authentication succeeded")
_SUCCESS_CODES = {"4624"}
_SECRET_NEEDLES = ("pass", "pwd", "secret", "token", "key", "auth", "bearer", "basic ", "://", "[redacted")


def line_flags(text: str, event_code: str = "") -> list[str]:
    """Rule ids that match this line. Cheap needle checks first, so a 20 MB file is analysed in seconds."""
    lowered = text.lower()
    found: list[str] = []
    for rule in RULES:
        if rule.id == "secret_exposed":
            if any(n in lowered for n in _SECRET_NEEDLES) and (has_secret(text) or REDACTED_MARK in text):
                found.append(rule.id)
            continue
        if event_code and event_code in rule.codes:
            found.append(rule.id)
        elif rule.pattern is not None and any(n in lowered for n in rule.needles) and rule.pattern.search(lowered):
            found.append(rule.id)
    return found


def is_login_success(text: str, event_code: str = "") -> bool:
    return event_code in _SUCCESS_CODES or bool(_SUCCESS.search(text))


_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_FROM_IP = re.compile(r"(?i)\bfrom\s+((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b")
_USER_FIELD = re.compile(r"(?i)(?:account name|user ?name|user)(?:\s*[:=]\s*|\s+)([A-Za-z0-9_.$@\\-]{1,40})")
_USER_FOR = re.compile(r"(?i)\bfor(?: invalid user)?\s+([A-Za-z0-9_.$@\\-]{1,40})")


def login_key(text: str) -> str:
    """Who or where a sign-in line points at: an IPv4 address if there is one, else a user name, else (unknown)."""
    m = _FROM_IP.search(text) or _IPV4.search(text)
    if m:
        return "address " + (m.group(1) if m.lastindex else m.group(0))
    for pattern in (_USER_FIELD, _USER_FOR):
        for u in pattern.finditer(text):
            if u.group(1).lower() not in {"for", "from", "invalid", "user", "name", "none", "-"}:
                return "user " + u.group(1)
    return "(unknown source)"
