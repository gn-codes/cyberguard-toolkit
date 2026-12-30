"""Turns the raw Security Configuration facts into check results and findings, using fixed documented rules
(docs/SECURITY_CONFIG.md). A fact that could not be read is shown as Unavailable or Permission required: it is never
assumed to be good or bad.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cyberguard.analyzers.health import FindingDraft
from cyberguard.collectors.registry_reader import DENIED, FOUND, MISSING, RegRead
from cyberguard.collectors.security_config_collector import ConfigSample, StartupEntry, StartupReading
from cyberguard.collectors.windows_commands import DENIED as CMD_DENIED, OK as CMD_OK, CommandResult
from cyberguard.core.models import Confidence, Severity

MODULE = "Security Configuration"
PASS, FAIL, WARNING, UNAVAILABLE, PERMISSION, NOT_APPLICABLE = (
    "Pass", "Fail", "Warning", "Unavailable", "Permission required", "Not applicable")
STARTUP_CHECK_NAME = "Startup entry"  # audit_results.check_name used for every startup entry row


@dataclass(frozen=True)
class CheckResult:
    name: str
    result: str
    severity: Severity
    evidence: str
    recommendation: str = ""
    confidence: Confidence = Confidence.HIGH


@dataclass(frozen=True)
class StartupRow:
    location: str
    name: str
    command: str
    note: str  # "" when nothing stood out
    severity: Severity
    is_new: bool = False


@dataclass
class ConfigEvaluation:
    checks: list[CheckResult] = field(default_factory=list)
    startup: list[StartupRow] = field(default_factory=list)
    findings: list[FindingDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    partial: bool = False  # at least one check could not be completed
    baseline_known: bool = False

    def count(self, *results: str) -> int:
        return sum(1 for c in self.checks if c.result in results)


# What each check can and cannot tell you. Looked up by check name, for live and stored results alike.
_FIREWALL_LIMIT = ("Reads the Windows Firewall setting for this profile. A third-party firewall, or a rule set by your organization, "
                   "can change what actually protects the computer; CyberGuard does not read firewall rules.")
CHECK_LIMITATIONS: dict[str, str] = {
    "Windows Firewall: Domain profile": _FIREWALL_LIMIT,
    "Windows Firewall: Private profile": _FIREWALL_LIMIT,
    "Windows Firewall: Public profile": _FIREWALL_LIMIT,
    "Microsoft Defender real-time protection": "Reads what Windows reports about Microsoft Defender. If another antivirus product is in charge, "
                                               "Defender can be off on purpose; CyberGuard does not read third-party products.",
    "User Account Control (UAC)": "Reads the UAC on/off setting. A policy applied by an organization is read the same way.",
    "UAC prompt for administrators": "Reads how administrator accounts are asked before a program gets elevated rights.",
    "Smart App Control": "Reads the Smart App Control state only. It is not available on every Windows 11 installation, and CyberGuard never changes it.",
    "Remote Desktop": "Reads whether Remote Desktop connections are allowed. It does not test whether the computer can be reached from outside.",
    "RDP Network Level Authentication": "Reads the Network Level Authentication setting of the Remote Desktop service only.",
    "Automatic sign-in": "Only reads whether automatic sign-in is switched on. CyberGuard never reads, shows or stores any password.",
    "Guest account": "Reads whether the built-in Guest account is enabled. It does not read any other account.",
    "SMBv1": "Reads the SMBv1 server setting (from the registry, or from Windows when none is stored) and the client driver start type. It does not test the network.",
}


# -- helpers ------------------------------------------------------------------------------------------------------------
def _int(r: RegRead) -> int | None:
    if not r.found:
        return None
    try:
        return int(str(r.value).strip(), 0)
    except (TypeError, ValueError):
        return None


def _unreadable(name: str, r: RegRead, what: str) -> CheckResult | None:
    """A check result for a value that could not be read, or None if it was read."""
    if r.state == FOUND:
        return None
    if r.state == DENIED:
        return CheckResult(name, PERMISSION, Severity.INFO, f"Windows did not allow {what} to be read without administrator rights.",
                           confidence=Confidence.LOW)
    if r.state == MISSING:
        return CheckResult(name, UNAVAILABLE, Severity.INFO, f"{what[0].upper() + what[1:]} is not set in the registry, so this check cannot say.",
                           confidence=Confidence.LOW)
    return CheckResult(name, UNAVAILABLE, Severity.INFO, f"{what[0].upper() + what[1:]} could not be read.", confidence=Confidence.LOW)


def _odd(name: str, what: str, value: object) -> CheckResult:
    return CheckResult(name, UNAVAILABLE, Severity.INFO, f"{what[0].upper() + what[1:]} has an unexpected value ({value}), so this check cannot say.",
                       confidence=Confidence.LOW)


# -- the checks ---------------------------------------------------------------------------------------------------------
_FIREWALL_FAIL_SEVERITY = {"Public": Severity.HIGH, "Private": Severity.MEDIUM, "Domain": Severity.MEDIUM}


def _firewall(profile: str, r: RegRead) -> CheckResult:
    name = f"Windows Firewall: {profile} profile"
    bad = _unreadable(name, r, f"the Windows Firewall setting for the {profile} profile")
    if bad:
        return bad
    v = _int(r)
    if v == 1:
        return CheckResult(name, PASS, Severity.INFO, f"Windows Firewall is on for the {profile} profile (EnableFirewall = 1).")
    if v == 0:
        return CheckResult(
            name, FAIL, _FIREWALL_FAIL_SEVERITY[profile], f"Windows Firewall is off for the {profile} profile (EnableFirewall = 0).",
            "Turn Windows Firewall on for this profile in Windows Security > Firewall & network protection, unless another firewall "
            "that you trust is managing it. CyberGuard does not change it.")
    return _odd(name, f"the Windows Firewall setting for the {profile} profile", r.value)


def _defender(r: CommandResult) -> CheckResult:
    name = "Microsoft Defender real-time protection"
    if r.state == CMD_DENIED:
        return CheckResult(name, PERMISSION, Severity.INFO, r.message, confidence=Confidence.LOW)
    if r.state != CMD_OK or r.data is None:
        return CheckResult(name, UNAVAILABLE, Severity.INFO, r.message or "Windows did not report the Defender state.", confidence=Confidence.LOW)
    d = r.data
    realtime, service, av = d.get("RealTimeProtectionEnabled"), d.get("AMServiceEnabled"), d.get("AntivirusEnabled")
    tamper = d.get("IsTamperProtected")
    tamper_text = {True: "Tamper Protection is on.", False: "Tamper Protection is off."}.get(tamper, "Tamper Protection state was not reported.")
    if realtime is True:
        return CheckResult(name, PASS, Severity.INFO, f"Real-time protection is on. {tamper_text}")
    if realtime is False:
        extra = " The Defender antivirus engine is reported as off." if av is False or service is False else ""
        return CheckResult(
            name, WARNING, Severity.MEDIUM, f"Windows reports real-time protection as off.{extra} {tamper_text}",
            "If you do not use another antivirus product, open Windows Security > Virus & threat protection and review the real-time "
            "protection setting. CyberGuard does not change it.", Confidence.MEDIUM)
    return CheckResult(name, UNAVAILABLE, Severity.INFO, "Windows did not report whether real-time protection is on.", confidence=Confidence.LOW)


def _uac(s: ConfigSample) -> list[CheckResult]:
    out: list[CheckResult] = []
    name = "User Account Control (UAC)"
    lua = s.uac["EnableLUA"]
    bad = _unreadable(name, lua, "the UAC setting")
    v = _int(lua)
    if bad:
        out.append(bad)
    elif v == 1:
        out.append(CheckResult(name, PASS, Severity.INFO, "UAC is on (EnableLUA = 1)."))
    elif v == 0:
        out.append(CheckResult(name, FAIL, Severity.HIGH, "UAC is off (EnableLUA = 0).",
                               "Turn UAC on again: search \"Change User Account Control settings\" in the Start menu. A restart is needed. "
                               "CyberGuard does not change it."))
    else:
        out.append(_odd(name, "the UAC setting", lua.value))

    name2 = "UAC prompt for administrators"
    cpba, secure = s.uac["ConsentPromptBehaviorAdmin"], _int(s.uac["PromptOnSecureDesktop"])
    if v == 0:
        out.append(CheckResult(name2, NOT_APPLICABLE, Severity.INFO, "UAC is off, so the prompt setting has no effect."))
        return out
    bad2 = _unreadable(name2, cpba, "the administrator prompt setting")
    c = _int(cpba)
    if bad2:
        out.append(bad2)
    elif c == 0:
        out.append(CheckResult(name2, FAIL, Severity.MEDIUM, "Administrators get elevated rights without any prompt (ConsentPromptBehaviorAdmin = 0).",
                               "Search \"Change User Account Control settings\" in the Start menu and choose a level that notifies you. "
                               "CyberGuard does not change it."))
    elif c in (1, 2, 3, 4, 5):
        if secure == 0:
            out.append(CheckResult(name2, WARNING, Severity.LOW, f"Administrators are prompted (ConsentPromptBehaviorAdmin = {c}), but the prompt "
                                   "does not use the secure desktop (PromptOnSecureDesktop = 0).",
                                   "Prefer a UAC level that dims the desktop for the prompt. CyberGuard does not change it.", Confidence.MEDIUM))
        else:
            out.append(CheckResult(name2, PASS, Severity.INFO, f"Administrators are prompted before elevation (ConsentPromptBehaviorAdmin = {c})."))
    else:
        out.append(_odd(name2, "the administrator prompt setting", cpba.value))
    return out


_SAC_STATES = {1: "on", 2: "in evaluation mode", 0: "off"}


def _sac(r: RegRead) -> CheckResult:
    name = "Smart App Control"
    bad = _unreadable(name, r, "the Smart App Control state")
    if bad:
        return bad
    v = _int(r)
    if v in (1, 2):
        return CheckResult(name, PASS, Severity.INFO, f"Smart App Control is {_SAC_STATES[v]} (VerifiedAndReputablePolicyState = {v}).")
    if v == 0:
        return CheckResult(name, WARNING, Severity.INFO, "Smart App Control is off (VerifiedAndReputablePolicyState = 0).",
                           "Informational. Smart App Control is one optional layer of protection in Windows 11; other protections such as "
                           "Microsoft Defender still apply. CyberGuard does not change it.", Confidence.MEDIUM)
    return _odd(name, "the Smart App Control state", r.value)


def _rdp(s: ConfigSample) -> list[CheckResult]:
    out: list[CheckResult] = []
    name = "Remote Desktop"
    deny = s.rdp["fDenyTSConnections"]
    bad = _unreadable(name, deny, "the Remote Desktop setting")
    d = _int(deny)
    if bad:
        out.append(bad)
    elif d == 1:
        out.append(CheckResult(name, PASS, Severity.INFO, "Remote Desktop connections are not allowed (fDenyTSConnections = 1)."))
    elif d == 0:
        out.append(CheckResult(name, WARNING, Severity.MEDIUM, "Remote Desktop connections are allowed (fDenyTSConnections = 0).",
                               "If you do not need to reach this computer remotely, turn Remote Desktop off in Settings > System > Remote Desktop. "
                               "If you do need it, keep Windows Firewall on and Network Level Authentication required. CyberGuard does not change it.",
                               Confidence.MEDIUM))
    else:
        out.append(_odd(name, "the Remote Desktop setting", deny.value))

    name2 = "RDP Network Level Authentication"
    nla = s.rdp["UserAuthentication"]
    if d == 1:
        out.append(CheckResult(name2, NOT_APPLICABLE, Severity.INFO, "Remote Desktop connections are not allowed, so this setting has no effect."))
        return out
    bad2 = _unreadable(name2, nla, "the Network Level Authentication setting")
    n = _int(nla)
    if bad2:
        out.append(bad2)
    elif n == 1:
        out.append(CheckResult(name2, PASS, Severity.INFO, "Network Level Authentication is required (UserAuthentication = 1)."))
    elif n == 0:
        out.append(CheckResult(name2, FAIL, Severity.HIGH, "Network Level Authentication is not required (UserAuthentication = 0)."
                               + (" Remote Desktop is also allowed." if d == 0 else ""),
                               "Tick \"Require devices to use Network Level Authentication\" in Settings > System > Remote Desktop. "
                               "CyberGuard does not change it."))
    else:
        out.append(_odd(name2, "the Network Level Authentication setting", nla.value))
    return out


def _autologon(r: RegRead) -> CheckResult:
    name = "Automatic sign-in"
    if r.state == MISSING:
        return CheckResult(name, PASS, Severity.INFO, "Automatic sign-in is not configured (no AutoAdminLogon value).")
    bad = _unreadable(name, r, "the automatic sign-in setting")
    if bad:
        return bad
    value = str(r.value).strip()
    if value == "1":
        return CheckResult(name, FAIL, Severity.MEDIUM, "Automatic sign-in is switched on (AutoAdminLogon = 1). Anyone who starts this computer "
                           "reaches the account without a password prompt.",
                           "On a shared or portable computer, turn it off: press Windows key + R, type netplwiz and tick \"Users must enter a user "
                           "name and password\". CyberGuard does not change it.")
    if value == "0":
        return CheckResult(name, PASS, Severity.INFO, "Automatic sign-in is off (AutoAdminLogon = 0).")
    return _odd(name, "the automatic sign-in setting", value[:20])


def _guest(r: CommandResult) -> CheckResult:
    name = "Guest account"
    if r.state == CMD_DENIED:
        return CheckResult(name, PERMISSION, Severity.INFO, r.message, confidence=Confidence.LOW)
    if r.state != CMD_OK or r.data is None:
        return CheckResult(name, UNAVAILABLE, Severity.INFO, r.message or "Windows did not report the Guest account.", confidence=Confidence.LOW)
    enabled = r.data.get("Enabled")
    if enabled is False:
        return CheckResult(name, PASS, Severity.INFO, "The built-in Guest account is disabled.")
    if enabled is True:
        return CheckResult(name, FAIL, Severity.MEDIUM, "The built-in Guest account is enabled.",
                           "Windows keeps Guest disabled unless someone enables it. If you did not enable it, find out who did. "
                           "You can turn it off in Computer Management > Local Users and Groups. CyberGuard does not change it.")
    return CheckResult(name, UNAVAILABLE, Severity.INFO, "Windows did not report whether the Guest account is enabled.", confidence=Confidence.LOW)


def _smb1(s: ConfigSample) -> CheckResult:
    name = "SMBv1"
    server, client = s.smb["server"], s.smb["client_driver"]
    sv = _int(server)
    cv = _int(client)
    client_text = {4: " The SMBv1 client driver is disabled.", 3: " The SMBv1 client driver is set to start on demand.",
                   2: " The SMBv1 client driver starts automatically."}.get(cv, "") if client.found else ""
    if sv == 1:
        return CheckResult(name, FAIL, Severity.HIGH, f"The SMBv1 server is enabled (SMB1 = 1).{client_text}",
                           "SMBv1 is an old file-sharing protocol with known weaknesses. If no old device needs it, turn off \"SMB 1.0/CIFS File "
                           "Sharing Support\" in Windows Features. CyberGuard does not change it.")
    if sv == 0:
        return CheckResult(name, PASS, Severity.INFO, f"The SMBv1 server is disabled (SMB1 = 0).{client_text}")
    q = s.smb1_query
    if not server.found and q is not None:  # no registry setting: use what Windows itself reports
        enabled = q.data.get("EnableSMB1Protocol") if q.state == CMD_OK and q.data else None
        if enabled is False:
            return CheckResult(name, PASS, Severity.INFO, f"Windows reports the SMBv1 server as disabled (EnableSMB1Protocol = False).{client_text}")
        if enabled is True:
            return CheckResult(name, FAIL, Severity.HIGH, f"Windows reports the SMBv1 server as enabled (EnableSMB1Protocol = True).{client_text}",
                               "SMBv1 is an old file-sharing protocol with known weaknesses. If no old device needs it, turn off \"SMB 1.0/CIFS File "
                               "Sharing Support\" in Windows Features. CyberGuard does not change it.")
        if q.state == CMD_DENIED:
            return CheckResult(name, PERMISSION, Severity.INFO, "Windows did not allow the SMBv1 setting to be read without administrator rights.",
                               confidence=Confidence.LOW)
    if server.state == DENIED:
        return CheckResult(name, PERMISSION, Severity.INFO, "Windows did not allow the SMBv1 setting to be read without administrator rights.",
                           confidence=Confidence.LOW)
    if server.state == MISSING:
        return CheckResult(name, UNAVAILABLE, Severity.INFO, "No explicit SMBv1 server setting is stored in the registry, so this check cannot confirm "
                           f"the state.{client_text}", confidence=Confidence.LOW)
    if server.found:
        return _odd(name, "the SMBv1 server setting", server.value)
    return CheckResult(name, UNAVAILABLE, Severity.INFO, "The SMBv1 setting could not be read.", confidence=Confidence.LOW)


# -- startup entries ----------------------------------------------------------------------------------------------------
_ENCODED_PS = re.compile(r"(?i)\bpowershell(?:\.exe)?\b.*\s-(?:e|enc|ec|encodedcommand)\b")
_URL = re.compile(r"(?i)\bhttps?://")
_SCRIPT_HOST = re.compile(r"(?i)\b(?:mshta|wscript|cscript|regsvr32|rundll32|bitsadmin|certutil)(?:\.exe)?\b")
_TEMP_FOLDER = re.compile(r"(?i)[\\/](?:temp|tmp)[\\/]|[\\/]users[\\/]public[\\/]|[\\/]downloads[\\/]")


def _flag(entry: StartupEntry) -> tuple[Severity, list[str]]:
    cmd, notes, sev = entry.command, [], Severity.INFO
    if "RunOnce" in entry.location:
        notes.append("RunOnce entries run one time and then disappear")
    if _ENCODED_PS.search(cmd):
        notes.append("PowerShell is started with an encoded command, which hides what it runs")
        sev = max(sev, Severity.MEDIUM, key=lambda x: x.rank)
    if _SCRIPT_HOST.search(cmd) and _URL.search(cmd):
        notes.append("a script host or system tool is pointed at an internet address")
        sev = max(sev, Severity.MEDIUM, key=lambda x: x.rank)
    elif _SCRIPT_HOST.search(cmd) and not entry.location.startswith("Startup folder"):
        notes.append("starts through a script host or system tool")
        sev = max(sev, Severity.LOW, key=lambda x: x.rank)
    if _TEMP_FOLDER.search(cmd) and not entry.location.startswith("Startup folder"):
        notes.append("runs from a temporary, Downloads or Public folder")
        sev = max(sev, Severity.LOW, key=lambda x: x.rank)
    return sev, notes


_STARTUP_LIMIT = ("Looks at the startup command text only. It does not open or scan the program, so it cannot say whether the program is safe. "
                  "Many legitimate programs start with Windows.")


def _evaluate_startup(reading: StartupReading, baseline: set[tuple[str, str, str]] | None, ev: ConfigEvaluation) -> None:
    ev.baseline_known = baseline is not None
    new_count = 0
    for e in reading.entries:
        sev, notes = _flag(e)
        is_new = baseline is not None and (e.location, e.name, e.command) not in baseline
        new_count += is_new
        if is_new:
            notes.append("new since the previous check")
        flagged = sev.rank >= Severity.LOW.rank
        ev.startup.append(StartupRow(e.location, e.name, e.command, "; ".join(notes), sev, is_new))
        if flagged and len([f for f in ev.findings if f.title.startswith("Potential unusual startup entry")]) < 20:
            ev.findings.append(FindingDraft(
                MODULE, f"Potential unusual startup entry: {e.name}", f"A startup entry matched a heuristic rule: {'; '.join(notes)}.", sev,
                f"{e.location}: {e.name} -> {e.command}",
                "Check that you recognise this entry. Open Task Manager > Startup apps, or Settings > Apps > Startup, to review it. "
                "CyberGuard does not remove or change startup entries.", Confidence.LOW, _STARTUP_LIMIT))
    if new_count:
        ev.findings.append(FindingDraft(
            MODULE, f"{new_count} startup entr{'y is' if new_count == 1 else 'ies are'} new since the previous check",
            "Startup entries that were not present in the previous Security Configuration check.", Severity.INFO,
            "New: " + "; ".join(f"{r.name} ({r.location})" for r in ev.startup if r.is_new)[:400],
            "If you installed or updated programs recently this is expected. Otherwise check that you recognise each new entry.",
            Confidence.MEDIUM, "Compares with the previous stored check only; the first check has nothing to compare with."))
    if reading.unreadable:
        ev.notes.append("Some startup locations could not be read: " + "; ".join(reading.unreadable) + ".")
        ev.partial = True
    if reading.truncated:
        ev.notes.append("There are more startup entries than are shown; the list was cut off.")


# -- entry point --------------------------------------------------------------------------------------------------------
def evaluate(sample: ConfigSample, baseline_startup: set[tuple[str, str, str]] | None = None) -> ConfigEvaluation:
    """`baseline_startup` holds (location, name, command) of the previous stored check, or None when there is none."""
    ev = ConfigEvaluation()
    ev.checks.extend(_firewall(label, sample.firewall[label]) for label in ("Domain", "Private", "Public"))
    ev.checks.append(_defender(sample.defender))
    ev.checks.extend(_uac(sample))
    ev.checks.append(_sac(sample.sac))
    ev.checks.extend(_rdp(sample))
    ev.checks.append(_autologon(sample.autologon))
    ev.checks.append(_guest(sample.guest))
    ev.checks.append(_smb1(sample))
    for c in ev.checks:
        if c.result in (FAIL, WARNING):
            ev.findings.append(FindingDraft(MODULE, _finding_title(c), c.evidence, c.severity, c.evidence, c.recommendation, c.confidence,
                                            CHECK_LIMITATIONS.get(c.name, "")))
        elif c.result in (UNAVAILABLE, PERMISSION):
            ev.partial = True
    _evaluate_startup(sample.startup, baseline_startup, ev)
    ev.findings.sort(key=lambda f: -f.severity.rank)  # stable: equal severities keep their order
    return ev


def _finding_title(c: CheckResult) -> str:
    if c.name.startswith("Windows Firewall"):
        return f"{c.name.replace(': ', ' is off for the ', 1)}" if c.result == FAIL else c.name
    return {
        "Microsoft Defender real-time protection": "Microsoft Defender real-time protection is reported as off",
        "User Account Control (UAC)": "User Account Control (UAC) is off",
        "UAC prompt for administrators": "UAC does not prompt administrators securely",
        "Smart App Control": "Smart App Control is off",
        "Remote Desktop": "Remote Desktop connections are allowed",
        "RDP Network Level Authentication": "Remote Desktop does not require Network Level Authentication",
        "Automatic sign-in": "Automatic sign-in is switched on",
        "Guest account": "The Guest account is enabled",
        "SMBv1": "SMBv1 is enabled",
    }.get(c.name, c.name)
