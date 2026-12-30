"""Every posture check in every state: good, bad, missing, denied, unreadable. Nothing is assumed when a value cannot be read."""
import pytest

from cyberguard.analyzers.security_config import CHECK_LIMITATIONS, FAIL, NOT_APPLICABLE, PASS, PERMISSION, UNAVAILABLE, WARNING, evaluate
from cyberguard.collectors import security_config_collector as c
from cyberguard.collectors.registry_reader import HKLM
from cyberguard.collectors.windows_commands import DENIED as CMD_DENIED, OK, TIMEOUT, UNAVAILABLE as CMD_UNAVAILABLE, CommandResult
from cyberguard.core.jobs import CancelToken
from cyberguard.core.models import Severity
from tests.fakes_config import DENY, FAIL_READ, FakeCommands, good_values, make_collector

FW = c._FIREWALL_ROOT


def run(overrides=None, remove=(), commands=None, baseline=None):
    values = good_values()
    values.update(overrides or {})
    for k in remove:
        values.pop(k, None)
    coll, _reg, _cmd = make_collector(values, commands=commands)
    return evaluate(coll.collect(CancelToken()), baseline)


def check(ev, name):
    return next(x for x in ev.checks if x.name == name)


def test_all_good_gives_all_pass_and_no_findings():
    ev = run()
    assert [x.result for x in ev.checks].count(PASS) == len(ev.checks) - 1  # NLA does not apply while Remote Desktop is off
    assert check(ev, "RDP Network Level Authentication").result == NOT_APPLICABLE
    assert ev.findings == [] and not ev.partial
    assert {x.name for x in ev.checks} == set(CHECK_LIMITATIONS)  # every check has its limitation text


@pytest.mark.parametrize("profile,key,severity", [("Public", "PublicProfile", Severity.HIGH), ("Private", "StandardProfile", Severity.MEDIUM),
                                                  ("Domain", "DomainProfile", Severity.MEDIUM)])
def test_firewall_off_fails_with_profile_severity(profile, key, severity):
    ev = run({(HKLM, f"{FW}\\{key}", "EnableFirewall"): 0})
    r = check(ev, f"Windows Firewall: {profile} profile")
    assert r.result == FAIL and r.severity == severity and "does not change" in r.recommendation
    assert any(f.title == f"Windows Firewall is off for the {profile} profile" for f in ev.findings)


@pytest.mark.parametrize("value,expected", [(DENY, PERMISSION), (FAIL_READ, UNAVAILABLE), (7, UNAVAILABLE), ("abc", UNAVAILABLE)])
def test_firewall_unreadable_or_odd_is_never_assumed(value, expected):
    ev = run({(HKLM, f"{FW}\\PublicProfile", "EnableFirewall"): value})
    r = check(ev, "Windows Firewall: Public profile")
    assert r.result == expected and ev.partial and not ev.findings


def test_firewall_missing_is_unavailable_not_pass():
    ev = run(remove=[(HKLM, f"{FW}\\PublicProfile", "EnableFirewall")])
    assert check(ev, "Windows Firewall: Public profile").result == UNAVAILABLE


def test_defender_states():
    on = run().checks[3]
    assert on.name == "Microsoft Defender real-time protection" and on.result == PASS and "Tamper Protection is on" in on.evidence
    off = run(commands=FakeCommands(defender=CommandResult(OK, {"RealTimeProtectionEnabled": False, "AMServiceEnabled": True,
                                                                "AntivirusEnabled": True, "IsTamperProtected": False})))
    r = check(off, "Microsoft Defender real-time protection")
    assert r.result == WARNING and r.severity == Severity.MEDIUM and "another antivirus" in r.recommendation
    assert "third-party" in CHECK_LIMITATIONS[r.name]
    unknown = run(commands=FakeCommands(defender=CommandResult(OK, {"AMServiceEnabled": True})))
    assert check(unknown, "Microsoft Defender real-time protection").result == UNAVAILABLE


@pytest.mark.parametrize("cmd,expected", [(CommandResult(CMD_DENIED, None, "refused"), PERMISSION), (CommandResult(TIMEOUT, None, "slow"), UNAVAILABLE),
                                          (CommandResult(CMD_UNAVAILABLE, None, "no"), UNAVAILABLE)])
def test_defender_and_guest_command_failures_are_reported(cmd, expected):
    ev = run(commands=FakeCommands(defender=cmd, guest=cmd))
    assert check(ev, "Microsoft Defender real-time protection").result == expected
    assert check(ev, "Guest account").result == expected and ev.partial and not ev.findings


def test_uac():
    off = run({(HKLM, c._POLICIES_SYSTEM, "EnableLUA"): 0})
    assert check(off, "User Account Control (UAC)").result == FAIL and check(off, "User Account Control (UAC)").severity == Severity.HIGH
    assert check(off, "UAC prompt for administrators").result == NOT_APPLICABLE
    silent = run({(HKLM, c._POLICIES_SYSTEM, "ConsentPromptBehaviorAdmin"): 0})
    assert check(silent, "UAC prompt for administrators").result == FAIL
    insecure = run({(HKLM, c._POLICIES_SYSTEM, "PromptOnSecureDesktop"): 0})
    r = check(insecure, "UAC prompt for administrators")
    assert r.result == WARNING and r.severity == Severity.LOW
    missing = run(remove=[(HKLM, c._POLICIES_SYSTEM, "EnableLUA")])
    assert check(missing, "User Account Control (UAC)").result == UNAVAILABLE


@pytest.mark.parametrize("value,result", [(1, PASS), (2, PASS), (0, WARNING), (9, UNAVAILABLE), (DENY, PERMISSION)])
def test_smart_app_control(value, result):
    ev = run({(HKLM, c._SAC, "VerifiedAndReputablePolicyState"): value})
    r = check(ev, "Smart App Control")
    assert r.result == result
    if value == 0:
        assert r.severity == Severity.INFO and "disable" not in r.recommendation.lower()


def test_sac_missing_is_unavailable_and_does_not_claim_not_present():
    ev = run(remove=[(HKLM, c._SAC, "VerifiedAndReputablePolicyState")])
    r = check(ev, "Smart App Control")
    assert r.result == UNAVAILABLE and "not present" not in r.evidence


def test_remote_desktop_and_nla():
    on = run({(HKLM, c._TERMINAL_SERVER, "fDenyTSConnections"): 0})
    assert check(on, "Remote Desktop").result == WARNING and check(on, "Remote Desktop").severity == Severity.MEDIUM
    assert check(on, "RDP Network Level Authentication").result == PASS
    no_nla = run({(HKLM, c._TERMINAL_SERVER, "fDenyTSConnections"): 0, (HKLM, c._TERMINAL_SERVER + r"\WinStations\RDP-Tcp", "UserAuthentication"): 0})
    r = check(no_nla, "RDP Network Level Authentication")
    assert r.result == FAIL and r.severity == Severity.HIGH and "also allowed" in r.evidence
    unknown_rdp = run(remove=[(HKLM, c._TERMINAL_SERVER, "fDenyTSConnections")])
    assert check(unknown_rdp, "Remote Desktop").result == UNAVAILABLE


@pytest.mark.parametrize("value,result", [("1", FAIL), (1, FAIL), ("0", PASS), ("maybe", UNAVAILABLE), (DENY, PERMISSION)])
def test_autologon(value, result):
    r = check(run({(HKLM, c._WINLOGON, "AutoAdminLogon"): value}), "Automatic sign-in")
    assert r.result == result
    assert "password" not in r.evidence.lower().replace("without a password prompt", "")


def test_autologon_not_configured_is_pass_with_honest_wording():
    r = check(run(remove=[(HKLM, c._WINLOGON, "AutoAdminLogon")]), "Automatic sign-in")
    assert r.result == PASS and "not configured" in r.evidence


def test_guest_account():
    assert check(run(), "Guest account").result == PASS
    on = run(commands=FakeCommands(guest=CommandResult(OK, {"Enabled": True})))
    assert check(on, "Guest account").result == FAIL and check(on, "Guest account").severity == Severity.MEDIUM
    none = run(commands=FakeCommands(guest=CommandResult(OK, {})))
    assert check(none, "Guest account").result == UNAVAILABLE


def test_smb1():
    assert check(run(), "SMBv1").result == PASS and "client driver is disabled" in check(run(), "SMBv1").evidence
    on = check(run({(HKLM, c._SMB_SERVER, "SMB1"): 1}), "SMBv1")
    assert on.result == FAIL and on.severity == Severity.HIGH
    unknown = run(remove=[(HKLM, c._SMB_SERVER, "SMB1")])
    r = check(unknown, "SMBv1")
    assert r.result == UNAVAILABLE and "cannot confirm" in r.evidence and unknown.partial
    assert check(run({(HKLM, c._SMB_SERVER, "SMB1"): DENY}), "SMBv1").result == PERMISSION


SMB_KEY = (HKLM, c._SMB_SERVER, "SMB1")


def test_smb1_without_a_registry_setting_uses_what_windows_reports():
    off = run(remove=[SMB_KEY], commands=FakeCommands(smb1=CommandResult(OK, {"EnableSMB1Protocol": False})))
    r = check(off, "SMBv1")
    assert r.result == PASS and "Windows reports" in r.evidence and not off.partial
    on = check(run(remove=[SMB_KEY], commands=FakeCommands(smb1=CommandResult(OK, {"EnableSMB1Protocol": True}))), "SMBv1")
    assert on.result == FAIL and on.severity == Severity.HIGH
    denied = run(remove=[SMB_KEY], commands=FakeCommands(smb1=CommandResult(CMD_DENIED, None, "refused")))
    assert check(denied, "SMBv1").result == PERMISSION
    for bad in (CommandResult(TIMEOUT, None, "slow"), CommandResult(OK, {}), CommandResult(OK, {"EnableSMB1Protocol": None})):
        assert check(run(remove=[SMB_KEY], commands=FakeCommands(smb1=bad)), "SMBv1").result == UNAVAILABLE


def test_registry_setting_wins_and_windows_is_not_asked():
    coll, _reg, cmd = make_collector()
    coll.collect(CancelToken())
    assert "smb1" not in cmd.calls
    ev = run({SMB_KEY: 1}, commands=FakeCommands(smb1=CommandResult(OK, {"EnableSMB1Protocol": False})))
    assert check(ev, "SMBv1").result == FAIL  # a stored value is never overridden by the fallback


def test_findings_only_for_fail_and_warning_and_sorted_by_severity():
    ev = run({(HKLM, f"{FW}\\PublicProfile", "EnableFirewall"): 0, (HKLM, c._SAC, "VerifiedAndReputablePolicyState"): 0,
              (HKLM, c._SMB_SERVER, "SMB1"): 1})
    assert [f.severity for f in ev.findings] == sorted((f.severity for f in ev.findings), key=lambda s: -s.rank)
    assert len(ev.findings) == 3 and all(f.limitations for f in ev.findings)
    assert ev.count(FAIL, WARNING) == 3


def test_no_advice_tells_the_user_to_weaken_security():
    bad = {(HKLM, f"{FW}\\PublicProfile", "EnableFirewall"): 0, (HKLM, c._POLICIES_SYSTEM, "EnableLUA"): 0, (HKLM, c._SAC, "VerifiedAndReputablePolicyState"): 0,
           (HKLM, c._TERMINAL_SERVER, "fDenyTSConnections"): 0, (HKLM, c._WINLOGON, "AutoAdminLogon"): "1", (HKLM, c._SMB_SERVER, "SMB1"): 1}
    ev = run(bad, commands=FakeCommands(defender=CommandResult(OK, {"RealTimeProtectionEnabled": False}), guest=CommandResult(OK, {"Enabled": True})))
    text = " ".join(x.recommendation.lower() for x in ev.checks)
    for forbidden in ("turn off windows defender", "disable defender", "disable the firewall", "turn off the firewall", "turn off uac", "disable uac",
                      "turn off windows update", "disable smart app control", "turn off smart app control"):
        assert forbidden not in text
