"""Stand-ins for the registry and for Windows queries, so no real Windows setting is ever read in tests."""
from cyberguard.collectors import security_config_collector as c
from cyberguard.collectors.registry_reader import DENIED, ERROR, FOUND, HKCU, HKLM, MISSING, RegList, RegRead
from cyberguard.collectors.windows_commands import OK, CommandResult

DENY, FAIL_READ = "<denied>", "<error>"


class FakeRegistry:
    """values: (hive, path, name) -> value, or DENY / FAIL_READ. Anything not listed is MISSING. lists: (hive, path) -> items, DENY, FAIL_READ."""

    def __init__(self, values=None, lists=None):
        self.values = dict(values or {})
        self.lists = dict(lists or {})
        self.reads = []

    def read_value(self, hive, path, name):
        self.reads.append((hive, path, name))
        v = self.values.get((hive, path, name), None)
        if (hive, path, name) not in self.values:
            return RegRead(MISSING)
        if v == DENY:
            return RegRead(DENIED)
        if v == FAIL_READ:
            return RegRead(ERROR)
        return RegRead(FOUND, v)

    def list_values(self, hive, path):
        self.reads.append((hive, path, "*"))
        if (hive, path) not in self.lists:
            return RegList(MISSING)
        v = self.lists[(hive, path)]
        if v == DENY:
            return RegList(DENIED)
        if v == FAIL_READ:
            return RegList(ERROR)
        return RegList(FOUND, tuple(v))


class FakeCommands:
    def __init__(self, defender=None, guest=None, smb1=None):
        self.smb1 = smb1 or CommandResult("unavailable", None, "not asked in this test")
        self.defender = defender or CommandResult(OK, {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
                                                       "IsTamperProtected": True})
        self.guest = guest or CommandResult(OK, {"Enabled": False})
        self.calls = []

    def run(self, key):
        self.calls.append(key)
        return {"defender": self.defender, "guest": self.guest, "smb1": self.smb1}[key]


def reg_key(*parts):
    return parts


def good_values():
    fw = c._FIREWALL_ROOT
    vals = {(HKLM, f"{fw}\\{p}", "EnableFirewall"): 1 for p in ("DomainProfile", "StandardProfile", "PublicProfile")}
    vals.update({
        (HKLM, c._POLICIES_SYSTEM, "EnableLUA"): 1, (HKLM, c._POLICIES_SYSTEM, "ConsentPromptBehaviorAdmin"): 5,
        (HKLM, c._POLICIES_SYSTEM, "PromptOnSecureDesktop"): 1, (HKLM, c._SAC, "VerifiedAndReputablePolicyState"): 1,
        (HKLM, c._TERMINAL_SERVER, "fDenyTSConnections"): 1, (HKLM, c._TERMINAL_SERVER + r"\WinStations\RDP-Tcp", "UserAuthentication"): 1,
        (HKLM, c._WINLOGON, "AutoAdminLogon"): "0", (HKLM, c._SMB_SERVER, "SMB1"): 0, (HKLM, c._SMB1_CLIENT_DRIVER, "Start"): 4,
    })
    return vals


def no_scan(_path):
    return "missing", []


def make_collector(values=None, lists=None, commands=None, folders=None, scanner=None):
    reg = FakeRegistry(values if values is not None else good_values(), lists)
    cmd = commands or FakeCommands()
    coll = c.SecurityConfigCollector(reg, cmd, folders=folders or (lambda: {c.FOLDER_USER: "U", c.FOLDER_ALL: "A"}),
                                     folder_scanner=scanner or no_scan)
    return coll, reg, cmd


RUN_USER = (HKCU, c.RUN_KEYS[0][2])
RUN_ALL = (HKLM, c.RUN_KEYS[2][2])
