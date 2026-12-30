"""Static scan of the source: the read-only / local-only promises must hold for every module, now and in later phases."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "cyberguard"
FILES = [p for p in SRC.rglob("*.py")]

FORBIDDEN = {
    "shell=True": r"shell\s*=\s*True",
    "os.system": r"\bos\.system\b|\bos\.popen\b",
    "eval/exec": r"(?<![\w.])(eval|exec)\s*\(",
    "registry write": r"\b(SetValueEx|SetValue|CreateKey|CreateKeyEx|DeleteKey|DeleteValue|DeleteKeyEx)\b",
    "process kill/modify": r"\.(terminate|kill|suspend|resume|send_signal|nice|ionice|cpu_affinity|rlimit)\(|taskkill|Stop-Process",
    "reg modify": r"\breg(\.exe)?\s+(add|delete|import)\b",
    "netsh modify": r"netsh[^\n]*\b(set|add|delete)\b",
    "powershell modify": r"\b(Set|Disable|Enable|Remove|New)-(MpPreference|NetFirewall\w*|LocalUser|ItemProperty|Service)\b|Set-ExecutionPolicy",
    "network client libs": r"^\s*(import|from)\s+(requests|urllib|http|httpx|ftplib|smtplib|aiohttp|telnetlib|webbrowser)\b",
    "password echo": r"setEchoMode|EchoMode\.Password",
    "winlogon password value": r"DefaultPassword",
    "registry access beyond read": r"KEY_(WRITE|ALL_ACCESS|SET_VALUE|CREATE_SUB_KEY|CREATE_LINK)|\bRegSetValue|\bRegCreateKey|\bRegDelete",
    "startup / service / task modification": r"schtasks(\.exe)?[^\n]*/(create|delete|change)|\bsc(\.exe)?\s+(config|create|delete|stop)\b|\bnet\s+(stop|user\s+\S+\s+/)",
    "firewall / defender / UAC modification": r"\b(Add|Set|Remove|New)-MpPreference|\bnetsh\s+advfirewall\s+(set|add|delete)|EnableLUA\W+0\b.*Set",
    "raw sockets / packet crafting": r"SOCK_RAW|\bscapy\b|\bnmap\b|\bparamiko\b|\bsendto\s*\(",
    "reading data from a scanned port (no banner grabbing)": r"\.(recv|recvfrom|recv_into|makefile)\s*\(",
    "listening for connections": r"(?<!event)\.(listen|accept)\s*\(",
}


def test_sources_found():
    assert len(FILES) > 20


# The Log Analyzer's rule file contains the TEXT of attack and admin commands, because it looks for them in log lines it reads
# ("schtasks /create", "sc create", "nmap"...). It never runs them: it imports no subprocess or socket module (checked below),
# and only these two categories are excused for this one file.
SIGNATURE_FILE = "analyzers/log_rules.py"
SIGNATURE_EXEMPT = {"startup / service / task modification", "raw sockets / packet crafting"}


def test_no_forbidden_patterns():
    problems = []
    for path in FILES:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(SRC).as_posix()
        for name, pattern in FORBIDDEN.items():
            if rel == SIGNATURE_FILE and name in SIGNATURE_EXEMPT:
                continue
            for m in re.finditer(pattern, text, re.M):
                problems.append(f"{path.relative_to(SRC)}: {name}: {m.group(0)!r}")
    assert not problems, "\n".join(problems)


def test_no_machine_specific_paths():
    for path in FILES:
        text = path.read_text(encoding="utf-8")
        assert "/home/claude" not in text and not re.search(r"C:\\\\?Users", text), path


def test_no_hardcoded_secrets():
    pattern = re.compile(r"(?i)(api[_-]?key|secret|token|passw(or)?d)\s*=\s*['\"][^'\"\s]{6,}['\"]")
    for path in FILES:
        assert not pattern.search(path.read_text(encoding="utf-8")), path


def test_socket_and_subprocess_only_in_collectors():
    for path in FILES:
        rel = path.relative_to(SRC).as_posix()
        text = path.read_text(encoding="utf-8")
        if re.search(r"^\s*(import|from)\s+(socket|subprocess)\b", text, re.M):
            assert rel.startswith("collectors/"), f"{rel} imports socket/subprocess outside collectors/"


def test_port_scanner_hard_limits_are_in_place():
    from cyberguard.collectors import port_scanner

    assert port_scanner.MAX_PORTS == 100 and port_scanner.MAX_CONCURRENCY == 20 and port_scanner.TIMEOUT_SECONDS == 3.0


def test_winreg_only_in_collectors():
    for path in FILES:
        rel = path.relative_to(SRC).as_posix()
        if re.search(r"^\s*(import|from)\s+winreg\b", path.read_text(encoding="utf-8"), re.M):
            assert rel == "collectors/registry_reader.py", f"{rel} imports winreg"


def test_commands_are_started_in_exactly_one_place():
    for path in FILES:
        rel = path.relative_to(SRC).as_posix()
        if re.search(r"\bsubprocess\.(run|Popen|call|check_call|check_output)\b", path.read_text(encoding="utf-8")):
            assert rel == "collectors/windows_commands.py", f"{rel} starts a command"


def test_registry_reader_has_no_write_functions():
    from cyberguard.collectors.registry_reader import RegistryReader, WindowsRegistryReader

    public = {n for n in dir(WindowsRegistryReader) if not n.startswith("_")}
    assert public == {"available", "read_value", "list_values"}
    assert {n for n in dir(RegistryReader) if not n.startswith("_")} == {"read_value", "list_values"}


LOG_FILES = [p for p in FILES if "log_" in p.name and p.parent.name in ("collectors", "analyzers", "services", "repository", "pages")]


def test_log_modules_only_read_the_one_chosen_file():
    """No folder walking or searching (no silent collection of other logs), no writing, copying, moving or deleting of files."""
    assert len(LOG_FILES) >= 6
    problems = []
    forbidden = (r"os\.walk|glob|scandir|listdir|iterdir|rglob|expanduser|environ", r"shutil|\.write\(|\.write_text|\.write_bytes|\.unlink\(|os\.remove|os\.rename|\.rename\(|\.replace\(\s*[A-Za-z_.]*path",
                 r"open\([^)]*['\"](?:w|a|x|r\+|wb|ab)['\"]")
    for path in LOG_FILES:
        text = path.read_text(encoding="utf-8")
        for pattern in forbidden:
            for m in re.finditer(pattern, text):
                problems.append(f"{path.name}: {m.group(0)!r}")
    assert not problems, "\n".join(problems)


def test_log_reader_opens_read_only_binary():
    text = (SRC / "collectors" / "log_reader.py").read_text(encoding="utf-8")
    assert re.findall(r"\.open\(([^)]*)\)", text) == ['"rb"']


def test_the_signature_file_only_matches_text_and_runs_nothing():
    text = (SRC / "analyzers" / "log_rules.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+(subprocess|socket|os|shutil|ctypes|winreg)\b", text, re.M)
    assert not re.search(r"\bsubprocess\b|\bos\.system\b|\bPopen\b", text)


# -- Phase 6: the Security Audit never handles a password -----------------------------------------------------------------
def test_audit_page_has_no_free_text_input_widgets():
    """The audit page is built from number boxes and choices only: no QLineEdit / QTextEdit / QPlainTextEdit can hold a password."""
    text = (SRC / "ui" / "pages" / "audit_page.py").read_text(encoding="utf-8")
    assert not re.search(r"\b(QLineEdit|QTextEdit|QPlainTextEdit|QInputDialog|QFileDialog)\b", text)


def test_account_policy_command_is_one_fixed_read_only_command():
    text = (SRC / "collectors" / "windows_commands.py").read_text(encoding="utf-8")
    assert re.findall(r'args = \[os\.path\.join\(root, "System32", "net\.exe"\), "accounts"\]', text) and text.count("net.exe") == 1
    audit_files = ["collectors/password_policy_collector.py", "analyzers/password_policy.py", "services/audit_service.py",
                   "repository/audit_repo.py", "ui/pages/audit_page.py"]
    for rel in audit_files:
        body = (SRC / rel).read_text(encoding="utf-8")
        assert not re.search(r"subprocess|os\.system|winreg|net\s+user|net\s+accounts\s*/", body), rel


def test_audit_modules_never_ask_for_a_password():
    for rel in ("collectors/password_policy_collector.py", "analyzers/password_policy.py", "services/audit_service.py", "ui/pages/audit_page.py"):
        body = (SRC / rel).read_text(encoding="utf-8")
        assert not re.search(r"getpass|input\(|EchoMode|setEchoMode|QInputDialog", body), rel


# -- Phase 7: reports write one chosen file, never run commands or open sockets, never handle passwords ----------------------
REPORT_FILES = [SRC / "reports" / n for n in ("csv_export.py", "pdf_export.py", "demo_data.py", "safe_output.py")] + [
    SRC / "services" / "report_service.py", SRC / "repository" / "report_repo.py", SRC / "repository" / "scope.py", SRC / "ui" / "pages" / "reports_page.py"]


def test_report_modules_run_no_commands_and_open_no_sockets():
    for path in REPORT_FILES:
        body = path.read_text(encoding="utf-8")
        assert not re.search(r"subprocess|socket|winreg|psutil|os\.system|webbrowser|urllib|requests", body), path.name


def test_only_safe_output_writes_files():
    for path in REPORT_FILES:
        body = path.read_text(encoding="utf-8")
        writes = re.search(r"\.write_bytes|\.write_text|open\([^)]*['\"](?:w|a|x|wb)['\"]|os\.replace|os\.fdopen|mkstemp|shutil", body)
        assert bool(writes) == (path.name == "safe_output.py"), path.name


def test_reports_page_has_no_editable_text_and_no_password_input():
    body = (SRC / "ui" / "pages" / "reports_page.py").read_text(encoding="utf-8")
    assert not re.search(r"QLineEdit|QPlainTextEdit|QInputDialog|EchoMode", body)
    assert body.count("QTextEdit(") == 1 and "setReadOnly(True)" in body


def test_exports_cannot_overwrite_outside_the_chosen_file():
    body = (SRC / "reports" / "safe_output.py").read_text(encoding="utf-8")
    assert "os.replace" in body and "remove" not in body.replace("removed", "") and "rmtree" not in body
