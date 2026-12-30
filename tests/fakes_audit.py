"""A stand-in for the Windows `net accounts` command, so tests never ask the real Windows."""
from cyberguard.collectors.windows_commands import OK, CommandResult

NET_ACCOUNTS_DEFAULT = """Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              0
Length of password history maintained:                None
Lockout threshold:                                    Never
Lockout duration (minutes):                           10
Lockout observation window (minutes):                 10
Computer role:                                        WORKSTATION
The command completed successfully.
"""

NET_ACCOUNTS_STRONG = """Force user logoff how long after time expires?:       Never
Minimum password age (days):                          1
Maximum password age (days):                          Unlimited
Minimum password length:                              15
Length of password history maintained:                24
Lockout threshold:                                    5
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        WORKSTATION
The command completed successfully.
"""

# translated labels (German style): the numbers and the word for "no limit" still sit on the same lines
NET_ACCOUNTS_GERMAN = """Zwangsabmeldung nach Ablauf der Zeit?:                  Nie
Minimales Kennwortalter (Tage):                       0
Maximales Kennwortalter (Tage):                       Unbegrenzt
Minimale Kennwortlaenge:                              12
Kennwortchronik:                                      Keine
Sperrschwelle:                                        Nie
Sperrdauer (Minuten):                                 10
Zeitfenster fuer Sperrungen (Minuten):                10
Computerrolle:                                        WORKSTATION
Der Befehl wurde erfolgreich ausgefuehrt.
"""


class FakeNetRunner:
    def __init__(self, text=NET_ACCOUNTS_DEFAULT, result=None):
        self.result = result or CommandResult(OK, {"text": text})
        self.calls = 0

    def run(self):
        self.calls += 1
        return self.result
