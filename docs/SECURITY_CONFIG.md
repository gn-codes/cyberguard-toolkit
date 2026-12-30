# Security Configuration

Read-only security posture checks plus a list of startup entries. CyberGuard **reads** these settings; it never changes
a setting, never turns a feature on or off, never writes to the registry and never removes a startup entry. Advice is text for
you to apply yourself.

If a value cannot be read reliably, the check shows **Unavailable** (not found, or an error) or **Permission required**
(Windows refused to show it to a normal account). Nothing is assumed good or bad to fill a gap.

## How the data is read

| Source | How | Notes |
|---|---|---|
| Registry values | `winreg`, key opened with `KEY_READ` only (`collectors/registry_reader.py`) | Missing / denied / error are different states. Binary data is never returned. |
| Microsoft Defender, Guest account, SMBv1 (only if the registry has no setting) | One fixed `Get-` PowerShell query each, started without a shell (`collectors/windows_commands.py`) | JSON output, so it does not depend on the Windows language. 25 s timeout. No user input is ever put into a command. |
| Startup folders | File names only (`os.scandir`) | Files are never opened. |

The registry and the commands sit behind interfaces (`RegistryReader`, `CommandRunner`) so the automated tests use fakes.

## Checks and rules

| Check | Source | Result |
|---|---|---|
| Windows Firewall: Domain / Private / Public profile | `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{DomainProfile, StandardProfile, PublicProfile}\EnableFirewall` | 1 = Pass. 0 = **Fail** (Public: High, Private and Domain: Medium). Missing / unexpected = Unavailable. |
| Microsoft Defender real-time protection | `Get-MpComputerStatus` (RealTimeProtectionEnabled, AMServiceEnabled, AntivirusEnabled, IsTamperProtected) | On = Pass. Off = **Warning** (Medium, confidence Medium, because another antivirus can be in charge on purpose). Not reported = Unavailable. |
| User Account Control (UAC) | `...\Policies\System\EnableLUA` | 1 = Pass. 0 = **Fail** (High). |
| UAC prompt for administrators | `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop` | 0 = Fail (Medium: elevates without a prompt). Prompting but not on the secure desktop = Warning (Low). Not applicable when UAC is off. |
| Smart App Control | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy\VerifiedAndReputablePolicyState` | 1 or 2 = Pass. 0 = Warning with severity **Info** (it is one optional layer). Not found = Unavailable. |
| Remote Desktop | `Terminal Server\fDenyTSConnections` | 1 (not allowed) = Pass. 0 (allowed) = Warning (Medium). |
| RDP Network Level Authentication | `Terminal Server\WinStations\RDP-Tcp\UserAuthentication` | Required = Pass. Not required = **Fail** (High). Not applicable when Remote Desktop is not allowed. |
| Automatic sign-in | `Winlogon\AutoAdminLogon` only | "1" = **Fail** (Medium). "0" or no value = Pass ("not configured"). **No other Winlogon value is read**, so no stored password can be seen. |
| Guest account | `Get-LocalUser` filtered by the Guest SID (ends in -501), so it works in any language | Disabled = Pass. Enabled = **Fail** (Medium). |
| SMBv1 | `LanmanServer\Parameters\SMB1` (server) and `Services\mrxsmb10\Start` (client driver, shown as extra evidence). When the registry holds **no** explicit server setting, Windows is asked with one fixed read-only query, `Get-SmbServerConfiguration` (`EnableSMB1Protocol`) | 0 / False = Pass. 1 / True = **Fail** (High). A stored registry value always wins. If neither source gives an answer = Unavailable or Permission required (the Windows default is never assumed). |

Pass and Not applicable create no finding. Fail and Warning create one finding each, with evidence, advice, confidence and
limitations. Unavailable and Permission required make the assessment **Partial**.

There is deliberately **no overall score**: a single number would hide which checks could not be read.

## Startup entries

Read from `HKCU` and `HKLM` `Run` and `RunOnce`, the 32-bit `Run` key, and the current-user and all-users Startup folders.
At most 200 entries are kept; if there are more, the list says it was cut off. A location that cannot be read is named in the
summary (it is not silently skipped).

Simple text rules (the command text only; the program is never opened or scanned):

| Rule | Severity |
|---|---|
| PowerShell started with an encoded command (`-enc`, `-e`, `-EncodedCommand`) | Medium |
| A script host or system tool (mshta, wscript, cscript, regsvr32, rundll32, bitsadmin, certutil) with an internet address | Medium |
| The same tools without an internet address | Low |
| Command runs from a Temp, Downloads or Public folder | Low |
| RunOnce entry | Info note only (it runs once and disappears) |

Folder entries (a `.lnk` file name) are never flagged by these rules. A flagged entry becomes a finding titled
"**Potential** unusual startup entry", confidence Low, because many safe programs start with Windows and the rules cannot
tell safe from unsafe. At most 20 such findings are created per check.

**New since the previous check:** each check is compared with the previous stored check. The first check has nothing to compare
with, so it claims nothing is new. A command that changed counts as new. One Info finding summarises the new entries.

Command lines are passed through the same secret masking as every stored text (for example `--token=...` becomes `[REDACTED]`),
before comparison and storage.

## Storage (no schema change)

Check results and startup entries are rows of `audit_results`; startup rows use the check name "Startup entry" and keep
`location | name | command` in `evidence`. Findings go to `findings`; the assessment is type "Security Configuration".
One transaction per run; cancel or failure stores nothing. Clear assessment history removes all of it.

## What this module cannot tell you

- It is a posture snapshot, not a vulnerability scan and not a guarantee of safety.
- Settings applied by an organization or by another security product can differ from what a registry value suggests.
- It does not read firewall rules, Windows Update state, installed software, event logs or any password.
- Some values are only visible to an administrator. CyberGuard does not ask for administrator rights; it says "Permission required".

## Known limits

* **Cancel and closing the window take effect between steps.** If Windows is in the middle of answering a PowerShell query (Defender, Guest account,
  SMBv1), Cancel or closing waits for that answer first: about 3 to 4 seconds was measured on Windows 11. A very slow Windows can take longer
  (each query has a 25-second limit). Nothing is saved when a check is cancelled.
