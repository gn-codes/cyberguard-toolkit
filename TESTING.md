# Testing

CyberGuard is tested in two ways: an automated test suite that runs anywhere, and a manual checklist for the Windows-specific behaviour that
only a real Windows 11 PC can show.

## Automated tests

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest
```

The suite has **687 tests**. It covers the analyzers and rules, the parsers, the database and migrations, the services, the report exports and the
user interface (using Qt's offscreen mode). Windows commands and registry reads are replaced by fakes, so the suite also runs on Linux with
`CYBERGUARD_TEST_MODE=1`; that mode exists only for the tests.

Some tests are safety checks rather than feature checks. They verify, for example, that:

* commands and sockets are used only in `collectors/`, with fixed argument lists and no shell;
* no source file contains a machine-specific path;
* CSV cells that could run as a spreadsheet formula are made safe;
* secret-like text is masked before it is stored or shown;
* no page needs sideways scrolling at the smallest window size.

Automated tests cannot show how Windows itself behaves. That is what the manual checklist is for.

## Manual verification on Windows 11

The application was run on Windows 11 (build 26300, 64-bit, standard user account, Python 3.11) with the checklist below. Each module's results
were compared with the Windows tools they mirror: Task Manager, `ipconfig`, `netstat -ano`, Windows Security, `Get-LocalUser` and `net accounts`.

| # | Check | Expected |
|---|---|---|
| 1 | `--version`, then `--check` | Version printed; `Result: OK` |
| 2 | Dashboard on a new install | All counts 0; all eight modules listed as available |
| 3 | System Health > Run assessment | Completes; values match Task Manager |
| 4 | Network Security > Run assessment | Adapters and connections match `ipconfig` and `netstat -ano`; findings marked potential |
| 5 | Port check on `127.0.0.1`, ports `135,445,9` | One target only; open and closed ports correct; a public address is refused |
| 6 | Security Configuration > run | Firewall, Defender, UAC and similar match Windows Security; unreadable values show Unavailable or Permission required |
| 7 | Log Analyzer with each file in `samples\` | Documented findings; secret-like text masked; unsupported file types refused |
| 8 | Security Audit > this computer's password policy | Numbers equal `net accounts`; no password field anywhere |
| 9 | Security Audit > describe a policy | Result computed from the numbers entered; unknown values shown as Unavailable |
| 10 | Reports & History | Risk summary equals the Dashboard; finding detail shows evidence, recommendation, confidence and limitations |
| 11 | PDF report and the three CSV exports | Files open in a PDF viewer and in Excel; a file that is open elsewhere gives a clear message; a name such as `=1+1.log` is made safe |
| 12 | Demo data add and remove | Demo records are labelled and never counted on the Dashboard |
| 13 | Cancel a running check; close the app during a run | Cancels quickly; the app closes cleanly |
| 14 | Close and reopen the app | Assessments and finding statuses are still there |
| 15 | Settings / About: Open data folder, Copy diagnostics, Limitations | Folder opens; diagnostics contain no password, key or token |
| 16 | `net accounts` before and after all checks | Identical output (nothing was changed) |
| 17 | Window resized to about 900 px wide | No overlapping or cut-off text on any page |
| 18 | Terminal where the app ran | No traceback |

## Not covered

* Other Windows editions or display languages.
* Domain-managed or organization-managed policies.
* Running as an administrator account (CyberGuard never asks for administrator rights).
* Windows 10 and other operating systems; they are not supported.

## Safety review

Before release, the project (source, samples, docs, README and tests) was searched for passwords, tokens, keys, private-key headers, user names,
machine paths and non-documentation IP addresses. The only match is a fake `-----BEGIN RSA PRIVATE KEY-----` string used as a masking test.
The release contains no database, `.env` file, cache or log file apart from the synthetic logs in `samples/`.
