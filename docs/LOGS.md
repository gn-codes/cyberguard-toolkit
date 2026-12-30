# Log Analyzer

Analyses **one log file that you choose**. CyberGuard never looks for logs by itself (no folder scanning, no Windows Event Log access),
never copies, changes or keeps the file, and sends nothing anywhere.

## Import checks (before anything is parsed)

| Check | Rule |
|---|---|
| Type | `.log`, `.txt` or `.csv` only (any letter case). Anything else is refused. |
| File | Must be a regular file (not a folder or device) and not empty. |
| Size | At most **20 MB**. Checked on the file size and again on the bytes actually read (a file that grows is still refused). |
| Encoding | UTF-8, UTF-8 with BOM, UTF-16 and UTF-32 (with BOM), UTF-16 without BOM (recognised from the byte pattern), otherwise read as Windows-1252 with a note. |
| Binary | A file with NUL bytes (outside UTF-16/32) or more than 2 % control characters is refused as "does not look like a text log". |
| Access | The file is opened read-only (`rb`). A file locked by another program gives a friendly message. |

Refusals store nothing; they are written to the activity log as `log_import_refused` with the file name and the reason.

## Parsing (best effort, nothing invented)

* Times: `2026-03-10T09:00:05+08:00`, `2026-03-10 09:00:05,336`, `2026/03/10 09:00:05`, and Apache/nginx `[10/Mar/2026:10:00:03 +0800]`.
  A time with an offset or `Z` is converted to UTC and shown ending in `Z`. A time without a time zone is shown **as written** because the log's
  time zone is unknown. A line without a readable time (for example classic syslog, which has no year) keeps no time; its time is never guessed.
* Level: ERROR, WARN, INFO, DEBUG, CRITICAL/FATAL and similar words; for web access logs the HTTP status (5xx Error, 4xx Warning).
* Source (`sshd[811]:`, `[db]`), event code (`Event ID: 4625`).
* CSV: columns are recognised by name (time/date, level/severity, source/provider, event id/id). Without at least two recognised columns each row is read
  as text, with a note. A damaged CSV is read as plain text from the damaged line on, and the import is marked **Partial**.
* Lines longer than 4000 characters are cut before analysis (noted).

## Rules

Every rule is a visible text or event-code match. Findings are titled "**Potential** ...", with evidence (line numbers), advice, confidence and limitations.

| Rule | Matches | Severity (confidence) |
|---|---|---|
| Failed sign-in | "Failed password", "login failed", "invalid user", event 4625 ... | Info, counted only; see the patterns below |
| Repeated failed sign-ins | 5 or more failures from one address or user **within 10 minutes** (or 5 in the whole file when times are not readable) | Medium; 20 or more High (confidence Medium, or Low without times) |
| Success after repeated failures | A success line from the same source after its 5th failure | Medium (Low) |
| Audit/event log cleared | Event 1102 or 104, "audit log was cleared" | High (Medium) |
| Account created / added to a privileged group / audit policy changed / service installed | Events 4720 / 4728, 4732, 4756 / 4719 / 7045 and matching wording | Low / Medium / Medium / Low (Low) |
| Credential-dumping command | mimikatz, sekurlsa, lsadump, procdump of lsass, comsvcs minidump, `reg save hklm\sam` | High (Medium) |
| Encoded PowerShell, download tool, account/task command | `powershell -enc ...`; `certutil -urlcache`, `bitsadmin /transfer`, `DownloadString`, `iwr http...`; `net user ... /add`, `schtasks /create`, `sc create` | Medium (Low) |
| Web request patterns | SQL injection text, path traversal, script injection, scanner names (sqlmap, nikto ...) | Medium / Medium / Low / Low (Low; scanner Medium) |
| Secret in log | `password=`, `token=`, a bearer token, credentials in a URL | Medium (Medium). The value is masked and never stored |
| Error burst | 50 or more Error/Critical lines in one minute | Low (Low) |

At most 5 sources are listed for repeated failures; the rest are counted in one extra finding. A match is a **lead, not proof**: the log alone cannot
say who did something or whether it was allowed.

## What is stored (retention)

Nothing of the file is kept except what is listed here, in CyberGuard's local database:

* the file **name** (not the folder), its size, the import time, and how many lines were read;
* up to **5000 selected entries**: the first 2000 ordinary lines, up to 1000 error/critical lines and up to 2000 flagged lines, each as a **sanitized excerpt of
  at most 300 characters** (secrets, tokens and credentials masked) with its line number, time, level, source and event code;
* the summary and the findings (evidence lines are sanitized too).

Larger files are therefore stored as a selection, and the summary says "N lines read, M kept for review". The file itself is never copied.
**Clear assessment history** (Settings / About) removes everything above; the activity log (file name, counts, outcome) is kept.

## Limits and honest notes

* Rules only see what the file contains. A filtered or rotated log can hide activity.
* Times from different files or time zones are not reconciled; the timeline uses the times as written (Z = UTC).
* Excerpts are cut to 300 characters, so a match that only occurs later in a long line is not visible in the stored text.
* Real logs can contain personal data (names, addresses, IPs). They stay on this computer, but sample/test material should be synthetic;
  use **Clear assessment history** when you are done with a real file.
* A 20 MB file (about 235 000 lines) takes a few seconds; the work runs in the background and can be cancelled.
