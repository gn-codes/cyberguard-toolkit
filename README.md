# CyberGuard

A local-first, **defensive** cybersecurity and IT assessment toolkit for **Windows 11**, built with Python 3.11, PySide6 and SQLite.

> **Version 0.8.4.** All six modules and all eight screens are implemented and were checked on Windows 11. See [TESTING.md](TESTING.md) for what is covered.

## Scope

Six modules: Network Security & Diagnostics, System Health, Security Configuration, Log Analyzer,
Security Audit & Password Policy Analyzer, and Reporting & Assessment Management.

| Screen | Status in this build |
|---|---|
| Dashboard | Working (system health summary, latest assessment, findings, recent activity, module status) |
| System Health | Working (CPU, memory, storage, busiest processes, findings, history) - see [docs/HEALTH.md](docs/HEALTH.md) |
| Network Security | Working (adapters, connections, offline potential-issue rules, restricted single-target port check) - see [docs/NETWORK.md](docs/NETWORK.md) |
| Security Configuration | Working (read-only Windows security settings and startup entries; Unavailable / Permission required instead of guesses) - see [docs/SECURITY_CONFIG.md](docs/SECURITY_CONFIG.md) |
| Log Analyzer | Working (one log file you choose, up to 20 MB: parsing, filters, suspicious-pattern rules, timeline) - see [docs/LOGS.md](docs/LOGS.md); synthetic sample logs are in [samples/](samples/) |
| Security Audit | Working (password rules of this computer read with the read-only `net accounts`, or a policy you describe as numbers and Yes/No; never a password) - see [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) |
| Reports & History | Working (risk summary, findings repository with status notes, assessment history, activity log, PDF and CSV export, labelled demo data) - see [docs/REPORTS.md](docs/REPORTS.md) |
| Settings / About | Working (data locations, versions, safety notice, **Clear assessment history**) |

## Safety principles

- Windows 11 is the only supported operating system.
- Read-only: CyberGuard never changes Windows settings, the registry, startup entries or processes, and never applies fixes automatically.
- Local-only: no telemetry, no cloud, no online lookups. Data stays on this PC.
- It never asks for, reads or stores an actual password.
- When a check cannot get reliable information (for example it needs administrator rights), it will say so instead of guessing.
- Use it only on computers and networks you own or have explicit permission to assess.

## Requirements

- Windows 11, 64-bit
- Python 3.11 (64-bit) from python.org, with the `py` launcher
- About 90 MB of downloads for the dependencies (PySide6-Essentials is the largest)

## Setup (PowerShell, in the project folder)

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m cyberguard --check
.venv\Scripts\python.exe -m cyberguard
```

No activation is needed, so PowerShell's execution policy is not involved. Do not disable any Windows security feature to run CyberGuard.

`--check` prints the environment and creates the local database, then reports `Result: OK` or `FAILED`. `--version` prints the version.

## How to use

1. Start the app (`.venv\Scripts\python.exe -m cyberguard`). The **Dashboard** shows the latest results; a new install is empty.
2. Run the checks you want, each from its own page with one button: **System Health** (Run assessment), **Network Security** (Run network assessment; the port check is optional), **Security Configuration** (Run security configuration check), **Log Analyzer** (Choose log file..., then Analyze; try the files in `samples\`), **Security Audit** (check this computer's password policy, or describe a policy with numbers and Yes/No).
3. Open a finding to read its evidence, recommendation, confidence and limitations. Findings are leads to review, not proof of a problem.
4. Go to **Reports & History** for the risk summary, all findings, the assessment history and the activity log. The **Export** buttons are right under the summary: PDF report, or CSV of findings, assessments or the activity log. Review a file before sharing it.
5. Marking a finding Acknowledged or Resolved is only your own note; the next check decides again.
6. **Clear assessment history** (Settings / About, or the button at the bottom of Reports) deletes saved assessments after you confirm. It cannot be undone; the activity log is kept and records that it happened.
7. The **Demo data** buttons on the Reports page add or remove clearly marked invented records so you can try the exports. They are never counted on the Dashboard.

## Where data is stored

`%LOCALAPPDATA%\CyberGuard\` contains `cyberguard.db`, `logs\` and `backups\`. Nothing is written inside the project folder.
Deleting that folder resets the application. Settings / About also has "Clear assessment history...", which (after confirmation) deletes saved assessments and their findings but keeps the activity log and settings. Settings / About has an "Open data folder" button.

## Limitations

- Windows 11 (64-bit) is the only supported operating system.
- Results are point-in-time and advisory, not a guarantee of security. Findings from fixed rules are labelled *potential* or *suspicious* and carry their evidence, a confidence and their limitations; they are leads to check, not proof of compromise.
- System Health readings are momentary (CPU is a ~3 second average) and the thresholds are simple rules of thumb.
- Network findings are offline (no internet lookups). The port check is limited to ONE loopback/private target, 100 ports, TCP connect only; use it only on computers and networks you own or may test.
- Standard accounts cannot read some protected Windows processes and settings; these show as n/a, *Unavailable* or *Permission required*. CyberGuard does not ask for administrator rights and never guesses a result.
- The Log Analyzer reads only the one file you choose (`.log`, `.txt`, `.csv`, up to 20 MB) and keeps a summary plus up to 5000 short, masked excerpts, never the file itself.
- The Security Audit reads `net accounts` (or a policy you describe as numbers); it cannot see multi-factor or breached-password screening on this computer and says so. Its baseline is informed by NIST SP 800-63B-4 and is a guide, not a compliance test.
- Cancelling or closing the app while a PowerShell-based query runs can take a few seconds (the current query is allowed to finish).
- Windows-specific behaviour was checked on Windows 11 (see TESTING.md). The Linux test mode exists only for automated tests.

## Troubleshooting

| Problem | What to do |
|---|---|
| `py` is not recognized | Reinstall Python 3.11 from python.org and tick "Install launcher for all users / Add to PATH". |
| `pip install` fails | Check your internet connection, then run the same command again. |
| "could not open its database" | Move or rename `%LOCALAPPDATA%\CyberGuard\cyberguard.db`; CyberGuard creates a new one. The old file is never modified or deleted by the app. |
| Window does not appear | Run `--check` and read its output. |
| A report cannot be saved | The file may be open in another program (close it first) or the folder is protected; choose another name or Documents. |

## Documentation

[ARCHITECTURE](docs/ARCHITECTURE.md) | [DATABASE](docs/DATABASE.md) | [HEALTH](docs/HEALTH.md) | [NETWORK](docs/NETWORK.md) | [SECURITY_CONFIG](docs/SECURITY_CONFIG.md) | [LOGS](docs/LOGS.md) | [SECURITY_AUDIT](docs/SECURITY_AUDIT.md) | [REPORTS](docs/REPORTS.md) | [DEPENDENCIES](docs/DEPENDENCIES.md) | [TESTING](TESTING.md)

## License

No license has been added yet. Third-party packages and their licenses are listed in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
