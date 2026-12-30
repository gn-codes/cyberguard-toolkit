# Architecture

```
PySide6 UI  ->  services  ->  collectors / analyzers (later phases)  ->  repository  ->  SQLite
```

| Layer | Folder | Responsibility |
|---|---|---|
| UI | `cyberguard/ui` | Windows, pages, widgets. No SQL and no system calls. |
| Services | `cyberguard/services` | Use-cases (activity log, settings). Sanitize text before storing. |
| Core | `cyberguard/core` | Paths, platform guard, redaction, logging, time, models, errors. |
| Repository | `cyberguard/repository` | The only place that talks to SQLite. Versioned SQL migrations. |
| Collectors | `cyberguard/collectors` | Read-only data gathering (psutil, registry reads, `net accounts`). |

## Startup order (`bootstrap.build_context`)

platform check -> data folder -> logging -> database create/upgrade -> services. A failure at any step becomes a friendly message, never a raw traceback.

## Platform guard

Non-Windows systems are refused unless `CYBERGUARD_TEST_MODE=1`, which exists only for automated tests. Windows builds older than 22000 (Windows 10) show a warning banner.

## Database handling

Short-lived connection per operation, `PRAGMA user_version` migrations, a backup (sqlite3 backup API) before upgrading a database that has data,
refusal of a database from a newer version, and a corrupt or foreign file is never modified.

## Safety invariants (enforced by `tests/test_safety_invariants.py`)

No `shell=True`, `os.system`, registry writes, process termination, `reg add/delete`, `netsh set/add/delete`, state-changing PowerShell cmdlets,
HTTP/network client libraries, password-style input widgets, or reading of the Winlogon DefaultPassword value.

## Background jobs (`core/jobs.py`)

Slow work runs in a `QThread` through `JobRunner`: one job per key (for example `health`), a `CancelToken` that wakes sleeping code immediately,
and callbacks that always run on the window thread. The window's `closeEvent` and `aboutToQuit` cancel running jobs and wait for them.
A job that fails reports only the exception class name to the window and the activity log.

## Collector status model (`core/status.py`)

Every collector section returns a `CollectorResult` with status `ok`, `partial`, `unavailable` or `permission_required`, optional data, a message and limitations.
Analyzers only judge sections that have data; unreadable sections are shown as such and are never replaced by assumed values.

## Security Audit

`ui/pages/audit_page.py` -> `services/audit_service.py` -> `collectors/password_policy_collector.py` (+ `NetAccountsRunner` in
`collectors/windows_commands.py`, the only place a command is started) -> `analyzers/password_policy.py` (fixed rules) ->
`repository/audit_repo.py`. A policy is `PolicyValues`: numbers and Yes/No only, `None` = not known. The page has no free-text
input at all. The audit of this computer is a cancellable job (key `audit`); an entered policy is assessed immediately and stored
the same way. See [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

## Reports & History

`ui/pages/reports_page.py` -> `services/report_service.py` -> `repository/report_repo.py` (reads `assessments`, `findings`, `activity_logs`;
writes only a finding's status and labelled demo rows) and `reports/` (`csv_export.py`, `pdf_export.py` with ReportLab, `safe_output.py` for
CSV/PDF escaping, file names and the atomic file write, `demo_data.py`). `repository/scope.py` defines "current findings" once; the Dashboard
and the risk summary both use it. Exports are synchronous because their size is bounded. Nothing in `reports/` imports `subprocess` or `socket`
(checked by the safety tests). See [REPORTS.md](REPORTS.md).

## Log Analyzer

`collectors/log_reader.py` (validates and reads the one chosen file, read-only) -> `analyzers/log_parser.py` (entries) -> `analyzers/log_rules.py` (fixed rules) -> `analyzers/log_analysis.py` (streaming aggregation, findings, stored selection) -> `services/log_service.py` -> `repository/log_repo.py` (uses `log_imports`, `log_entries`, `findings`; no schema change) -> `ui/pages/log_page.py` (file dialog, tabs Findings / Entries / Timeline / Previous imports). Details: [LOGS.md](LOGS.md). Job key `logs`.

## Security Configuration

`collectors/registry_reader.py` (read-only `RegistryReader`) and `collectors/windows_commands.py` (fixed `Get-` queries, no shell) -> `collectors/security_config_collector.py` -> `analyzers/security_config.py` (fixed rules) -> `services/config_service.py` -> `repository/config_repo.py` (uses `audit_results` and `findings`; no schema change) -> `ui/pages/config_page.py`. Details: [SECURITY_CONFIG.md](SECURITY_CONFIG.md). Job key `config`.

## System Health

`collectors/system_collector.py` (psutil, replaceable in tests) -> `analyzers/health.py` (thresholds, findings) ->
`services/health_service.py` (run, store, log) -> `repository/health_repo.py` (single transaction) -> `ui/pages/health_page.py`. See `docs/HEALTH.md`.

## Network Security

`collectors/network_collector.py` (adapters, connection table) -> `analyzers/network.py` (offline rules) -> `services/network_service.py` -> `repository/network_repo.py` -> `ui/pages/network_page.py` (tabs: Overview, Connections, Port scanner).
`collectors/port_scanner.py` holds the target allow-list, port parsing and the bounded TCP connect check; the limits live in code, not only in the window.
`socket` and `subprocess` may only be imported inside `collectors/` (checked by the safety tests). A user-facing input error travels from a background job to the window as plain text (`InputError`); other failures show only the exception class name.
One job key (`network`) covers both the assessment and the port check, so they never run at the same time.

## Planned for later phases

Network, Security Configuration (registry access behind a `RegistryReader` interface so it can be faked in tests), Log Analyzer, Security Audit and Reporting reuse the same job runner and status model.
