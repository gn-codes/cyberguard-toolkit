# Sample log files (synthetic)

These files are **made up** for trying the Log Analyzer. They contain no real data: every address is from the reserved
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), every name is fictional, and the "secret" in
`sample_app.log` is a dummy value. Choose a file in **Log Analyzer > Choose log file...**.

| File | What it shows |
|---|---|
| `sample_auth.log` | repeated failed sign-ins from one address, then a success; one account created |
| `sample_web_access.log` | normal web requests plus a few injection and scanner-like requests |
| `sample_events.csv` | an Event Viewer style export: failed logons, an audit log cleared, a service installed |
| `sample_app.log` | an application log with an error burst, an encoded PowerShell command and a dummy secret |
