# Reporting & Assessment Management

The **Reports & History** screen gathers what the other modules stored: a risk summary, a findings repository, the assessment history, the
activity log, and PDF / CSV export. It reads CyberGuard's own database only. It never reads Windows, runs no command and opens no network
connection.

## "Current" findings

The Dashboard and the risk summary count the same set: the **latest finished assessment of each kind** (System Health, Network Assessment,
Port Scan, Security Configuration, Log Analysis, Security Audit of this computer). Excluded from "current":
* what-if audits of an **entered policy**, which describe an imagined policy and not this computer;
* **demo data**;
* findings you marked **Resolved** (they stay stored and visible).

The Findings tab can instead show **All stored findings** (older runs are labelled "older run").

## Status of a finding

Open, Acknowledged or Resolved. It is **your own note**. Marking a finding Resolved does not change anything in Windows, and the next
assessment decides afresh whether the problem is still there. Each change is written to the activity log.

## Exports

| Export | Content | Limit |
|---|---|---|
| PDF report | Risk summary, findings (with evidence, recommendation, confidence, limitations), assessments, recent activity | 300 findings, 25 assessments, 50 activity entries |
| Findings CSV | The findings matching the filters on the Findings tab | 5000 rows |
| Assessments CSV | Assessment history | 5000 rows |
| Activity log CSV | Sanitized activity log | 5000 rows |

Safety rules:
* **CSV formula injection:** every cell goes through one function. A cell that starts (ignoring spaces) with `=`, `+`, `-` or `@` gets a leading
  apostrophe, so a spreadsheet shows it as text. Cells are quoted by Python's `csv` module (commas, quotes, line breaks). Files are UTF-8 with a
  byte-order mark so Excel reads accented characters, and CRLF line ends.
* **Secrets:** text is passed through the same masking used when data is stored (`password=...`, tokens, keys).
* **PDF text** is escaped (so `<b>` or `&` in a finding cannot be read as markup), limited to characters the built-in fonts can draw, and bounded.
* **Files:** written to a temporary file in the chosen folder and moved into place, so a failure never leaves half a report or destroys the old
  file. The required extension is added, never silently replaced. 25 MB maximum. Friendly messages for a missing folder, a folder name, a
  file open in another program, or a protected folder.
* **Activity log:** records the export type, the file *name* and the number of items. Not the folder, not the content.
* A report can contain file names and short log excerpts from logs you analysed. The window says so; review it before sharing.

## Demo data

"Add demo data" stores five invented assessments (prefixed `[DEMO]`, documentation IP addresses only) flagged `is_demo = 1`. They are never
counted on the Dashboard or in the current risk summary, are labelled wherever they appear, and "Remove demo data" deletes only those rows.
They exist only if you add them; the release contains no database.

## Clear assessment history

The button on this page opens the same confirmation as Settings / About. It removes assessments (including demo data), findings and
measurements; the activity log and settings are kept.

## Not in this phase

No scheduled or automatic reports, no e-mailing, no upload, no cloud, no HTML export. No schema change (database stays at v1).
