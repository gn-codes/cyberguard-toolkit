# System Health: what is measured and how it is judged

Everything is read through `psutil` and is read-only. Nothing is changed, closed or deleted.

## What is read

| Item | How | Notes |
|---|---|---|
| CPU | 3 readings, 1 second apart, averaged | A short measurement. A busy moment is not proof of a problem. |
| Memory | One reading (`total - available` as used) | Windows also uses free memory as cache. |
| Storage | Every ready drive Windows lists | Optical drives, empty card readers and read-only volumes are skipped (they cannot be freed up). |
| Processes | Name, process ID, memory (working set), CPU | Top 15 by memory. **Command lines, environment variables and open files are never read.** Process CPU is shown as a share of the whole CPU. |

If Windows refuses to share something with a standard (non-administrator) account, the item shows **n/a** or **Permission required**; CyberGuard never asks for administrator rights and never guesses a value.
Some protected Windows processes normally cannot be read by a standard account. That is counted and shown, and does not make the whole assessment "Partial".

## Thresholds (fixed in this version)

| Value | Warning at or above | Critical at or above |
|---|---|---|
| CPU average | 80% | 95% |
| Memory in use | 80% | 92% |
| Drive full | 85% | 95% |

A Warning creates a **Medium** finding and a Critical creates a **High** finding (one per drive for storage).
The overall status is the worst of CPU, memory and storage that could actually be read.
If none could be read the status is **Unavailable**.
These numbers are common rules of thumb, not a standard. They are intentionally simple and easy to change in the code.

## Finding confidence

CPU and memory findings are **Medium** confidence (momentary readings). Storage findings are **High** (a drive that is almost full is a fact at that moment).
Every finding states its limitations and gives advice only.

## Assessment status

* **Completed**: CPU, memory and storage were all read.
* **Partial**: at least one of them could not be read completely; the gap is written in the summary.
* Cancelled or failed runs store nothing.

## Storage in the database

One `assessments` row (type "System Health"), one `system_snapshots` row, up to 15 `process_observations` rows and the `findings`, saved in a single transaction.
`system_snapshots.storage_summary` holds a compact JSON list of drives (`m` mount, `f` file system, `t` total bytes, `u` used bytes, `p` percent).
