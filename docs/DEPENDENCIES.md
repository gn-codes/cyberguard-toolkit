# Dependencies and licenses

Licenses below are taken from each package's installed metadata. They should be re-checked before any public release.

| Package | Version | Used for | License (from the installed package metadata) |
|---|---|---|---|
| PySide6-Essentials | 6.12.1 | Desktop UI (Qt for Python) | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| shiboken6 (installed by PySide6) | 6.12.1 | Qt binding runtime | LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only |
| psutil | 7.2.2 | CPU, memory, disk, process and connection readings | BSD-3-Clause |
| reportlab | 5.1.3 | PDF reports | BSD license (ReportLab, see its license.txt) |
| pillow (installed by reportlab) | 13.0.0 | Imaging support for reportlab | MIT-CMU |
| charset-normalizer (installed by reportlab) | 3.5.3 | Encoding detection for reportlab | MIT |

Only `PySide6-Essentials`, `psutil` and `reportlab` are listed in `requirements.txt`; the others come with them. Python itself (3.11, PSF license)
and the Windows standard library are used as installed. SQLite is the copy that ships with Python (public domain).

Development only: pytest and pytest-qt (MIT).

PySide6 is used unmodified through its public Python API under the LGPL option; if the application is ever distributed as a bundled executable,
the LGPL obligations (license notice, ability to replace the library) must be reviewed at that time.

**CyberGuard's own license has not been added yet.**
