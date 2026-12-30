"""Fixed explanatory texts shown in the application."""

SAFETY_NOTICE = (
    "CyberGuard is a defensive tool for authorized assessment only. Use it only on computers and networks that you own "
    "or have explicit permission to assess. Scanning or monitoring systems without authorization may be illegal.\n\n"
    "CyberGuard is read-only: it never changes Windows security settings, never disables Microsoft Defender, Windows "
    "Firewall, UAC, Smart App Control or Windows Update, never edits the registry or startup entries, and never stops "
    "processes. Recommendations are advice that you apply yourself.\n\n"
    "All data stays on this computer. CyberGuard sends nothing over the internet and has no telemetry. It never asks for, "
    "reads or stores anyone's actual password."
)

LIMITATIONS = (
    "• Windows 11 is the only supported operating system.\n"
    "• Findings based on heuristics are labelled potential or suspicious. They are leads to check, not proof that a "
    "computer is infected or compromised.\n"
    "• Some information needs administrator rights. CyberGuard does not ask for them; such items are shown as "
    "\"Permission required\" instead of being guessed.\n"
    "• Results are a snapshot of the moment they were taken. Run the checks again to see the current state."
)

# Module -> (status in this build, short description)
MODULE_STATUS = [
    ("Dashboard", "Available", "Overview of health, latest assessment, findings and activity."),
    ("Network Security", "Available", "Adapters, connections, potential-issue rules, authorized single-target port check."),
    ("System Health", "Available", "CPU, RAM, storage and running processes, with a health status."),
    ("Security Configuration", "Available", "Read-only Windows security posture checks and startup entries."),
    ("Log Analyzer", "Available", "Import a log file you choose, find suspicious patterns, build a timeline."),
    ("Security Audit", "Available", "Password policy rules and audit findings (never real passwords)."),
    ("Reports & History", "Available", "Findings repository, assessment history, activity log, PDF and CSV export."),
    ("Settings / About", "Available", "Data location, version, limitations and safety notice."),
]
