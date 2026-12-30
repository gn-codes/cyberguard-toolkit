"""Clearly labelled, entirely invented records for trying the Reports & History screen without real data.

Everything here is synthetic: documentation-only IP addresses (RFC 5737), made-up names, no real logs or people. Each assessment is stored
with is_demo = 1, each title starts with "[DEMO]", and the demo rows can be removed again with one button.
"""
from __future__ import annotations

PREFIX = "[DEMO] "
SOURCE = "Demo data (synthetic)"


def demo_records() -> list[dict]:
    def rec(kind, started, status, summary, findings):
        return {"kind": kind, "source": SOURCE, "started_at": started, "status": status, "summary": PREFIX + summary, "findings": findings}

    lim = "Demo record: invented for illustration, not about this computer."
    return [
        rec("System Health", "2026-01-05T09:00:00Z", "Completed", "Invented health snapshot: memory use was high.", [
            ("System Health", PREFIX + "Memory use is high (91%)", "Medium", "Open", "Invented: 14.5 GB of 16 GB in use.",
             "Close programs you do not need or add memory. CyberGuard changes nothing.", "High", lim)]),
        rec("Network Assessment", "2026-01-05T09:10:00Z", "Completed", "Invented network review: one unusual listening port.", [
            ("Network Security", PREFIX + "Potential unexpected listening port 4444", "Medium", "Acknowledged", "Invented: a made-up program listens on 4444.",
             "Check that you know the program. A listening port alone is not proof of a problem.", "Low", lim)]),
        rec("Security Configuration", "2026-01-05T09:20:00Z", "Completed", "Invented configuration check: firewall off on one profile.", [
            ("Security Configuration", PREFIX + "Windows Firewall: Public profile is off", "High", "Open", "Invented: EnableFirewall = 0 for the Public profile.",
             "Turn the profile on yourself in Windows Security. CyberGuard changes nothing.", "High", lim),
            ("Security Configuration", PREFIX + "Startup entry in a temporary folder", "Low", "Resolved", "Invented: DemoUpdater in a Temp folder.",
             "Confirm that you recognise the program.", "Low", lim)]),
        rec("Log Analysis", "2026-01-05T09:30:00Z", "Completed", "Invented log: repeated failed sign-ins.", [
            ("Log Analyzer", PREFIX + "Potential repeated failed sign-ins from address 203.0.113.9 (8)", "Medium", "Open",
             "Invented: 8 failed sign-ins within 10 minutes from 203.0.113.9 (documentation address).",
             "Review whether the source is expected. This is a lead, not proof of an attack.", "Medium", lim),
            ("Log Analyzer", PREFIX + "Potential clearing of an audit log (1 line)", "High", "Open", "Invented: an event saying the audit log was cleared.",
             "Check who cleared it and why.", "Medium", lim)]),
        rec("Security Audit", "2026-01-05T09:40:00Z", "Partial", "Invented policy review: short minimum length.", [
            ("Security Audit", PREFIX + "Minimum password length: weak", "High", "Open", "Invented: minimum length 6.",
             "Require at least 15 characters, or 8 with a second factor.", "High", lim),
            ("Security Audit", PREFIX + "Account lockout duration: worth reviewing", "Low", "Acknowledged", "Invented: lockout lasts 5 minutes.",
             "Consider at least 15 minutes.", "Medium", lim)]),
    ]
