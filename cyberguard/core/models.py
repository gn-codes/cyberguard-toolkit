"""Shared vocabulary. The values here are also enforced by CHECK constraints in the database schema."""
from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)


SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class AssessmentStatus(str, Enum):
    RUNNING = "Running"
    COMPLETED = "Completed"
    PARTIAL = "Partial"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


class FindingStatus(str, Enum):
    OPEN = "Open"
    ACKNOWLEDGED = "Acknowledged"
    RESOLVED = "Resolved"


class Confidence(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"
    INFO = "info"


class Module(str, Enum):
    CORE = "Core"
    NETWORK = "Network Security"
    HEALTH = "System Health"
    CONFIG = "Security Configuration"
    LOGS = "Log Analyzer"
    AUDIT = "Security Audit"
    REPORTING = "Reporting"
