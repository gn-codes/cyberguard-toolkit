"""Builds everything the application needs, in a fixed order, with friendly errors."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cyberguard import __version__
from cyberguard.core.logging_setup import get_logger, setup_logging
from cyberguard.core.models import Module, Outcome
from cyberguard.core.paths import AppPaths, ensure_dirs, resolve_paths
from cyberguard.core.platform_guard import PlatformInfo, check_platform
from cyberguard.collectors.network_collector import NetworkCollector
from cyberguard.collectors.password_policy_collector import PasswordPolicyCollector
from cyberguard.collectors.port_scanner import PortScanner
from cyberguard.collectors.security_config_collector import SecurityConfigCollector
from cyberguard.collectors.system_collector import SystemCollector
from cyberguard.repository.activity_repo import ActivityRepository
from cyberguard.repository.audit_repo import AuditRepository
from cyberguard.repository.report_repo import ReportRepository
from cyberguard.repository.config_repo import ConfigRepository
from cyberguard.repository.health_repo import HealthRepository
from cyberguard.repository.log_repo import LogRepository
from cyberguard.repository.maintenance_repo import MaintenanceRepository
from cyberguard.repository.network_repo import NetworkRepository
from cyberguard.repository.database import Database, MigrationReport
from cyberguard.repository.settings_repo import SettingsRepository
from cyberguard.repository.summary_repo import SummaryRepository
from cyberguard.services.activity_service import ActivityService
from cyberguard.services.audit_service import AuditService
from cyberguard.services.report_service import ReportService
from cyberguard.services.config_service import ConfigService
from cyberguard.services.health_service import HealthService
from cyberguard.services.log_service import LogService
from cyberguard.services.maintenance_service import MaintenanceService
from cyberguard.services.network_service import NetworkService, PortScanService
from cyberguard.services.settings_service import SettingsService


@dataclass
class AppContext:
    paths: AppPaths
    platform: PlatformInfo
    db: Database
    migration: MigrationReport
    activity: ActivityService
    settings: SettingsService
    summary: SummaryRepository
    health: HealthService
    health_repo: HealthRepository
    maintenance: MaintenanceService
    network: NetworkService
    portscan: PortScanService
    network_repo: NetworkRepository
    config: ConfigService
    config_repo: ConfigRepository
    logs: LogService
    log_repo: LogRepository
    audit: AuditService
    audit_repo: AuditRepository
    reports: ReportService
    report_repo: ReportRepository


def build_context(data_dir: Path | None = None, *, console_log: bool = True) -> AppContext:
    """Platform check -> data folder -> logging -> database (create/upgrade) -> services.

    Raises a CyberGuardError with a user-readable message if any step fails.
    """
    platform = check_platform()
    paths = resolve_paths(data_dir)
    ensure_dirs(paths)
    setup_logging(paths, console=console_log)
    log = get_logger("bootstrap")

    db = Database(paths.db_file, backup_dir=paths.backup_dir)
    report = db.initialize()
    activity = ActivityService(ActivityRepository(db))
    settings = SettingsService(SettingsRepository(db))

    if report.created:
        activity.log("database_created", Module.CORE, Outcome.SUCCESS, f"schema v{report.new_version}")
    elif report.old_version != report.new_version:
        activity.log("database_upgraded", Module.CORE, Outcome.SUCCESS,
                     f"schema v{report.old_version} to v{report.new_version}; backup kept")
    settings.record_start(__version__)
    activity.log("app_started", Module.CORE, Outcome.SUCCESS, f"version {__version__}")
    log.info("started: %s", platform.description)
    health_repo = HealthRepository(db)
    network_repo = NetworkRepository(db)
    health = HealthService(SystemCollector(), health_repo, activity)
    config_repo = ConfigRepository(db)
    log_repo = LogRepository(db)
    audit_repo = AuditRepository(db)
    report_repo = ReportRepository(db)
    return AppContext(paths, platform, db, report, activity, settings, SummaryRepository(db), health, health_repo,
                      MaintenanceService(MaintenanceRepository(db), activity),
                      NetworkService(NetworkCollector(), network_repo, activity), PortScanService(PortScanner(), network_repo, activity),
                      network_repo, ConfigService(SecurityConfigCollector(), config_repo, activity), config_repo,
                      LogService(log_repo, activity), log_repo,
                      AuditService(PasswordPolicyCollector(), audit_repo, config_repo, activity), audit_repo,
                      ReportService(report_repo, activity, __version__), report_repo)
