import shutil
import sqlite3

import pytest

from cyberguard.core.errors import DatabaseInitError, MigrationError
from cyberguard.core.models import AssessmentStatus, Confidence, FindingStatus, Outcome, Severity
from cyberguard.repository.database import Database, load_migrations

GUIDE_TABLES = {
    "assessments", "findings", "network_scans", "network_observations", "system_snapshots", "process_observations",
    "log_imports", "log_entries", "audit_results", "activity_logs", "app_settings",
}


def make_db(tmp_path):
    db = Database(tmp_path / "t.db", backup_dir=tmp_path / "bk")
    db.initialize()
    return db


def cols(db, table):
    with db.connect() as c:
        return {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}


def test_creates_all_tables(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        names = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    assert names == GUIDE_TABLES
    assert db.schema_version() == 1


def test_approved_additions_present(tmp_path):
    db = make_db(tmp_path)
    assert {"confidence", "limitations"} <= cols(db, "findings")
    assert "is_demo" in cols(db, "assessments")


def test_foreign_keys_enforced(tmp_path):
    db = make_db(tmp_path)
    with pytest.raises(sqlite3.IntegrityError), db.connect() as c:
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at) VALUES (999,'m','t','Low','x')")


def _assessment(c):
    return c.execute("INSERT INTO assessments(assessment_type,started_at) VALUES ('t','2026-01-01T00:00:00Z')").lastrowid


@pytest.mark.parametrize("sev", ["Urgent", "", "low"])
def test_check_rejects_bad_severity(tmp_path, sev):
    db = make_db(tmp_path)
    with pytest.raises(sqlite3.IntegrityError), db.connect() as c:
        a = _assessment(c)
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at) VALUES (?,?,?,?,?)", (a, "m", "t", sev, "x"))


def test_check_rejects_bad_status_confidence_and_result(tmp_path):
    db = make_db(tmp_path)
    for sql in (
        "INSERT INTO assessments(assessment_type,started_at,status) VALUES ('t','x','Done')",
        "INSERT INTO assessments(assessment_type,started_at,is_demo) VALUES ('t','x',2)",
        "INSERT INTO system_snapshots(assessment_id,captured_at,health_status) VALUES (1,'x','Fine')",
        "INSERT INTO activity_logs(action,module,outcome,timestamp) VALUES ('a','m','ok','x')",
    ):
        with pytest.raises(sqlite3.IntegrityError), db.connect() as c:
            c.execute(sql)
    with pytest.raises(sqlite3.IntegrityError), db.connect() as c:
        a = _assessment(c)
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at,confidence) VALUES (?,?,?,?,?,?)",
                  (a, "m", "t", "Low", "x", "Sure"))
    with pytest.raises(sqlite3.IntegrityError), db.connect() as c:
        a = _assessment(c)
        c.execute("INSERT INTO audit_results(assessment_id,check_name,result,severity,checked_at) VALUES (?,?,?,?,?)",
                  (a, "c", "Passed", "Low", "x"))


def test_audit_result_statuses_allow_unavailable_and_permission(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        a = _assessment(c)
        for r in ("Pass", "Fail", "Warning", "Unavailable", "Permission required", "Not applicable"):
            c.execute("INSERT INTO audit_results(assessment_id,check_name,result,severity,checked_at) VALUES (?,?,?,?,?)",
                      (a, "c", r, "Info", "x"))


def test_enums_match_sql_checks(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        sql = "\n".join(r[0] for r in c.execute("SELECT sql FROM sqlite_master WHERE type='table'"))
    for enum in (Severity, AssessmentStatus, FindingStatus, Confidence, Outcome):
        for member in enum:
            assert f"'{member.value}'" in sql, f"{enum.__name__}.{member.name} missing in schema"


def test_cascade_delete(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        a = _assessment(c)
        c.execute("INSERT INTO findings(assessment_id,module,title,severity,detected_at) VALUES (?,?,?,?,?)", (a, "m", "t", "Low", "x"))
        c.execute("DELETE FROM assessments WHERE id=?", (a,))
        assert c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_initialize_is_idempotent(tmp_path):
    db = make_db(tmp_path)
    report = db.initialize()
    assert not report.created and report.old_version == report.new_version == 1 and report.backup_file is None


def _mig_dir(tmp_path, extra_sql=None, name="0002_extra.sql"):
    d = tmp_path / "mig"
    d.mkdir()
    for m in load_migrations():
        (d / m.name).write_text(m.sql, encoding="utf-8")
    if extra_sql:
        (d / name).write_text(extra_sql, encoding="utf-8")
    return d


def test_upgrade_keeps_data_and_makes_backup(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        c.execute("INSERT INTO app_settings VALUES ('k','v','x')")
    d = _mig_dir(tmp_path, "ALTER TABLE app_settings ADD COLUMN note TEXT;")
    up = Database(db.db_file, backup_dir=tmp_path / "bk", migrations_dir=d)
    report = up.initialize()
    assert (report.old_version, report.new_version) == (1, 2)
    assert report.backup_file and report.backup_file.exists()
    assert up.schema_version() == 2
    with up.connect() as c:
        assert c.execute("SELECT setting_value FROM app_settings WHERE setting_key='k'").fetchone()[0] == "v"
    bk = sqlite3.connect(report.backup_file)
    assert bk.execute("PRAGMA user_version").fetchone()[0] == 1
    bk.close()


def test_failed_migration_rolls_back(tmp_path):
    db = make_db(tmp_path)
    d = _mig_dir(tmp_path, "CREATE TABLE ok_table(x); INSERT INTO no_such_table VALUES (1);")
    up = Database(db.db_file, backup_dir=tmp_path / "bk", migrations_dir=d)
    with pytest.raises(MigrationError):
        up.initialize()
    assert up.schema_version() == 1
    with up.connect() as c:
        assert c.execute("SELECT name FROM sqlite_master WHERE name='ok_table'").fetchone() is None


def test_newer_schema_refused_and_untouched(tmp_path):
    db = make_db(tmp_path)
    with db.connect() as c:
        c.execute("PRAGMA user_version = 99")
    before = db.db_file.read_bytes()
    with pytest.raises(DatabaseInitError) as exc:
        Database(db.db_file, backup_dir=tmp_path / "bk").initialize()
    assert "newer version" in exc.value.user_message
    assert db.db_file.read_bytes() == before


def test_corrupt_file_not_modified(tmp_path):
    f = tmp_path / "t.db"
    f.write_text("this is not a database, just my notes " * 20)
    before = f.read_bytes()
    with pytest.raises(DatabaseInitError) as exc:
        Database(f, backup_dir=tmp_path / "bk").initialize()
    assert "NOT changed" in exc.value.user_message
    assert f.read_bytes() == before


def test_migration_numbering_gap_rejected(tmp_path):
    d = _mig_dir(tmp_path, "SELECT 1;", name="0003_gap.sql")
    with pytest.raises(MigrationError):
        load_migrations(d)


def test_bad_migration_name_rejected(tmp_path):
    d = _mig_dir(tmp_path, "SELECT 1;", name="extra.sql")
    with pytest.raises(MigrationError):
        load_migrations(d)


def test_copy_of_db_still_opens(tmp_path):
    db = make_db(tmp_path)
    shutil.copy(db.db_file, tmp_path / "copy.db")
    assert Database(tmp_path / "copy.db").schema_version() == 1
