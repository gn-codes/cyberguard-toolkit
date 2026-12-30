"""One import end to end: validation, analysis, storage, privacy, cancel and failure."""
import hashlib
import time
from pathlib import Path

import pytest

from cyberguard.core.errors import InputError
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.repository.log_repo import pack_excerpt, unpack_excerpt

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def make(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_auth_sample_end_to_end(ctx):
    run = ctx.logs.run(str(SAMPLES / "sample_auth.log"), CancelToken())
    assert run.status == "Completed" and run.filename == "sample_auth.log" and run.line_count == 13
    titles = [f.title for f in run.evaluation.findings]
    assert any("repeated failed sign-ins from address 203.0.113.9 (8)" in t for t in titles)
    assert any("successful sign-in after repeated failures" in t for t in titles)
    stored = ctx.log_repo.latest()
    assert stored.assessment_id == run.assessment_id and stored.filename == "sample_auth.log" and stored.line_count == 13
    assert len(stored.entries) == 13 and stored.entries[0].line_no == 1 and stored.entries[0].event_time == "2026-03-10T01:00:05Z"
    assert [f.title for f in stored.findings] == titles or sorted(f.title for f in stored.findings) == sorted(titles)
    assert ctx.summary.latest_assessment().assessment_type == "Log Analysis"


def test_other_samples_give_the_documented_findings(ctx):
    expect = {
        "sample_web_access.log": ["SQL injection", "path traversal", "script injection", "security-scanner"],
        "sample_events.csv": ["clearing of an audit", "repeated failed sign-ins from address 198.51.100.77", "installation of a service"],
        "sample_app.log": ["encoded PowerShell", "password, token or key", "burst of errors"],
    }
    for name, parts in expect.items():
        run = ctx.logs.run(str(SAMPLES / name), CancelToken())
        joined = " | ".join(f.title for f in run.evaluation.findings)
        for part in parts:
            assert part in joined, (name, part, joined)
        assert all(f.title.startswith("Potential") for f in run.evaluation.findings)


def test_the_file_is_never_changed_copied_or_kept(ctx, tmp_path):
    p = make(tmp_path, "keep.log", "2026-03-10 10:00:00 ERROR something\n" * 20)
    before = (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns, sorted(x.name for x in tmp_path.iterdir()))
    ctx.logs.run(str(p), CancelToken())
    assert (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns, sorted(x.name for x in tmp_path.iterdir())) == before
    data_files = [x for x in ctx.paths.data_dir.rglob("*") if x.is_file()]
    assert all(x.name != "keep.log" for x in data_files)  # no copy anywhere in CyberGuard's folder


def test_only_the_file_name_is_stored_never_the_folder(ctx, tmp_path):
    folder = tmp_path / "Private Person Documents"
    folder.mkdir()
    ctx.logs.run(str(make(folder, "a.log", "ERROR x\n")), CancelToken())
    with ctx.db.connect() as c:
        everything = " ".join(str(v) for t in ("assessments", "log_imports", "log_entries", "findings", "activity_logs")
                              for r in c.execute(f"SELECT * FROM {t}") for v in r)
    assert "Private Person" not in everything and "a.log" in everything


def test_secrets_are_masked_in_everything_stored_and_logged(ctx, tmp_path):
    p = make(tmp_path, "s.log", "2026-03-10 10:00:00 WARN cfg password=DemoOnly-Secret-98765 token=abcdef1234567890\nnormal line\n")
    run = ctx.logs.run(str(p), CancelToken())
    assert "DemoOnly-Secret-98765" not in run.entries[0].text and "[REDACTED]" in run.entries[0].text
    with ctx.db.connect() as c:
        everything = " ".join(str(v) for t in ("assessments", "log_imports", "log_entries", "findings", "activity_logs")
                              for r in c.execute(f"SELECT * FROM {t}") for v in r)
    assert "DemoOnly-Secret" not in everything and "abcdef1234567890" not in everything
    assert any("password, token or key" in f.title for f in run.evaluation.findings)
    # the findings shown on screen must be masked too, not only the stored copy
    shown = " ".join(f.evidence + f.title + f.description for f in run.evaluation.findings)
    assert "DemoOnly-Secret-98765" not in shown and "abcdef1234567890" not in shown and "[REDACTED]" in shown


def test_excerpts_are_limited_and_line_numbers_roundtrip(ctx, tmp_path):
    run = ctx.logs.run(str(make(tmp_path, "l.log", "short\n" + "x" * 1000 + "\n")), CancelToken())
    assert len(run.entries[1].text) <= 300 and run.entries[1].line_no == 2
    assert unpack_excerpt(pack_excerpt(7, "text [line 1] more")) == (7, "text [line 1] more") and unpack_excerpt("no prefix") == (0, "no prefix")


@pytest.mark.parametrize("name,data,message", [
    ("a.exe", b"x", "Only .log, .txt and .csv"), ("b.log", b"", "empty"), ("c.log", b"\x00\x01\x02binary", "does not look like a text log"),
    ("d.log", b"\n\n   \n", "no readable lines"),
])
def test_refusals_store_nothing_and_are_logged(ctx, tmp_path, name, data, message):
    p = tmp_path / name
    p.write_bytes(data)
    with pytest.raises(InputError, match=message):
        ctx.logs.run(str(p), CancelToken())
    assert ctx.log_repo.latest() is None and ctx.log_repo.history() == []
    entry = next(e for e in ctx.activity.recent(10) if e.action == "log_import_refused")
    assert name in entry.details


def test_cancel_during_analysis_stores_nothing(ctx, tmp_path):
    p = make(tmp_path, "big.log", "2026-03-10 10:00:00 INFO line\n" * 9000)
    token = CancelToken()
    with pytest.raises(JobCancelled):
        ctx.logs.run(str(p), token, lambda text: token.cancel() if "Analysed" in text else None)
    assert ctx.log_repo.latest() is None
    assert any(e.action == "log_analysis_cancelled" for e in ctx.activity.recent(10))


def test_unexpected_failure_is_logged_with_the_class_name_only(ctx, tmp_path):
    def boom(path, token):
        raise RuntimeError("secret detail")

    ctx.logs._reader = boom
    with pytest.raises(RuntimeError):
        ctx.logs.run(str(make(tmp_path, "f.log", "x\n")), CancelToken())
    e = next(e for e in ctx.activity.recent(10) if e.action == "log_analysis_failed")
    assert "RuntimeError" in e.details and "secret detail" not in e.details and ctx.log_repo.latest() is None


def test_damaged_csv_makes_the_import_partial(ctx, tmp_path):
    p = make(tmp_path, "d.csv", f"Level,Time,Source\nInfo,2026-03-10 10:00:00,a\nError,2026-03-10 10:00:01,{'x' * 40000}\nafter\n")
    run = ctx.logs.run(str(p), CancelToken())
    assert run.status == "Partial" and "damaged" in run.summary
    with ctx.db.connect() as c:
        assert c.execute("SELECT parse_status FROM log_imports").fetchone()[0] == "Partial"


def test_encoding_fallback_is_noted_but_not_partial(ctx, tmp_path):
    p = tmp_path / "w.log"
    p.write_bytes("2026-03-10 10:00:00 INFO caf\xe9\n".encode("latin-1"))
    run = ctx.logs.run(str(p), CancelToken())
    assert run.status == "Completed" and "Windows-1252" in run.summary and "café" in run.entries[0].text


def test_history_and_activity_log(ctx, tmp_path):
    ctx.logs.run(str(make(tmp_path, "one.log", "ERROR a\n")), CancelToken())
    ctx.logs.run(str(make(tmp_path, "two.log", "ERROR b\n")), CancelToken())
    assert [h.filename for h in ctx.log_repo.history()] == ["two.log", "one.log"]
    actions = [e.action for e in ctx.activity.recent(20)]
    assert "log_analysis_started" in actions and "log_analysis_completed" in actions


def test_clear_history_removes_log_data_but_keeps_the_activity_log(ctx, tmp_path):
    ctx.logs.run(str(make(tmp_path, "one.log", "ERROR a\nERROR b\n")), CancelToken())
    assert ctx.maintenance.clear_history() == 1
    with ctx.db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0] == 0 and c.execute("SELECT COUNT(*) FROM log_imports").fetchone()[0] == 0
    assert ctx.log_repo.latest() is None and any(e.action == "log_analysis_completed" for e in ctx.activity.recent(20))


def test_a_20_mb_file_is_analysed_in_reasonable_time_and_memory_stays_bounded(ctx, tmp_path):
    line = "2026-03-10 12:00:00,100 INFO [app] request handled in 12 ms for /some/path/with/some/length/to/it/ok\n"
    p = tmp_path / "big.log"
    p.write_text(line * ((19 * 1024 * 1024) // len(line)), encoding="utf-8")
    start = time.perf_counter()
    run = ctx.logs.run(str(p), CancelToken())
    assert time.perf_counter() - start < 60
    assert run.line_count > 150000 and len(run.entries) == 2000  # only the first plain lines are kept
    assert "kept for review" in run.summary
