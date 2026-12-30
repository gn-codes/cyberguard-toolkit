import pytest

from cyberguard.analyzers.health import CRITICAL, HEALTHY, UNAVAILABLE, WARNING, Thresholds, classify, evaluate
from cyberguard.collectors.system_collector import CpuReading, MemoryReading, ProcessSummary, SystemSample, VolumeReading
from cyberguard.core.models import Confidence, Severity
from cyberguard.core.status import CollectorResult


def sample(cpu=10.0, mem=40.0, vols=((("C:\\", 20.0)),), cpu_res=None, mem_res=None, stor_res=None):
    return SystemSample(
        "2026-01-01T00:00:00Z",
        cpu_res or CollectorResult.ok(CpuReading(cpu, 3, 1.0, 4)),
        mem_res or CollectorResult.ok(MemoryReading(8 * 1024 ** 3, int(8 * 1024 ** 3 * mem / 100), mem)),
        stor_res or CollectorResult.ok(tuple(VolumeReading(m, "NTFS", 100 * 1024 ** 3, int(100 * 1024 ** 3 * p / 100), p) for m, p in vols)),
        CollectorResult.ok(ProcessSummary((), 0, 0)),
    )


@pytest.mark.parametrize("value,expected", [(0, HEALTHY), (79.9, HEALTHY), (80, WARNING), (94.9, WARNING), (95, CRITICAL), (100, CRITICAL)])
def test_classify_boundaries(value, expected):
    assert classify(value, 80, 95) == expected


def test_all_healthy_no_findings():
    ev = evaluate(sample())
    assert ev.overall == HEALTHY and ev.findings == [] and not ev.partial


def test_cpu_warning_and_critical_findings():
    w = evaluate(sample(cpu=85))
    assert w.overall == WARNING and w.findings[0].severity is Severity.MEDIUM and w.findings[0].title == "High CPU usage"
    c = evaluate(sample(cpu=97))
    assert c.overall == CRITICAL and c.findings[0].severity is Severity.HIGH


def test_memory_thresholds():
    assert evaluate(sample(mem=79.9)).overall == HEALTHY
    assert evaluate(sample(mem=80)).overall == WARNING
    assert evaluate(sample(mem=92)).overall == CRITICAL


def test_disk_finding_per_volume_and_worst_wins():
    ev = evaluate(sample(vols=(("C:\\", 90.0), ("D:\\", 30.0), ("E:\\", 97.0))))
    titles = sorted(f.title for f in ev.findings)
    assert titles == ["Low free space on C:\\", "Low free space on E:\\"]
    assert ev.overall == CRITICAL and ev.volume_states == {"C:\\": WARNING, "D:\\": HEALTHY, "E:\\": CRITICAL}


def test_findings_sorted_most_severe_first_and_carry_confidence_and_limitations():
    ev = evaluate(sample(cpu=85, vols=(("C:\\", 99.0),)))
    assert ev.findings[0].severity is Severity.HIGH
    for f in ev.findings:
        assert f.limitations and f.recommendation and f.evidence
    assert next(f for f in ev.findings if "CPU" in f.title).confidence is Confidence.MEDIUM


def test_recommendations_are_advice_not_automatic_actions():
    ev = evaluate(sample(cpu=99, mem=99, vols=(("C:\\", 99.0),)))
    text = " ".join(f.recommendation for f in ev.findings)
    assert "CyberGuard does not delete anything" in text
    for banned in ("CyberGuard will", "automatically", "we will"):
        assert banned.lower() not in text.lower()


def test_unavailable_sections_are_reported_not_invented():
    ev = evaluate(sample(cpu_res=CollectorResult.permission_required("denied")))
    assert ev.partial and any(s.name == "CPU" and s.state == "Permission required" for s in ev.sections)
    assert ev.overall == HEALTHY  # judged only on what could be read
    assert ev.findings == []


def test_everything_unreadable_gives_unavailable():
    ev = evaluate(sample(cpu_res=CollectorResult.unavailable("x"), mem_res=CollectorResult.unavailable("y"),
                         stor_res=CollectorResult.unavailable("z")))
    assert ev.overall == UNAVAILABLE and ev.partial and len(ev.notes) == 3


def test_partial_storage_marks_partial_with_note():
    stor = CollectorResult.partial((VolumeReading("C:\\", "NTFS", 1, 1, 10.0),), "1 drive(s) could not be read and are not included.")
    ev = evaluate(sample(stor_res=stor))
    assert ev.partial and any("Storage" in n for n in ev.notes)


def test_custom_thresholds():
    ev = evaluate(sample(cpu=50), Thresholds(cpu_warning=40, cpu_critical=60))
    assert ev.overall == WARNING
