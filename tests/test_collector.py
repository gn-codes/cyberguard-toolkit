import pytest

from cyberguard.collectors.system_collector import SystemCollector
from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.status import CollectorStatus
from tests.fakes import AccessDenied, FakePsutil, FakeProc, part, usage


def collect(ps, **kw):
    return SystemCollector(ps, cpu_samples=3, cpu_interval=0.0, **kw).collect(CancelToken())


def test_normal_sample_is_all_ok():
    s = collect(FakePsutil(cpu=(0.0, 20.0, 30.0, 40.0)))
    assert s.cpu.status is CollectorStatus.OK and s.cpu.data.percent == 30.0 and s.cpu.data.samples == 3
    assert s.memory.data.percent == 50.0 and s.memory.data.used == 4 * 1024 ** 3
    assert s.storage.data[0].mount == "C:\\" and s.storage.data[0].percent == 20.0
    assert s.processes.status is CollectorStatus.OK and s.processes.data.total_count == 2


def test_first_cpu_reading_is_discarded_as_priming():
    s = collect(FakePsutil(cpu=(99.0, 10.0, 10.0, 10.0)))
    assert s.cpu.data.percent == 10.0


def test_progress_messages_reported():
    seen = []
    SystemCollector(FakePsutil(), cpu_samples=1, cpu_interval=0.0).collect(CancelToken(), seen.append)
    assert any("memory" in m.lower() for m in seen) and any("CPU" in m for m in seen)


def test_cpu_access_denied_is_permission_required_not_invented():
    ps = FakePsutil()
    ps.fail["cpu_percent"] = AccessDenied()
    s = collect(ps)
    assert s.cpu.status is CollectorStatus.PERMISSION_REQUIRED and s.cpu.data is None


def test_memory_error_is_unavailable_with_class_name_only():
    ps = FakePsutil()
    ps.fail["virtual_memory"] = RuntimeError("secret internal detail")
    s = collect(ps)
    assert s.memory.status is CollectorStatus.UNAVAILABLE and s.memory.data is None
    assert "RuntimeError" in s.memory.message and "secret internal detail" not in s.memory.message


def test_storage_skips_optical_empty_and_readonly_volumes():
    ps = FakePsutil(
        partitions=[part("C:\\"), part("D:\\", "CDFS", "ro,cdrom"), part("E:\\", "", "rw,removable"), part("/snap", "squashfs", "ro")],
        usages={"C:\\": usage(100, 40)},
    )
    s = collect(ps)
    assert [v.mount for v in s.storage.data] == ["C:\\"] and s.storage.status is CollectorStatus.OK


def test_storage_partial_when_one_drive_unreadable():
    ps = FakePsutil(partitions=[part("C:\\"), part("F:\\")], usages={"C:\\": usage(100, 40), "F:\\": PermissionError()})
    s = collect(ps)
    assert s.storage.status is CollectorStatus.PARTIAL and len(s.storage.data) == 1 and "1 drive" in s.storage.message


def test_storage_unavailable_when_nothing_readable():
    ps = FakePsutil(partitions=[part("F:\\")], usages={"F:\\": OSError()})
    assert collect(ps).storage.status is CollectorStatus.UNAVAILABLE
    assert collect(FakePsutil(partitions=[])).storage.status is CollectorStatus.UNAVAILABLE


def test_processes_denied_and_vanished_are_counted_not_guessed():
    procs = [FakeProc(1, "ok.exe", rss=5_000_000), FakeProc(2, "locked.exe", deny=True), FakeProc(3, "gone.exe", gone=True)]
    s = collect(FakePsutil(procs=procs))
    assert s.processes.status is CollectorStatus.PARTIAL
    assert s.processes.data.unreadable_count == 2
    locked = next(p for p in s.processes.data.top if p.name == "locked.exe")
    assert locked.memory_bytes is None and locked.cpu_percent is None
    assert all(p.name != "gone.exe" for p in s.processes.data.top)


def test_processes_sorted_by_memory_limited_to_top_n_and_cpu_normalised():
    procs = [FakeProc(i, f"p{i}", cpu=40.0, rss=i * 1000) for i in range(1, 30)]
    s = SystemCollector(FakePsutil(procs=procs, cores=4), cpu_samples=1, cpu_interval=0.0, top_n=5).collect(CancelToken())
    top = s.processes.data.top
    assert len(top) == 5 and [p.pid for p in top] == [29, 28, 27, 26, 25]
    assert top[0].cpu_percent == 10.0  # 40% of one core on a 4-core machine = 10% of the whole CPU
    assert s.processes.data.total_count == 29


def test_process_listing_failure_is_unavailable():
    ps = FakePsutil()
    ps.fail["process_iter"] = RuntimeError()
    assert collect(ps).processes.status is CollectorStatus.UNAVAILABLE


def test_cancel_before_start_raises():
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        SystemCollector(FakePsutil(), cpu_interval=0.0).collect(token)


def test_cancel_during_cpu_sampling_raises():
    token = CancelToken()

    class CancellingPs(FakePsutil):
        def cpu_percent(self, interval=None):
            token.cancel()
            return 1.0

    with pytest.raises(JobCancelled):
        SystemCollector(CancellingPs(), cpu_interval=0.0).collect(token)


def test_collector_never_reads_command_lines():
    import inspect
    import re

    from cyberguard.collectors import system_collector

    src = inspect.getsource(system_collector)
    assert not re.search(r"\.(cmdline|environ|open_files|connections|net_connections|exe|cwd)\s*\(", src)
