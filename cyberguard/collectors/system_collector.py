"""Read-only collection of CPU, memory, storage and process information through psutil.

Nothing here changes the system. Process command lines, environment variables and open files are never read.
`psutil_module` can be replaced in tests so the logic runs without a real machine.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cyberguard.core.jobs import CancelToken, JobCancelled
from cyberguard.core.logging_setup import get_logger
from cyberguard.core.status import CollectorResult
from cyberguard.core.time_utils import utc_now_iso

log = get_logger("collector.system")

CPU_SAMPLES = 3
CPU_INTERVAL_SECONDS = 1.0
TOP_PROCESSES = 15


@dataclass(frozen=True)
class CpuReading:
    percent: float  # average of `samples` readings
    samples: int
    interval_seconds: float
    logical_cores: int | None


@dataclass(frozen=True)
class MemoryReading:
    total: int
    used: int
    percent: float


@dataclass(frozen=True)
class VolumeReading:
    mount: str
    fstype: str
    total: int
    used: int
    percent: float


@dataclass(frozen=True)
class ProcessReading:
    pid: int
    name: str
    cpu_percent: float | None
    memory_bytes: int | None


@dataclass(frozen=True)
class ProcessSummary:
    top: tuple[ProcessReading, ...]  # busiest by memory
    total_count: int
    unreadable_count: int  # processes whose details Windows would not share with this (non-admin) account


@dataclass(frozen=True)
class SystemSample:
    captured_at: str
    cpu: CollectorResult[CpuReading]
    memory: CollectorResult[MemoryReading]
    storage: CollectorResult[tuple[VolumeReading, ...]]
    processes: CollectorResult[ProcessSummary]


def _is_permission_error(psutil_module, exc: BaseException) -> bool:
    denied = getattr(psutil_module, "AccessDenied", ())
    return isinstance(exc, (PermissionError, denied)) if denied else isinstance(exc, PermissionError)


class SystemCollector:
    def __init__(self, psutil_module=None, *, cpu_samples: int = CPU_SAMPLES, cpu_interval: float = CPU_INTERVAL_SECONDS,
                 top_n: int = TOP_PROCESSES):
        if psutil_module is None:
            import psutil as psutil_module  # imported here so tests can run without touching the real machine
        self._ps = psutil_module
        self._cpu_samples = cpu_samples
        self._cpu_interval = cpu_interval
        self._top_n = top_n

    # -- public ----------------------------------------------------------------------------------------------------
    def collect(self, token: CancelToken, progress: Callable[[str], None] = lambda _t: None) -> SystemSample:
        progress("Reading memory...")
        memory = self._memory()
        token.raise_if_cancelled()
        progress("Reading storage...")
        storage = self._storage()
        token.raise_if_cancelled()
        progress("Reading processes...")
        primed = self._prime_processes()
        token.raise_if_cancelled()
        progress(f"Measuring CPU for about {int(self._cpu_samples * self._cpu_interval)} seconds...")
        cpu = self._cpu(token)
        progress("Finishing...")
        processes = self._read_processes(primed)
        return SystemSample(utc_now_iso(), cpu, memory, storage, processes)

    # -- sections --------------------------------------------------------------------------------------------------
    def _cpu(self, token: CancelToken) -> CollectorResult[CpuReading]:
        ps = self._ps
        try:
            cores = ps.cpu_count(logical=True)
            ps.cpu_percent(interval=None)  # the first call only starts the measurement
            values: list[float] = []
            for _ in range(self._cpu_samples):
                token.sleep(self._cpu_interval)
                values.append(float(ps.cpu_percent(interval=None)))
            average = sum(values) / len(values)
            return CollectorResult.ok(
                CpuReading(round(average, 1), len(values), self._cpu_interval, cores),
                f"Average of {len(values)} readings over about {int(len(values) * self._cpu_interval)} seconds; CPU use can change quickly.",
            )
        except JobCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            return self._failure("CPU usage", exc)

    def _memory(self) -> CollectorResult[MemoryReading]:
        try:
            vm = self._ps.virtual_memory()
            return CollectorResult.ok(MemoryReading(int(vm.total), int(vm.total - vm.available), round(float(vm.percent), 1)),
                                      "A single reading taken at this moment.")
        except Exception as exc:  # noqa: BLE001
            return self._failure("memory usage", exc)

    def _storage(self) -> CollectorResult[tuple[VolumeReading, ...]]:
        ps = self._ps
        try:
            partitions = ps.disk_partitions(all=False)
        except Exception as exc:  # noqa: BLE001
            return self._failure("the list of drives", exc)
        volumes: list[VolumeReading] = []
        skipped = 0
        for part in partitions:
            opts = (getattr(part, "opts", "") or "").lower()
            if "cdrom" in opts or not getattr(part, "fstype", ""):
                continue  # optical drives and empty card readers have no usable size
            if "ro" in {o.strip() for o in opts.split(",")}:
                continue  # read-only volumes are always "full" and cannot be freed up by the user
            try:
                usage = ps.disk_usage(part.mountpoint)
            except Exception:  # noqa: BLE001 - one unreadable drive must not hide the others
                skipped += 1
                continue
            volumes.append(VolumeReading(str(part.mountpoint), str(part.fstype), int(usage.total), int(usage.used),
                                         round(float(usage.percent), 1)))
        if not volumes:
            if skipped:
                return CollectorResult.unavailable("No drive could be read (access was refused or the drives were not ready).")
            return CollectorResult.unavailable("Windows reported no readable drives.")
        if skipped:
            return CollectorResult.partial(tuple(volumes), f"{skipped} drive(s) could not be read and are not included.")
        return CollectorResult.ok(tuple(volumes))

    def _prime_processes(self) -> list:
        """List processes and start their CPU measurement; the values are read after the CPU sampling window."""
        primed = []
        try:
            for proc in self._ps.process_iter():
                try:
                    proc.cpu_percent(None)
                except Exception:  # noqa: BLE001
                    pass
                primed.append(proc)
        except Exception as exc:  # noqa: BLE001
            log.warning("process listing failed: %s", type(exc).__name__)
        return primed

    def _read_processes(self, primed: list) -> CollectorResult[ProcessSummary]:
        if not primed:
            return CollectorResult.unavailable("The list of running processes could not be read.")
        cores = None
        try:
            cores = self._ps.cpu_count(logical=True) or None
        except Exception:  # noqa: BLE001
            pass
        readings: list[ProcessReading] = []
        unreadable = 0
        for proc in primed:
            try:
                name = str(proc.name())
                pid = int(proc.pid)
            except Exception:  # noqa: BLE001 - process ended, or Windows refused
                unreadable += 1
                continue
            cpu = memory = None
            try:
                raw_cpu = proc.cpu_percent(None)
                cpu = round(float(raw_cpu) / cores, 1) if cores else round(float(raw_cpu), 1)  # same scale as total CPU
                memory = int(proc.memory_info().rss)
            except Exception:  # noqa: BLE001
                unreadable += 1
            readings.append(ProcessReading(pid, name, cpu, memory))
        readings.sort(key=lambda r: (r.memory_bytes is not None, r.memory_bytes or 0), reverse=True)
        summary = ProcessSummary(tuple(readings[: self._top_n]), len(readings), unreadable)
        limits = ("Only process names and IDs are read. Command lines are never read.",
                  "Windows does not let a standard account read details of some protected processes.")
        if unreadable:
            return CollectorResult.partial(summary, f"{unreadable} of {len(readings)} processes could not be fully read.", *limits)
        return CollectorResult.ok(summary, *limits)

    def _failure(self, what: str, exc: BaseException) -> CollectorResult:
        if _is_permission_error(self._ps, exc):
            return CollectorResult.permission_required(f"Windows did not allow reading {what} with the current permissions.")
        log.warning("could not read %s: %s", what, type(exc).__name__)
        return CollectorResult.unavailable(f"Could not read {what} ({type(exc).__name__}).")
