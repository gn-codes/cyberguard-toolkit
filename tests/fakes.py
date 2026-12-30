"""A stand-in for psutil so the collector logic can be tested without a real machine."""
from types import SimpleNamespace


class AccessDenied(Exception):
    pass


class NoSuchProcess(Exception):
    pass


class FakeProc:
    def __init__(self, pid, name, cpu=0.0, rss=1_000_000, deny=False, gone=False):
        self.pid, self._name, self._cpu, self._rss, self._deny, self._gone = pid, name, cpu, rss, deny, gone

    def name(self):
        if self._gone:
            raise NoSuchProcess()
        return self._name

    def cpu_percent(self, interval=None):
        if self._deny:
            raise AccessDenied()
        return self._cpu

    def memory_info(self):
        if self._deny:
            raise AccessDenied()
        return SimpleNamespace(rss=self._rss)


class FakePsutil:
    AccessDenied = AccessDenied
    NoSuchProcess = NoSuchProcess

    def __init__(self, cpu=(10.0, 10.0, 10.0, 10.0), mem_total=8 * 1024 ** 3, mem_available=4 * 1024 ** 3, mem_percent=50.0,
                 partitions=None, usages=None, procs=None, cores=4):
        self._cpu = list(cpu)
        self.mem = SimpleNamespace(total=mem_total, available=mem_available, percent=mem_percent)
        self.parts = partitions if partitions is not None else [SimpleNamespace(mountpoint="C:\\", fstype="NTFS", opts="rw,fixed")]
        self.usages = usages if usages is not None else {"C:\\": SimpleNamespace(total=500 * 1024 ** 3, used=100 * 1024 ** 3, percent=20.0)}
        self.procs = procs if procs is not None else [FakeProc(4, "System", rss=50_000_000), FakeProc(100, "app.exe", cpu=8.0, rss=300_000_000)]
        self.cores = cores
        self.fail = {}  # method name -> exception to raise

    def _maybe(self, name):
        if name in self.fail:
            raise self.fail[name]

    def cpu_count(self, logical=True):
        self._maybe("cpu_count")
        return self.cores

    def cpu_percent(self, interval=None):
        self._maybe("cpu_percent")
        return self._cpu.pop(0) if self._cpu else 0.0

    def virtual_memory(self):
        self._maybe("virtual_memory")
        return self.mem

    def disk_partitions(self, all=False):
        self._maybe("disk_partitions")
        return self.parts

    def disk_usage(self, path):
        self._maybe("disk_usage")
        value = self.usages[path]
        if isinstance(value, Exception):
            raise value
        return value

    def process_iter(self, *a, **k):
        self._maybe("process_iter")
        return iter(self.procs)


def part(mount, fstype="NTFS", opts="rw,fixed"):
    return SimpleNamespace(mountpoint=mount, fstype=fstype, opts=opts)


def usage(total_gb, percent):
    total = total_gb * 1024 ** 3
    return SimpleNamespace(total=total, used=int(total * percent / 100), percent=percent)
