"""Turns a system sample into a health status and findings, using fixed, documented thresholds (docs/HEALTH.md)."""
from __future__ import annotations

from dataclasses import dataclass, field

from cyberguard.collectors.system_collector import SystemSample, VolumeReading
from cyberguard.core.models import Confidence, Severity
from cyberguard.core.status import CollectorStatus

HEALTHY, WARNING, CRITICAL, UNAVAILABLE = "Healthy", "Warning", "Critical", "Unavailable"
_RANK = {HEALTHY: 0, WARNING: 1, CRITICAL: 2}


@dataclass(frozen=True)
class Thresholds:
    cpu_warning: float = 80.0
    cpu_critical: float = 95.0
    memory_warning: float = 80.0
    memory_critical: float = 92.0
    disk_warning: float = 85.0
    disk_critical: float = 95.0


DEFAULT_THRESHOLDS = Thresholds()


@dataclass(frozen=True)
class FindingDraft:
    module: str
    title: str
    description: str
    severity: Severity
    evidence: str
    recommendation: str
    confidence: Confidence
    limitations: str


@dataclass(frozen=True)
class SectionState:
    name: str  # CPU / Memory / Storage
    state: str  # Healthy / Warning / Critical / Unavailable / Permission required
    detail: str


@dataclass
class Evaluation:
    overall: str
    sections: list[SectionState] = field(default_factory=list)
    volume_states: dict[str, str] = field(default_factory=dict)
    findings: list[FindingDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # honest statements about what could not be read
    partial: bool = False  # CPU, memory or storage could not be read completely


def classify(value: float, warning: float, critical: float) -> str:
    if value >= critical:
        return CRITICAL
    if value >= warning:
        return WARNING
    return HEALTHY


def _severity(state: str) -> Severity:
    return Severity.HIGH if state == CRITICAL else Severity.MEDIUM


def _gb(num_bytes: int) -> str:
    return f"{num_bytes / 1024 ** 3:.1f} GB"


def volume_state(volume: VolumeReading, t: Thresholds = DEFAULT_THRESHOLDS) -> str:
    return classify(volume.percent, t.disk_warning, t.disk_critical)


def evaluate(sample: SystemSample, thresholds: Thresholds = DEFAULT_THRESHOLDS) -> Evaluation:
    t = thresholds
    result = Evaluation(overall=UNAVAILABLE)
    states: list[str] = []

    def unreadable(name: str, res) -> None:
        label = "Permission required" if res.status is CollectorStatus.PERMISSION_REQUIRED else UNAVAILABLE
        result.sections.append(SectionState(name, label, res.message))
        result.notes.append(f"{name}: {res.message}")
        result.partial = True

    # CPU
    cpu = sample.cpu
    if cpu.status.has_data and cpu.data is not None:
        state = classify(cpu.data.percent, t.cpu_warning, t.cpu_critical)
        states.append(state)
        result.sections.append(SectionState("CPU", state, f"{cpu.data.percent:.1f}% average"))
        if state != HEALTHY:
            limit = t.cpu_critical if state == CRITICAL else t.cpu_warning
            result.findings.append(FindingDraft(
                "System Health", "High CPU usage",
                "The processor was busy during the measurement.",
                _severity(state), f"CPU averaged {cpu.data.percent:.1f}% over {cpu.data.samples} readings (limit {limit:.0f}%).",
                "Look at the busiest processes on this page and close applications you do not need. If it stays high while the "
                "computer is idle, check what is running and consider a malware scan with your security software.",
                Confidence.MEDIUM,
                "Short measurement of about " f"{int(cpu.data.samples * cpu.data.interval_seconds)} seconds; a busy moment is not proof of a problem.",
            ))
    else:
        unreadable("CPU", cpu)

    # Memory
    mem = sample.memory
    if mem.status.has_data and mem.data is not None:
        state = classify(mem.data.percent, t.memory_warning, t.memory_critical)
        states.append(state)
        result.sections.append(SectionState("Memory", state, f"{mem.data.percent:.1f}% in use"))
        if state != HEALTHY:
            limit = t.memory_critical if state == CRITICAL else t.memory_warning
            result.findings.append(FindingDraft(
                "System Health", "High memory usage",
                "Most of the installed memory (RAM) is in use.",
                _severity(state), f"Memory in use: {mem.data.percent:.1f}% ({_gb(mem.data.used)} of {_gb(mem.data.total)}; limit {limit:.0f}%).",
                "Close applications and browser tabs you do not need. If this is common for you, adding memory may help.",
                Confidence.MEDIUM,
                "A single reading; Windows also uses free memory as cache, so high use is not always a problem.",
            ))
    else:
        unreadable("Memory", mem)

    # Storage
    stor = sample.storage
    if stor.status.has_data and stor.data:
        worst = HEALTHY
        for vol in stor.data:
            state = volume_state(vol, t)
            result.volume_states[vol.mount] = state
            if _RANK[state] > _RANK[worst]:
                worst = state
            if state != HEALTHY:
                limit = t.disk_critical if state == CRITICAL else t.disk_warning
                result.findings.append(FindingDraft(
                    "System Health", f"Low free space on {vol.mount}",
                    "The drive is nearly full.",
                    _severity(state),
                    f"{vol.mount} is {vol.percent:.1f}% full ({_gb(vol.used)} of {_gb(vol.total)}; limit {limit:.0f}%).",
                    "Free space by removing files you no longer need (Windows Storage settings can show what takes space). "
                    "CyberGuard does not delete anything.",
                    Confidence.HIGH,
                    "Reflects the moment of the check; only drives Windows reported as ready are included.",
                ))
        states.append(worst)
        result.sections.append(SectionState("Storage", worst, f"{len(stor.data)} drive(s) checked"))
        if stor.status is CollectorStatus.PARTIAL:
            result.notes.append(f"Storage: {stor.message}")
            result.partial = True
    else:
        unreadable("Storage", stor)

    if sample.processes.message:
        result.notes.append(f"Processes: {sample.processes.message}")
    elif not sample.processes.status.has_data:
        result.notes.append("Processes: the process list could not be read.")

    if states:
        result.overall = max(states, key=lambda s: _RANK[s])
    result.findings.sort(key=lambda f: f.severity.rank, reverse=True)
    return result
