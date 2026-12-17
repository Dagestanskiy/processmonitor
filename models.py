
from dataclasses import dataclass


@dataclass(slots=True)
class ProcessInfo:
    """Информация об одном процессе операционной системы."""

    pid: int
    name: str
    ppid: int | None
    parent_name: str | None
    exe: str | None

    cpu_percent: float | None
    memory_percent: float | None
    memory_rss: int | None

    create_time: float | None
    status: str | None

    network_ips: tuple[str, ...]
    network_available: bool

    collected_at: float


@dataclass(slots=True)
class AnalysisResult:
    """Результат проверки процесса по правилам R1–R5."""

    pid: int
    process_name: str
    score: int
    suspicious: bool
    triggered_rules: tuple[str, ...]
    reasons: tuple[str, ...]
    analyzed_at: float

    # Время создания процесса: вместе с PID однозначно определяет процесс
    # даже после повторного использования PID.
    create_time: float | None = None
