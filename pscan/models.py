"""Immutable scan settings and results shared by the application layers."""

from dataclasses import dataclass
from enum import Enum
import math
from typing import Optional, Tuple

DEFAULT_WORKERS = 100
MAX_WORKERS = 1024


def validate_port(port: int) -> None:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Ports must be between 1 and 65535")


@dataclass(frozen=True)
class ScanConfig:
    start_port: int = 1
    end_port: int = 65535
    timeout: float = 1.0
    workers: int = DEFAULT_WORKERS
    service_detection: bool = False
    banner_timeout: float = 2.0

    def __post_init__(self):
        if (type(self.start_port) is not int or type(self.end_port) is not int
                or not 1 <= self.start_port <= self.end_port <= 65535):
            raise ValueError("Port range must satisfy 1 <= start-port <= end-port <= 65535")
        if (isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float))
                or not math.isfinite(self.timeout) or self.timeout <= 0):
            raise ValueError("Timeout must be a finite positive number")
        if type(self.workers) is not int or not 1 <= self.workers <= MAX_WORKERS:
            raise ValueError(f"Workers must be an integer between 1 and {MAX_WORKERS}")
        if type(self.service_detection) is not bool:
            raise ValueError("Service detection must be a boolean")
        if (isinstance(self.banner_timeout, bool) or not isinstance(self.banner_timeout, (int, float))
                or not math.isfinite(self.banner_timeout) or self.banner_timeout <= 0):
            raise ValueError("Banner timeout must be a finite positive number")

    @property
    def ports(self) -> range:
        return range(self.start_port, self.end_port + 1)


class PortStatus(Enum):
    OPEN = "open"
    REFUSED = "refused"
    TIMED_OUT = "timed_out"
    UNREACHABLE = "unreachable"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class ServiceDetection:
    """Self-reported banner information; None service means no identification."""

    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None


@dataclass(frozen=True)
class PortResult:
    port: int
    status: PortStatus
    service_hint: Optional[str] = None
    detection: Optional[ServiceDetection] = None


class ScanStatus(Enum):
    COMPLETED = "completed"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class ScanResult:
    target_ip: str
    config: ScanConfig
    ports: Tuple[PortResult, ...]
    elapsed: float
    status: ScanStatus = ScanStatus.COMPLETED

    @property
    def open_ports(self) -> Tuple[int, ...]:
        return tuple(result.port for result in self.ports if result.status is PortStatus.OPEN)

    @property
    def completed(self) -> int:
        return sum(result.status is not PortStatus.CANCELLED for result in self.ports)


@dataclass(frozen=True)
class ProgressSnapshot:
    completed: int
    total: Optional[int]
    elapsed: float
    percentage: Optional[float]
    eta_seconds: Optional[int]
