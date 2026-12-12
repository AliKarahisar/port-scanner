"""Adapters for the original main.py helper API."""

from time import monotonic

from .console import ConsoleReporter
from .engine import PortScanner
from .models import DEFAULT_WORKERS, PortResult, PortStatus, ScanConfig
from .probe import TcpProbe
from .progress import ProgressTracker
from .reports import TextReportWriter
from .services import ServiceResolver


class ScanProgress:
    def __init__(self, total, stream=None, clock=monotonic):
        self._tracker = ProgressTracker(total, clock)
        self._reporter = ConsoleReporter(stream)

    def update(self, completed, force=False, finished=False):
        self._reporter.update(self._tracker.snapshot(completed, finished), force=force)

    def open_port(self, port):
        self._reporter.on_result(PortResult(port, PortStatus.OPEN, ServiceResolver().resolve(port)))

    def close(self):
        self._reporter.close()


def check_port(target_ip, port, timeout, stopped):
    return TcpProbe().check(target_ip, port, timeout, stopped).status is PortStatus.OPEN


def run_scan(target_ip, ports=range(1, 65536), timeout=1.0, workers=DEFAULT_WORKERS):
    result = PortScanner().scan(
        target_ip, ScanConfig(timeout=timeout, workers=workers),
        ports=ports, observer=ConsoleReporter(),
    )
    return list(result.open_ports)


def save_ports(target, open_ports, directory=None):
    path = TextReportWriter(directory).write_ports(target, open_ports)
    print(f"Open port report saved: {path.resolve()}")
    return path
