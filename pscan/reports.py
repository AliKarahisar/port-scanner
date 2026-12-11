"""TXT report persistence, independent of console presentation."""

from datetime import datetime
from pathlib import Path
import re

from .models import ScanResult


class TextReportWriter:
    def __init__(self, directory=None, clock=datetime.now):
        self._directory = directory
        self._clock = clock

    def write(self, target: str, result: ScanResult) -> Path:
        return self.write_ports(target, result.open_ports)

    def write_ports(self, target, open_ports) -> Path:
        directory = Path.cwd() if self._directory is None else Path(self._directory)
        safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", target)[:100] or "target"
        timestamp = self._clock().strftime("%Y%m%d-%H%M%S-%f")
        path = directory / f"openPorts-{safe_target}-{timestamp}.txt"
        with path.open("x", encoding="utf-8") as report:
            for port in open_ports:
                report.write(f"{port}\n")
        return path
