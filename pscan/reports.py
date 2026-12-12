"""Service-aware TXT, JSON and CSV reports, independent of console output."""

from abc import ABC, abstractmethod
import csv
from dataclasses import asdict
from datetime import datetime
import io
import json
from pathlib import Path
import re

from .models import PortStatus, ScanResult


PORT_FIELDS = (
    "port", "protocol", "status", "service_hint", "detection_status",
    "service", "product", "version", "banner",
)
CSV_FIELDS = ("target", "target_ip", "generated_at", "scan_status") + PORT_FIELDS


def report_data(target, result, generated_at):
    """Use the same field meanings and ordering for every output format."""
    rows = []
    for port in sorted(result.ports, key=lambda item: item.port):
        if port.status is not PortStatus.OPEN:
            continue
        detection = port.detection
        detection_status = "not_attempted"
        if detection is not None:
            detection_status = "identified" if detection.service else "unidentified"
        rows.append({
            "port": port.port,
            "protocol": "tcp",
            "status": port.status.value,
            "service_hint": port.service_hint,
            "detection_status": detection_status,
            "service": detection.service if detection else None,
            "product": detection.product if detection else None,
            "version": detection.version if detection else None,
            "banner": detection.banner if detection else None,
        })
    return {
        "schema_version": 1,
        "target": target,
        "target_ip": result.target_ip,
        "generated_at": generated_at.isoformat(),
        "scan_status": result.status.value,
        "elapsed_seconds": result.elapsed,
        "ports_scanned": result.completed,
        "config": asdict(result.config),
        "open_ports": rows,
    }


class ReportWriter(ABC):
    extension = ""

    def __init__(self, directory=None, clock=datetime.now):
        self._directory = directory
        self._clock = clock

    def _save(self, target, generated_at, content):
        directory = Path.cwd() if self._directory is None else Path(self._directory)
        safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", target)[:100] or "target"
        timestamp = generated_at.strftime("%Y%m%d-%H%M%S-%f")
        path = directory / f"openPorts-{safe_target}-{timestamp}.{self.extension}"
        with path.open("x", encoding="utf-8", newline="") as report:
            report.write(content)
        return path

    def write(self, target: str, result: ScanResult) -> Path:
        generated_at = self._clock()
        content = self.serialize(report_data(target, result, generated_at))
        return self._save(target, generated_at, content)

    @abstractmethod
    def serialize(self, data):
        """Return a complete report before opening the output file."""


def _plain(value):
    if value is None:
        return "-"
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in str(value))


class TextReportWriter(ReportWriter):
    extension = "txt"

    def serialize(self, data):
        lines = [
            "PScan report",
            f"Target: {_plain(data['target'])}",
            f"Resolved IP: {_plain(data['target_ip'])}",
            f"Generated at: {data['generated_at']}",
            f"Scan status: {data['scan_status']}",
            f"Elapsed seconds: {data['elapsed_seconds']}",
            f"Scanned ports: {data['ports_scanned']}",
            f"Open ports: {len(data['open_ports'])}",
            "Service hints are port-based; detected service/product/version are banner-reported.",
            "",
        ]
        for row in data["open_ports"]:
            lines.append(f"{row['port']}/tcp open | " + " | ".join(
                f"{field}={_plain(row[field])}"
                for field in ("service_hint", "detection_status", "service", "product", "version")
            ))
            if row["banner"] is not None:
                lines.append(f"  banner={_plain(row['banner'])}")
        if not data["open_ports"]:
            lines.append("No open ports found.")
        return "\n".join(lines) + "\n"

    def write_ports(self, target, open_ports) -> Path:
        """Preserve the original numeric-only helper API for existing callers."""
        return self._save(target, self._clock(), "".join(f"{port}\n" for port in open_ports))


class JsonReportWriter(ReportWriter):
    extension = "json"

    def serialize(self, data):
        return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _csv_value(value):
    # Banners and user-supplied hostnames may be opened in spreadsheet software.
    if isinstance(value, str) and (
        value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value
    return value


class CsvReportWriter(ReportWriter):
    extension = "csv"

    def serialize(self, data):
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        metadata = {field: data[field] for field in CSV_FIELDS if field not in PORT_FIELDS}
        for row in data["open_ports"]:
            writer.writerow({field: _csv_value(value) for field, value in {**metadata, **row}.items()})
        return stream.getvalue()


REPORT_WRITERS = {"txt": TextReportWriter, "json": JsonReportWriter, "csv": CsvReportWriter}


def create_report_writer(output_format="txt", directory=None, clock=datetime.now):
    try:
        writer = REPORT_WRITERS[output_format]
    except KeyError:
        raise ValueError(f"Unsupported output format: {output_format}") from None
    return writer(directory, clock)
