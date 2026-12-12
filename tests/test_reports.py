import contextlib
import csv
from datetime import datetime
import io
import json
from pathlib import Path
import tempfile
import unittest

from pscan.models import PortResult, PortStatus, ScanConfig, ScanResult, ServiceDetection
from pscan.reports import CSV_FIELDS, REPORT_WRITERS, TextReportWriter, create_report_writer

NOW = datetime(2026, 12, 12, 12, 30, 15, 123456)


def sample_result():
    return ScanResult("127.0.0.1", ScanConfig(service_detection=True), (
        PortResult(443, PortStatus.OPEN, "https", ServiceDetection("https", "nginx", "1.24.0", "Server: nginx/1.24.0")),
        PortResult(80, PortStatus.REFUSED),
        PortResult(22, PortStatus.OPEN, "ssh", ServiceDetection("ssh", "OpenSSH", "9.6p1", "SSH-2.0-OpenSSH_9.6p1")),
        PortResult(8080, PortStatus.OPEN, "http-alt", ServiceDetection()),
        PortResult(9000, PortStatus.OPEN, None),
        PortResult(5432, PortStatus.OPEN, "postgresql", ServiceDetection("ssh", "customSSH")),
    ), 1.25)


class ReportTests(unittest.TestCase):
    def test_report_paths_are_portable_and_writers_do_not_print_or_overwrite(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(output):
            for output_format in REPORT_WRITERS:
                with self.subTest(output_format=output_format):
                    writer = create_report_writer(output_format, directory, clock=lambda: NOW)
                    path = writer.write('../../bad:host\\name?*', sample_result())
                    self.assertEqual(path.parent, Path(directory))
                    self.assertRegex(path.name, r"^openPorts-[A-Za-z0-9._-]+-20261212-123015-123456\." + output_format + "$")
                    original = path.read_bytes()
                    with self.assertRaises(FileExistsError):
                        writer.write('../../bad:host\\name?*', sample_result())
                    self.assertEqual(path.read_bytes(), original)
        self.assertEqual(output.getvalue(), "")

    def test_txt_contains_service_product_version_and_banner(self):
        with tempfile.TemporaryDirectory() as directory:
            text = TextReportWriter(directory, clock=lambda: NOW).write("localhost", sample_result()).read_text()
        self.assertIn("Target: localhost", text)
        self.assertIn("Scanned ports: 6", text)
        self.assertIn("Open ports: 5", text)
        self.assertIn("service=ssh | product=OpenSSH | version=9.6p1", text)
        self.assertIn("banner=SSH-2.0-OpenSSH_9.6p1", text)
        self.assertIn("service=https | product=nginx | version=1.24.0", text)
        self.assertIn("detection_status=unidentified | service=- | product=- | version=-", text)
        self.assertIn("detection_status=not_attempted", text)
        self.assertFalse(any(line.startswith("80/tcp open") for line in text.splitlines()))
        self.assertLess(text.index("22/tcp"), text.index("443/tcp"))

    def test_json_is_structured_and_keeps_hints_distinct_from_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = create_report_writer("json", directory, clock=lambda: NOW).write("localhost", sample_result())
            data = json.loads(path.read_text())
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["target_ip"], "127.0.0.1")
        self.assertEqual(data["generated_at"], NOW.isoformat())
        self.assertEqual(data["elapsed_seconds"], 1.25)
        self.assertEqual(data["ports_scanned"], 6)
        self.assertTrue(data["config"]["service_detection"])
        self.assertEqual([row["port"] for row in data["open_ports"]], [22, 443, 5432, 8080, 9000])
        mismatched, unknown, not_attempted = data["open_ports"][2:]
        self.assertEqual(mismatched["service_hint"], "postgresql")
        self.assertEqual(mismatched["service"], "ssh")
        self.assertIsNone(mismatched["version"])
        self.assertEqual(unknown["detection_status"], "unidentified")
        self.assertIsNone(unknown["service"])
        self.assertEqual(not_attempted["detection_status"], "not_attempted")
        self.assertIsNone(not_attempted["service_hint"])

    def test_csv_uses_same_fields_and_quotes_special_characters(self):
        banner = 'Server: example, "edition"\nsecond line – sürüm'
        result = ScanResult("127.0.0.1", ScanConfig(), (
            PortResult(80, PortStatus.OPEN, "http", ServiceDetection("http", "Example", "1.2", banner)),
        ), 1)
        with tempfile.TemporaryDirectory() as directory:
            path = create_report_writer("csv", directory).write('host,"özel"', result)
            with path.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames, list(CSV_FIELDS))
                rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], 'host,"özel"')
        self.assertEqual(rows[0]["banner"], banner)
        self.assertEqual(rows[0]["version"], "1.2")
        self.assertEqual(rows[0]["detection_status"], "identified")

    def test_csv_treats_remote_formula_like_values_as_text(self):
        result = ScanResult("127.0.0.1", ScanConfig(), (
            PortResult(80, PortStatus.OPEN, detection=ServiceDetection("http", "=1+1", "@version", " +SUM(1,2)")),
        ), 1)
        with tempfile.TemporaryDirectory() as directory:
            csv_path = create_report_writer("csv", directory).write("=target", result)
            row = list(csv.DictReader(io.StringIO(csv_path.read_text())))[0]
            data = json.loads(create_report_writer("json", directory).write("=target", result).read_text())
        self.assertEqual(row["target"], "'=target")
        self.assertEqual(row["product"], "'=1+1")
        self.assertEqual(row["version"], "'@version")
        self.assertEqual(row["banner"], "' +SUM(1,2)")
        self.assertEqual(data["open_ports"][0]["product"], "=1+1")

    def test_empty_scan_has_valid_output_in_each_format(self):
        result = ScanResult("127.0.0.1", ScanConfig(), (), 0)
        with tempfile.TemporaryDirectory() as directory:
            txt = create_report_writer("txt", directory).write("localhost", result).read_text()
            data = json.loads(create_report_writer("json", directory).write("localhost", result).read_text())
            csv_text = create_report_writer("csv", directory).write("localhost", result).read_text()
        self.assertIn("No open ports found.", txt)
        self.assertEqual(data["open_ports"], [])
        reader = csv.DictReader(io.StringIO(csv_text))
        self.assertEqual(reader.fieldnames, list(CSV_FIELDS))
        self.assertEqual(list(reader), [])

    def test_unknown_csv_fields_are_empty_not_guessed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = create_report_writer("csv", directory).write("localhost", sample_result())
            rows = list(csv.DictReader(io.StringIO(path.read_text())))
        self.assertEqual(rows[3]["detection_status"], "unidentified")
        self.assertEqual(rows[3]["service"], "")
        self.assertEqual(rows[4]["detection_status"], "not_attempted")
        self.assertEqual(rows[4]["version"], "")

    def test_legacy_numeric_writer_still_works(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TextReportWriter(directory)
            self.assertEqual(writer.write_ports("localhost", [22, 443]).read_text(), "22\n443\n")
            self.assertEqual(writer.write_ports("empty", []).read_text(), "")

    def test_write_failures_and_unsupported_format_are_not_swallowed(self):
        with tempfile.TemporaryDirectory() as directory:
            for output_format in REPORT_WRITERS:
                with self.subTest(output_format=output_format), self.assertRaises(FileNotFoundError):
                    create_report_writer(output_format, Path(directory) / "missing").write("localhost", sample_result())
        with self.assertRaises(ValueError):
            create_report_writer("xml")
