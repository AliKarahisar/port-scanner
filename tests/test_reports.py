import contextlib
from datetime import datetime
import io
from pathlib import Path
import tempfile
import unittest

from pscan.models import PortResult, PortStatus, ScanConfig, ScanResult
from pscan.reports import TextReportWriter


class ReportTests(unittest.TestCase):
    def test_report_is_portable_and_writer_does_not_print(self):
        result = ScanResult("127.0.0.1", ScanConfig(), (
            PortResult(22, PortStatus.OPEN), PortResult(80, PortStatus.REFUSED),
            PortResult(443, PortStatus.OPEN),
        ), 1)
        now = datetime(2026, 12, 12, 12, 30, 15, 123456)
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(output):
            writer = TextReportWriter(directory, clock=lambda: now)
            path = writer.write('../../bad:host\\name?*', result)
            self.assertEqual(path.parent, Path(directory))
            self.assertRegex(path.name, r"^openPorts-[A-Za-z0-9._-]+-20261212-123015-123456\.txt$")
            self.assertEqual(path.read_text(), "22\n443\n")
            self.assertEqual(writer.write_ports("empty", []).read_text(), "")
            with self.assertRaises(FileExistsError):
                writer.write('../../bad:host\\name?*', result)
            self.assertEqual(path.read_text(), "22\n443\n")
        self.assertEqual(output.getvalue(), "")

    def test_write_failure_is_not_swallowed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                TextReportWriter(Path(directory) / "missing").write_ports("localhost", [80])
