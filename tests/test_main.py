import contextlib
import io
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import ANY, patch

from pscan import cli, reports
from pscan.models import PortResult, PortStatus, ScanConfig, ScanResult

ROOT = Path(__file__).resolve().parents[1]


def scan_result(port):
    return ScanResult("127.0.0.1", ScanConfig(), (PortResult(port, PortStatus.OPEN),), 0.1)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        for redirect in (contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)

    def test_invalid_arguments_are_rejected(self):
        cases = [
            ["--start-port", "0"],
            ["--end-port", "65536"],
            ["--start-port", "100", "--end-port", "99"],
            ["--timeout", "0"],
            ["--timeout", "-1"],
            ["--timeout", "nan"],
            ["--timeout", "inf"],
            ["--workers", "0"],
            ["--workers", "-1"],
            ["--workers", "1.5"],
            ["--workers", "1025"],
            ["--banner-timeout", "0"],
            ["--banner-timeout", "nan"],
            ["--banner-timeout", "inf"],
            ["--output-format", "xml"],
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(SystemExit) as raised:
                cli.parse_args(args)
            self.assertEqual(raised.exception.code, 2)

    def test_dns_failure_is_handled_without_scanning(self):
        with patch.object(cli, "show_banner"), \
                patch.object(cli.socket, "gethostbyname", side_effect=socket.gaierror("bad host")), \
                patch.object(cli.PortScanner, "scan") as scan, \
                patch.object(reports.TextReportWriter, "write", return_value=Path("report.txt")) as save:
            self.assertEqual(cli.main(["invalid.example"]), 1)
        scan.assert_not_called()
        save.assert_not_called()
        self.assertIn("Hostname could not be resolved", self.stderr.getvalue())

    def test_cancel_returns_130_without_saving(self):
        with patch.object(cli, "show_banner"), \
                patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(cli.PortScanner, "scan", side_effect=KeyboardInterrupt()), \
                patch.object(reports.TextReportWriter, "write", return_value=Path("report.txt")) as save:
            self.assertEqual(cli.main(["localhost"]), 130)
        save.assert_not_called()

    def test_report_failure_is_reported_distinctly(self):
        with patch.object(cli, "show_banner"), \
                patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(cli.PortScanner, "scan", return_value=scan_result(80)), \
                patch.object(reports.TextReportWriter, "write", side_effect=PermissionError("read-only")):
            self.assertEqual(cli.main(["localhost"]), 1)
        self.assertIn("Could not save report", self.stderr.getvalue())

    def test_interactive_mode_and_inclusive_custom_range(self):
        with patch.object(cli, "show_banner"), \
                patch("builtins.input", return_value=" localhost "), \
                patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1") as resolve, \
                patch.object(cli.PortScanner, "scan", return_value=scan_result(65535)) as scan, \
                patch.object(reports.TextReportWriter, "write", return_value=Path("report.txt")) as save:
            self.assertEqual(cli.main(["--start-port", "65535", "--workers", "7"]), 0)
        resolve.assert_called_once_with("localhost")
        scan.assert_called_once_with("127.0.0.1", ScanConfig(start_port=65535, workers=7), observer=ANY)
        save.assert_called_once_with("localhost", scan.return_value)

    def test_missing_optional_dependencies_use_plain_banner(self):
        with patch.dict(sys.modules, {"pyfiglet": None}):
            cli.show_banner()
        self.assertEqual(self.stdout.getvalue().strip(), "PScan")

    def test_scan_failure_returns_one_without_writing_report(self):
        with patch.object(cli, "show_banner"), \
                patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(cli.PortScanner, "scan", side_effect=OSError("socket failure")), \
                patch.object(reports.TextReportWriter, "write") as save:
            self.assertEqual(cli.main(["localhost"]), 1)
        save.assert_not_called()
        self.assertIn("Scan failed: socket failure", self.stderr.getvalue())

    def test_empty_input_and_eof_do_not_start_scan(self):
        with patch.object(cli, "show_banner"), patch.object(cli.PortScanner, "scan") as scan:
            self.assertEqual(cli.main([" "]), 1)
            with patch("builtins.input", side_effect=EOFError):
                self.assertEqual(cli.main([]), 1)
        scan.assert_not_called()

    def test_parsed_arguments_use_shared_configuration(self):
        args = cli.parse_args(["localhost", "--start-port", "80", "--end-port", "81",
                               "--timeout", "0.25", "--workers", "2"])
        self.assertEqual(args.config, ScanConfig(80, 81, 0.25, 2))

    def test_detection_flag_and_timeout_are_passed_with_hostname(self):
        with patch.object(cli, "show_banner"), \
                patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(cli.PortScanner, "scan", return_value=scan_result(443)) as scan, \
                patch.object(reports.TextReportWriter, "write", return_value=Path("report.txt")):
            self.assertEqual(cli.main(["example.test", "--service-detection", "--banner-timeout", "0.5"]), 0)
        scan.assert_called_once_with("127.0.0.1", ScanConfig(service_detection=True, banner_timeout=0.5),
                                     observer=ANY, server_name="example.test")

    def test_output_format_defaults_and_choices(self):
        self.assertEqual(cli.parse_args([]).output_format, "txt")
        for output_format in ("txt", "json", "csv"):
            self.assertEqual(cli.parse_args(["--output-format", output_format]).output_format, output_format)

    def test_selected_writer_and_write_failures_for_each_format(self):
        for output_format in ("txt", "json", "csv"):
            with self.subTest(output_format=output_format), \
                    patch.object(cli, "show_banner"), \
                    patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                    patch.object(cli.PortScanner, "scan", return_value=scan_result(443)), \
                    patch.object(cli, "create_report_writer") as factory:
                factory.return_value.write.side_effect = PermissionError("read-only")
                self.assertEqual(cli.main(["localhost", "--output-format", output_format]), 1)
                factory.assert_called_once_with(output_format)
                factory.return_value.write.assert_called_once()

    def test_cancel_does_not_create_writer_for_any_format(self):
        for output_format in ("txt", "json", "csv"):
            with self.subTest(output_format=output_format), \
                    patch.object(cli, "show_banner"), \
                    patch.object(cli.socket, "gethostbyname", return_value="127.0.0.1"), \
                    patch.object(cli.PortScanner, "scan", side_effect=KeyboardInterrupt()), \
                    patch.object(cli, "create_report_writer") as factory:
                self.assertEqual(cli.main(["localhost", "--output-format", output_format]), 130)
                factory.assert_not_called()

    def test_import_has_no_interactive_side_effects(self):
        process = subprocess.run(
            [sys.executable, "-c", "import main"],
            cwd=ROOT,
            input="", capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, "")

    def test_cli_writes_report_for_real_local_listener(self):
        with socket.socket() as listener, tempfile.TemporaryDirectory() as directory:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            process = subprocess.run(
                [sys.executable, str(ROOT / "main.py"), "127.0.0.1",
                 "--start-port", str(port), "--end-port", str(port), "--timeout", "0.5",
                 "--workers", "2"],
                cwd=directory, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            reports = list(Path(directory).glob("openPorts-*.txt"))
            self.assertEqual(len(reports), 1)
            self.assertIn(f"{port}/tcp open", reports[0].read_text())
            self.assertIn("Total open ports: 1", process.stdout)
            self.assertIn("Maximum concurrent connections: 2", process.stdout)
            self.assertIn("100.0% | Scanned: 1/1 | ETA: 00:00:00", process.stdout)
