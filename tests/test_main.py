import contextlib
import errno
import io
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from threading import Barrier, Event, Lock
import unittest
from unittest.mock import MagicMock, patch

import main as scanner


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        for redirect in (contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)

    def fake_connection(self, result=0, error=None):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.connect_ex.return_value = result
        connection.connect_ex.side_effect = error
        return connection

    def test_only_successful_tcp_connections_are_open(self):
        outcomes = [0, errno.ECONNREFUSED, errno.ETIMEDOUT, errno.EHOSTUNREACH, 10061]
        connections = [self.fake_connection(result=value) for value in outcomes]
        with patch.object(scanner.socket, "socket", side_effect=connections):
            result = scanner.run_scan("192.0.2.1", range(80, 85), timeout=0.25, workers=1)
        self.assertEqual(result, [80])
        self.assertIn("0.0% | Scanned: 0/5 | ETA: --:--:--", self.stdout.getvalue())
        self.assertIn("100.0% | Scanned: 5/5 | ETA: 00:00:00", self.stdout.getvalue())
        for port, connection in zip(range(80, 85), connections):
            connection.connect_ex.assert_called_once_with(("192.0.2.1", port))
            connection.settimeout.assert_called_once_with(0.25)
            connection.bind.assert_not_called()
            connection.__exit__.assert_called_once()

    def test_expected_connection_exceptions_are_not_open(self):
        for error in (socket.timeout(), ConnectionRefusedError(errno.ECONNREFUSED, "refused")):
            with self.subTest(error=error):
                connection = self.fake_connection(error=error)
                with patch.object(scanner.socket, "socket", return_value=connection):
                    self.assertEqual(scanner.run_scan("192.0.2.1", [80]), [])
                connection.__exit__.assert_called_once()

    def test_resource_errors_abort_instead_of_producing_false_results(self):
        for connection in (
            self.fake_connection(result=errno.EMFILE),
            self.fake_connection(error=OSError(errno.EMFILE, "too many files")),
        ):
            with patch.object(scanner.socket, "socket", return_value=connection):
                with self.assertRaises(OSError):
                    scanner.run_scan("192.0.2.1", [80])
            connection.__exit__.assert_called_once()

    def test_interrupt_propagates_and_closes_socket(self):
        connection = self.fake_connection(error=KeyboardInterrupt())
        with patch.object(scanner.socket, "socket", return_value=connection):
            with self.assertRaises(KeyboardInterrupt):
                scanner.run_scan("192.0.2.1", [80])
        connection.__exit__.assert_called_once()

        self.assertIn("Scanned: 0/1", self.stdout.getvalue())
        self.assertNotIn("100.0%", self.stdout.getvalue())

    def test_default_scan_includes_both_port_boundaries(self):
        attempted = []

        class Connection:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def settimeout(self, value):
                pass

            def connect_ex(self, address):
                attempted.append(address[1])
                return 0 if address[1] in (1, 65535) else errno.ECONNREFUSED

        with patch.object(scanner.socket, "socket", return_value=Connection()):
            self.assertEqual(scanner.run_scan("192.0.2.1"), [1, 65535])
        self.assertEqual(sorted(attempted), list(range(1, 65536)))

    def test_scan_results_do_not_leak_between_runs(self):
        connection = self.fake_connection()
        connection.connect_ex.side_effect = [0, errno.ECONNREFUSED]
        with patch.object(scanner.socket, "socket", return_value=connection):
            self.assertEqual(scanner.run_scan("192.0.2.1", [80]), [80])
            self.assertEqual(scanner.run_scan("192.0.2.1", [80]), [])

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
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(SystemExit) as raised:
                scanner.parse_args(args)
            self.assertEqual(raised.exception.code, 2)

    def test_dns_failure_is_handled_without_scanning(self):
        with patch.object(scanner, "show_banner"), \
                patch.object(scanner.socket, "gethostbyname", side_effect=socket.gaierror("bad host")), \
                patch.object(scanner, "run_scan") as scan, \
                patch.object(scanner, "save_ports") as save:
            self.assertEqual(scanner.main(["invalid.example"]), 1)
        scan.assert_not_called()
        save.assert_not_called()
        self.assertIn("Hostname could not be resolved", self.stderr.getvalue())

    def test_cancel_returns_130_without_saving(self):
        with patch.object(scanner, "show_banner"), \
                patch.object(scanner.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(scanner, "run_scan", side_effect=KeyboardInterrupt()), \
                patch.object(scanner, "save_ports") as save:
            self.assertEqual(scanner.main(["localhost"]), 130)
        save.assert_not_called()

    def test_report_failure_is_reported_distinctly(self):
        with patch.object(scanner, "show_banner"), \
                patch.object(scanner.socket, "gethostbyname", return_value="127.0.0.1"), \
                patch.object(scanner, "run_scan", return_value=[80]), \
                patch.object(scanner, "save_ports", side_effect=PermissionError("read-only")):
            self.assertEqual(scanner.main(["localhost"]), 1)
        self.assertIn("Could not save report", self.stderr.getvalue())

    def test_interactive_mode_and_inclusive_custom_range(self):
        with patch.object(scanner, "show_banner"), \
                patch("builtins.input", return_value=" localhost "), \
                patch.object(scanner.socket, "gethostbyname", return_value="127.0.0.1") as resolve, \
                patch.object(scanner, "run_scan", return_value=[65535]) as scan, \
                patch.object(scanner, "save_ports") as save:
            self.assertEqual(scanner.main(["--start-port", "65535", "--workers", "7"]), 0)
        resolve.assert_called_once_with("localhost")
        scan.assert_called_once_with("127.0.0.1", range(65535, 65536), 1.0, 7)
        save.assert_called_once_with("localhost", [65535])

    def test_report_is_portable_and_stays_in_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = scanner.save_ports('../../bad:host\\name?*', [22, 443], directory)
            self.assertEqual(path.parent, Path(directory))
            self.assertRegex(path.name, r"^openPorts-[A-Za-z0-9._-]+\.txt$")
            self.assertEqual(path.read_text(), "22\n443\n")
            empty_path = scanner.save_ports("localhost", [], directory)
            self.assertEqual(empty_path.read_text(), "")

    def test_missing_optional_dependencies_use_plain_banner(self):
        with patch.dict(sys.modules, {"pyfiglet": None}):
            scanner.show_banner()
        self.assertEqual(self.stdout.getvalue().strip(), "PScan")

    def test_import_has_no_interactive_side_effects(self):
        process = subprocess.run(
            [sys.executable, "-c", "import main"],
            cwd=Path(scanner.__file__).parent,
            input="", capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, "")

    def test_real_loopback_open_and_non_listening_ports(self):
        with socket.socket() as listener, socket.socket() as non_listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            non_listener.bind(("127.0.0.1", 0))
            open_port = listener.getsockname()[1]
            closed_port = non_listener.getsockname()[1]
            result = scanner.run_scan("127.0.0.1", [open_port, closed_port], timeout=0.5)
        self.assertEqual(result, [open_port])

    def test_cli_writes_report_for_real_local_listener(self):
        with socket.socket() as listener, tempfile.TemporaryDirectory() as directory:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            process = subprocess.run(
                [sys.executable, str(Path(scanner.__file__).resolve()), "127.0.0.1",
                 "--start-port", str(port), "--end-port", str(port), "--timeout", "0.5",
                 "--workers", "2"],
                cwd=directory, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            reports = list(Path(directory).glob("openPorts-*.txt"))
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0].read_text(), f"{port}\n")
            self.assertIn("Total open ports: 1", process.stdout)
            self.assertIn("Maximum concurrent connections: 2", process.stdout)
            self.assertIn("100.0% | Scanned: 1/1 | ETA: 00:00:00", process.stdout)

    def test_connections_overlap_without_exceeding_worker_limit(self):
        for workers in (1, 3):
            with self.subTest(workers=workers):
                barrier = Barrier(workers, timeout=5)
                lock = Lock()
                active = peak = closed = 0

                class Connection:
                    def __enter__(self):
                        nonlocal active, peak
                        with lock:
                            active += 1
                            peak = max(peak, active)
                        return self

                    def __exit__(self, *args):
                        nonlocal active, closed
                        with lock:
                            active -= 1
                            closed += 1

                    def settimeout(self, value):
                        pass

                    def connect_ex(self, address):
                        # A sequential implementation cannot pass with workers=3.
                        barrier.wait()
                        return 0

                with patch.object(scanner.socket, "socket", side_effect=lambda *args: Connection()):
                    result = scanner.run_scan("192.0.2.1", range(85, 79, -1), workers=workers)
                self.assertEqual(result, list(range(80, 86)))
                self.assertEqual(peak, workers)
                self.assertEqual(active, 0)
                self.assertEqual(closed, 6)

    def test_main_thread_interrupt_limits_work_and_closes_active_sockets(self):
        started = Event()
        release = Event()
        lock = Lock()
        consumed = []
        active = closed = 0

        class Connection:
            def __enter__(self):
                nonlocal active
                with lock:
                    active += 1
                    if active == 2:
                        started.set()
                return self

            def __exit__(self, *args):
                nonlocal closed
                with lock:
                    closed += 1

            def settimeout(self, value):
                pass

            def connect_ex(self, address):
                if not release.wait(5):
                    raise AssertionError("Test did not release active connections")
                return errno.ETIMEDOUT

        def ports():
            for port in range(1, 65536):
                consumed.append(port)
                yield port

        def interrupt_wait(*args, **kwargs):
            try:
                self.assertTrue(started.wait(5))
                raise KeyboardInterrupt()
            finally:
                release.set()

        with patch.object(scanner.socket, "socket", side_effect=lambda *args: Connection()), \
                patch.object(scanner, "wait", side_effect=interrupt_wait):
            with self.assertRaises(KeyboardInterrupt):
                scanner.run_scan("192.0.2.1", ports(), workers=2)
        self.assertEqual(consumed, [1, 2])
        self.assertEqual(closed, 2)

    def test_worker_failure_stops_scheduling(self):
        consumed = []

        def ports():
            for port in range(80, 100):
                consumed.append(port)
                yield port

        connection = self.fake_connection(result=errno.EMFILE)
        with patch.object(scanner.socket, "socket", return_value=connection):
            with self.assertRaises(OSError):
                scanner.run_scan("192.0.2.1", ports(), workers=1)
        self.assertEqual(consumed, [80])
        connection.__exit__.assert_called_once()

    def test_worker_defaults_and_direct_api_validation(self):
        self.assertEqual(scanner.parse_args([]).workers, 100)
        self.assertEqual(scanner.parse_args(["--workers", "1024"]).workers, 1024)
        with patch.object(scanner.socket, "socket") as socket_factory:
            for workers in (0, -1, 1025, 1.5, True):
                with self.subTest(workers=workers), self.assertRaises(ValueError):
                    scanner.run_scan("192.0.2.1", [80], workers=workers)
            self.assertEqual(scanner.run_scan("192.0.2.1", [], workers=2), [])
        socket_factory.assert_not_called()


class ProgressTests(unittest.TestCase):
    def test_percentage_and_eta_use_completed_ports_and_elapsed_time(self):
        output = io.StringIO()
        with patch.object(scanner, "monotonic", side_effect=[100, 100, 110, 120]):
            progress = scanner.ScanProgress(100, output)
            progress.update(0)
            progress.update(25)
            progress.update(100, force=True, finished=True)
        self.assertEqual(output.getvalue().splitlines(), [
            "[Progress] 0.0% | Scanned: 0/100 | ETA: --:--:--",
            "[Progress] 25.0% | Scanned: 25/100 | ETA: 00:00:30",
            "[Progress] 100.0% | Scanned: 100/100 | ETA: 00:00:00",
        ])

    def test_redirected_output_is_throttled_but_final_update_is_immediate(self):
        output = io.StringIO()
        with patch.object(scanner, "monotonic", side_effect=[0, 0, 0.5, 1, 1]):
            progress = scanner.ScanProgress(10, output)
            progress.update(0)
            progress.update(1)
            progress.update(2)
            progress.update(10, force=True, finished=True)
        self.assertEqual(len(output.getvalue().splitlines()), 3)
        self.assertNotIn("Scanned: 1/10", output.getvalue())
        self.assertIn("Scanned: 2/10", output.getvalue())
        self.assertNotIn("\r", output.getvalue())

    def test_terminal_redraw_preserves_open_port_lines_and_ends_with_newline(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        output = Terminal()
        with patch.object(scanner, "monotonic", return_value=0):
            progress = scanner.ScanProgress(1, output)
            progress.update(0)
            progress.open_port(443)
            progress.update(1, force=True, finished=True)
            progress.close()
        self.assertIn("\r[Progress]", output.getvalue())
        self.assertIn("\r[Open Port]: 443\n\r[Progress] 100.0%", output.getvalue())
        self.assertTrue(output.getvalue().endswith("ETA: 00:00:00\n"))

    def test_empty_input_and_zero_elapsed_time_do_not_divide_by_zero(self):
        output = io.StringIO()
        with patch.object(scanner, "monotonic", return_value=0):
            scanner.ScanProgress(0, output).update(0, finished=True)
            scanner.ScanProgress(2, output).update(1)
        self.assertIn("100.0% | Scanned: 0/0 | ETA: 00:00:00", output.getvalue())
        self.assertIn("50.0% | Scanned: 1/2 | ETA: --:--:--", output.getvalue())

    def test_nearly_complete_scan_does_not_round_up_to_100_percent(self):
        output = io.StringIO()
        with patch.object(scanner, "monotonic", side_effect=[0, 10]):
            scanner.ScanProgress(65535, output).update(65534)
        self.assertIn("99.9% | Scanned: 65534/65535 | ETA: 00:00:01", output.getvalue())

    def test_unknown_total_is_available_only_when_iterator_finishes(self):
        output = io.StringIO()
        with patch.object(scanner, "monotonic", side_effect=[0, 1, 2]):
            progress = scanner.ScanProgress(None, output)
            progress.update(2)
            progress.update(3, force=True, finished=True)
        self.assertIn("--.-% | Scanned: 2/? | ETA: --:--:--", output.getvalue())
        self.assertIn("100.0% | Scanned: 3/3 | ETA: 00:00:00", output.getvalue())


if __name__ == "__main__":
    unittest.main()
