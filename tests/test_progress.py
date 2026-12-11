import io
import unittest

from pscan.console import ConsoleReporter
from pscan.models import PortResult, PortStatus
from pscan.progress import ProgressTracker


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class ProgressTests(unittest.TestCase):
    def test_percentage_and_eta_are_calculated_without_terminal(self):
        clock = Clock()
        tracker = ProgressTracker(100, clock)
        initial = tracker.snapshot(0)
        self.assertEqual(initial.percentage, 0)
        self.assertIsNone(initial.eta_seconds)
        clock.now = 10
        snapshot = tracker.snapshot(25)
        self.assertEqual((snapshot.completed, snapshot.total, snapshot.elapsed), (25, 100, 10))
        self.assertEqual((snapshot.percentage, snapshot.eta_seconds), (25, 30))
        self.assertEqual(tracker.snapshot(100, finished=True).eta_seconds, 0)

    def test_empty_and_zero_elapsed_and_nearly_complete_scans(self):
        clock = Clock()
        self.assertEqual(ProgressTracker(0, clock).snapshot(0).percentage, 100)
        self.assertIsNone(ProgressTracker(2, clock).snapshot(1).eta_seconds)
        tracker = ProgressTracker(65535, clock)
        clock.now = 10
        snapshot = tracker.snapshot(65534)
        self.assertEqual(snapshot.percentage, 99.9)
        self.assertEqual(snapshot.eta_seconds, 1)

    def test_unknown_total_remains_unknown_until_completion(self):
        tracker = ProgressTracker(None, Clock())
        self.assertIsNone(tracker.snapshot(2).percentage)
        final = tracker.snapshot(3, finished=True)
        self.assertEqual((final.total, final.percentage, final.eta_seconds), (3, 100, 0))

    def test_redirected_output_preserves_format_and_throttles_updates(self):
        output, clock = io.StringIO(), Clock()
        tracker, reporter = ProgressTracker(100, clock), ConsoleReporter(output)
        reporter.update(tracker.snapshot(0))
        clock.now = 0.5
        reporter.update(tracker.snapshot(1))
        clock.now = 10
        reporter.update(tracker.snapshot(25))
        reporter.update(tracker.snapshot(100, finished=True), force=True)
        self.assertEqual(output.getvalue().splitlines(), [
            "[Progress] 0.0% | Scanned: 0/100 | ETA: --:--:--",
            "[Progress] 25.0% | Scanned: 25/100 | ETA: 00:00:30",
            "[Progress] 100.0% | Scanned: 100/100 | ETA: 00:00:00",
        ])

    def test_terminal_keeps_open_port_lines_and_closes_cleanly(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        output, clock = Terminal(), Clock()
        tracker, reporter = ProgressTracker(1, clock), ConsoleReporter(output)
        reporter.update(tracker.snapshot(0))
        reporter.on_result(PortResult(443, PortStatus.OPEN))
        reporter.update(tracker.snapshot(1, finished=True), force=True)
        reporter.close()
        self.assertIn("\r[Open Port]: 443\n\r[Progress] 100.0%", output.getvalue())
        self.assertTrue(output.getvalue().endswith("ETA: 00:00:00\n"))

    def test_non_open_ports_are_not_printed(self):
        output = io.StringIO()
        reporter = ConsoleReporter(output)
        for status in PortStatus:
            if status is not PortStatus.OPEN:
                reporter.on_result(PortResult(443, status))
        self.assertEqual(output.getvalue(), "")
