import contextlib
import errno
import io
from threading import Barrier, Event, Lock, get_ident
import unittest
from unittest.mock import patch

from pscan import engine
from pscan.engine import PortScanner
from pscan.models import PortResult, PortStatus, ScanConfig, ScanStatus


class FakeProbe:
    def __init__(self, check=None):
        self._check = check
        self.attempted = []

    def check(self, target_ip, port, timeout, stopped):
        self.attempted.append(port)
        if self._check is not None:
            return self._check(port, stopped)
        return PortResult(port, PortStatus.OPEN)


class Observer:
    def __init__(self):
        self.snapshots = []
        self.results = []
        self.threads = set()
        self.closed = False

    def update(self, snapshot, force=False):
        self.snapshots.append(snapshot)
        self.threads.add(get_ident())

    def on_result(self, result):
        self.results.append(result)
        self.threads.add(get_ident())

    def close(self):
        self.closed = True


class EngineTests(unittest.TestCase):
    def test_engine_is_silent_and_counts_all_finished_statuses(self):
        statuses = [PortStatus.OPEN, PortStatus.REFUSED, PortStatus.TIMED_OUT, PortStatus.UNREACHABLE]
        probe = FakeProbe(lambda port, stop: PortResult(port, statuses[port - 80]))
        observer = Observer()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = PortScanner(probe).scan("192.0.2.1", ScanConfig(80, 83), observer=observer)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(result.open_ports, (80,))
        self.assertEqual(result.completed, 4)
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertEqual(observer.snapshots[0].completed, 0)
        self.assertEqual(observer.snapshots[-1].completed, 4)
        self.assertEqual(observer.snapshots[-1].percentage, 100)
        self.assertEqual(observer.threads, {get_ident()})
        self.assertTrue(observer.closed)

    def test_default_scan_includes_both_port_boundaries(self):
        probe = FakeProbe(lambda port, stop: PortResult(
            port, PortStatus.OPEN if port in (1, 65535) else PortStatus.REFUSED,
        ))
        result = PortScanner(probe).scan("192.0.2.1", ScanConfig())
        self.assertEqual(result.open_ports, (1, 65535))
        self.assertEqual(sorted(probe.attempted), list(range(1, 65536)))

    def test_results_are_sorted_and_connections_overlap_within_limit(self):
        for workers in (1, 3):
            with self.subTest(workers=workers):
                barrier, lock = Barrier(workers, timeout=5), Lock()
                active = peak = 0

                def check(port, stopped):
                    nonlocal active, peak
                    with lock:
                        active += 1
                        peak = max(peak, active)
                    try:
                        barrier.wait()
                        return PortResult(port, PortStatus.OPEN)
                    finally:
                        with lock:
                            active -= 1

                result = PortScanner(FakeProbe(check)).scan(
                    "192.0.2.1", ScanConfig(workers=workers), ports=range(85, 79, -1),
                )
                self.assertEqual(result.open_ports, tuple(range(80, 86)))
                self.assertEqual(peak, workers)
                self.assertEqual(active, 0)

    def test_same_scanner_has_independent_sessions_and_clock_is_injected(self):
        now = [0]

        def check(port, stopped):
            now[0] += 2 if port == 80 else 3
            return PortResult(port, PortStatus.OPEN)

        scanner = PortScanner(FakeProbe(check), clock=lambda: now[0])
        first = scanner.scan("192.0.2.1", ScanConfig(80, 80))
        second = scanner.scan("192.0.2.1", ScanConfig(443, 443))
        self.assertEqual(first.open_ports, (80,))
        self.assertEqual(second.open_ports, (443,))
        self.assertEqual((first.elapsed, second.elapsed), (2, 3))

    def test_interrupt_stops_work_without_consuming_iterator(self):
        consumed = []
        observer = Observer()

        def ports():
            for port in range(1, 65536):
                consumed.append(port)
                yield port

        def check(port, stopped):
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            PortScanner(FakeProbe(check)).scan(
                "192.0.2.1", ScanConfig(workers=1), ports=ports(), observer=observer,
            )
        self.assertEqual(consumed, [1])
        self.assertEqual(observer.snapshots[-1].completed, 0)
        self.assertIsNone(observer.snapshots[-1].percentage)
        self.assertTrue(observer.closed)

    def test_main_thread_interrupt_joins_active_workers_and_bounds_work(self):
        started, release, lock = Event(), Event(), Lock()
        active = finished = 0
        consumed = []
        observer = Observer()

        def check(port, stopped):
            nonlocal active, finished
            with lock:
                active += 1
                if active == 2:
                    started.set()
            try:
                if not release.wait(5):
                    raise AssertionError("Worker not released")
                return PortResult(port, PortStatus.TIMED_OUT)
            finally:
                with lock:
                    finished += 1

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

        with patch.object(engine, "wait", side_effect=interrupt_wait):
            with self.assertRaises(KeyboardInterrupt):
                PortScanner(FakeProbe(check)).scan(
                    "192.0.2.1", ScanConfig(workers=2), ports=ports(), observer=observer,
                )
        self.assertEqual(consumed, [1, 2])
        self.assertEqual(finished, 2)
        self.assertTrue(observer.closed)

    def test_external_cancellation_returns_explicit_partial_result(self):
        stop = Event()

        def check(port, stopped):
            stopped.set()
            return PortResult(port, PortStatus.OPEN)

        probe, observer = FakeProbe(check), Observer()
        result = PortScanner(probe).scan(
            "192.0.2.1", ScanConfig(80, 90, workers=1), observer=observer, cancel_event=stop,
        )
        self.assertEqual(probe.attempted, [80])
        self.assertEqual(result.open_ports, (80,))
        self.assertEqual(result.status, ScanStatus.CANCELLED)
        self.assertLess(observer.snapshots[-1].percentage, 100)

    def test_already_cancelled_session_does_not_consume_ports(self):
        stop = Event()
        stop.set()
        probe = FakeProbe()
        result = PortScanner(probe).scan("192.0.2.1", ScanConfig(), cancel_event=stop)
        self.assertEqual(probe.attempted, [])
        self.assertEqual(result.status, ScanStatus.CANCELLED)
        self.assertEqual(result.completed, 0)

    def test_success_does_not_set_callers_cancellation_signal(self):
        stop = Event()
        PortScanner(FakeProbe()).scan("192.0.2.1", ScanConfig(80, 80), cancel_event=stop)
        self.assertFalse(stop.is_set())

    def test_resource_failure_propagates_and_closes_observer(self):
        observer = Observer()

        def check(port, stopped):
            raise OSError(errno.EMFILE, "too many files")

        probe = FakeProbe(check)
        with self.assertRaises(OSError):
            PortScanner(probe).scan("192.0.2.1", ScanConfig(80, 90, workers=1), observer=observer)
        self.assertEqual(probe.attempted, [80])
        self.assertEqual(observer.snapshots[-1].completed, 0)
        self.assertTrue(observer.closed)

    def test_empty_and_invalid_custom_ports(self):
        probe, observer = FakeProbe(), Observer()
        result = PortScanner(probe).scan("192.0.2.1", ScanConfig(), ports=[], observer=observer)
        self.assertEqual(result.completed, 0)
        self.assertEqual(observer.snapshots[-1].percentage, 100)
        for port in (0, 65536, None, True, 1.5):
            with self.subTest(port=port), self.assertRaises(ValueError):
                PortScanner(probe).scan("192.0.2.1", ScanConfig(), ports=[port])
        self.assertEqual(probe.attempted, [])
