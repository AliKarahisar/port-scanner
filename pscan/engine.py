"""Bounded concurrent scan orchestration without terminal or file I/O."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import replace
from threading import Event
from time import monotonic
from typing import Optional, Protocol

from .models import PortResult, PortStatus, ProgressSnapshot, ScanConfig, ScanResult, ScanStatus, validate_port
from .probe import PortProbe, TcpProbe
from .progress import ProgressTracker
from .services import ServiceResolver
from .detection import BannerDetector, ServiceDetectingProbe


class ScanObserver(Protocol):
    """Notifications are delivered only on the thread calling scan()."""

    def update(self, snapshot: ProgressSnapshot, force: bool = False) -> None:
        ...

    def on_result(self, result: PortResult) -> None:
        ...

    def close(self) -> None:
        ...


class PortScanner:
    def __init__(self, probe: Optional[PortProbe] = None, clock=monotonic, *,
                 service_resolver: Optional[ServiceResolver] = None, service_detector=None):
        self._probe = TcpProbe() if probe is None else probe
        self._clock = clock
        self._services = ServiceResolver() if service_resolver is None else service_resolver
        self._detector = service_detector

    def scan(self, target_ip: str, config: ScanConfig, *, ports=None,
             observer: Optional[ScanObserver] = None, cancel_event: Optional[Event] = None,
             server_name: Optional[str] = None) -> ScanResult:
        probe = self._probe
        if config.service_detection:
            detector = BannerDetector() if self._detector is None else self._detector
            probe = ServiceDetectingProbe(probe, detector, config.banner_timeout, server_name)
        ports = config.ports if ports is None else ports
        try:
            total = len(ports)
        except TypeError:
            total = None  # Preserve lazy iterator consumption and bounded work.
        tracker = ProgressTracker(total, self._clock)
        results = []
        remaining = iter(ports)
        stopped = Event() if cancel_event is None else cancel_event
        executor = ThreadPoolExecutor(max_workers=config.workers)
        pending = set()
        finished = False

        def submit_ports(count):
            for _ in range(count):
                if stopped.is_set():
                    break
                try:
                    port = next(remaining)
                except StopIteration:
                    break
                validate_port(port)
                pending.add(executor.submit(probe.check, target_ip, port, config.timeout, stopped))

        def notify(force=False):
            snapshot = tracker.snapshot(len(results), finished=finished)
            if observer is not None:
                observer.update(snapshot, force=force)
            return snapshot

        try:
            notify(force=True)
            submit_ports(config.workers)
            while pending:
                done, _ = wait(pending, timeout=0.1, return_when=FIRST_COMPLETED)
                for future in done:
                    pending.remove(future)
                    result = future.result()
                    if result.status is not PortStatus.CANCELLED:
                        if result.status is PortStatus.OPEN:
                            result = replace(result, service_hint=self._services.resolve(result.port))
                        results.append(result)
                        if observer is not None:
                            observer.on_result(result)
                notify()
                submit_ports(len(done))
            finished = not stopped.is_set()
        except BaseException:
            stopped.set()
            raise
        finally:
            # Never leave active sockets or queued attempts behind on an error.
            try:
                executor.shutdown(wait=True, cancel_futures=True)
            finally:
                try:
                    final_snapshot = notify(force=True)
                finally:
                    if observer is not None:
                        observer.close()
        return ScanResult(
            target_ip, config, tuple(sorted(results, key=lambda result: result.port)),
            final_snapshot.elapsed, ScanStatus.COMPLETED if finished else ScanStatus.CANCELLED,
        )
