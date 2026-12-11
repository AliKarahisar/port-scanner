"""Progress calculation with an injectable monotonic clock; no terminal I/O."""

import math
from time import monotonic

from .models import ProgressSnapshot


class ProgressTracker:
    def __init__(self, total, clock=monotonic):
        self._total = total
        self._clock = clock
        self._started = clock()

    def snapshot(self, completed, finished=False) -> ProgressSnapshot:
        total = completed if finished and self._total is None else self._total
        elapsed = max(0.0, self._clock() - self._started)
        percentage = eta = None
        if total is not None:
            percentage = min(99.9, 100 * completed / total) if completed < total else 100.0
            if completed >= total:
                eta = 0
            elif completed and elapsed > 0:
                eta = math.ceil(elapsed * (total - completed) / completed)
        return ProgressSnapshot(completed, total, elapsed, percentage, eta)
