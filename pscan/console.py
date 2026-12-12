"""Terminal rendering of immutable scan notifications."""

import sys

from .models import PortResult, PortStatus, ProgressSnapshot
from .detection import safe_text


class ConsoleReporter:
    def __init__(self, stream=None):
        self._stream = sys.stdout if stream is None else stream
        self._interactive = self._stream.isatty()
        self._last_update = None
        self._width = 0

    def update(self, snapshot: ProgressSnapshot, force=False):
        interval = 0.2 if self._interactive else 1.0
        if (not force and self._last_update is not None
                and snapshot.elapsed - self._last_update < interval):
            return
        percentage = "--.-%" if snapshot.percentage is None else f"{snapshot.percentage:.1f}%"
        eta = "--:--:--"
        if snapshot.eta_seconds is not None:
            hours, seconds = divmod(snapshot.eta_seconds, 3600)
            minutes, seconds = divmod(seconds, 60)
            eta = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        total = "?" if snapshot.total is None else snapshot.total
        line = f"[Progress] {percentage} | Scanned: {snapshot.completed}/{total} | ETA: {eta}"
        if self._interactive:
            print("\r" + line.ljust(self._width), end="", file=self._stream, flush=True)
            self._width = len(line)
        else:
            print(line, file=self._stream, flush=True)
        self._last_update = snapshot.elapsed

    def on_result(self, result: PortResult):
        if result.status is not PortStatus.OPEN:
            return
        if self._interactive and self._width:
            print("\r" + " " * self._width + "\r", end="", file=self._stream)
            self._width = 0
            self._last_update = None
        hint = f" | Service hint (port-based): {result.service_hint}" if result.service_hint else ""
        if result.detection is not None:
            detected = result.detection
            description = safe_text(detected.service or "unknown")
            if detected.product:
                description += " / " + safe_text(detected.product)
            if detected.version:
                description += " " + safe_text(detected.version)
            hint = f" | Detected (banner): {description}"
        print(f"[Open Port]: {result.port}{hint}", file=self._stream, flush=True)

    def close(self):
        if self._interactive and self._width:
            print(file=self._stream, flush=True)
            self._width = 0


def show_banner():
    try:
        from colorama import Fore, Style, just_fix_windows_console
        from pyfiglet import Figlet
    except ImportError:
        print("PScan")
        return
    just_fix_windows_console()
    print(Fore.LIGHTRED_EX + Figlet(font="poison").renderText("PScan") + Style.RESET_ALL)
