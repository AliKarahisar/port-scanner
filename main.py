"""PScan: an IPv4 TCP connect port scanner by Ali Karahisar."""

import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
import errno
import math
from pathlib import Path
import re
import socket
import sys
from threading import Event
from time import monotonic


DEFAULT_WORKERS = 100
MAX_WORKERS = 1024


# Connection failures indicate no successful TCP connection. Resource and other
# unexpected errors must remain visible instead of producing a misleading report.
UNREACHABLE_ERRORS = {
    errno.ECONNREFUSED,
    errno.ETIMEDOUT,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    # Winsock error codes returned by connect_ex on Windows.
    10035, 10060, 10061, 10064, 10065, 10051,
}
if hasattr(errno, "EHOSTDOWN"):
    UNREACHABLE_ERRORS.add(errno.EHOSTDOWN)


class ScanProgress:
    """Render progress on the coordinator thread without flooding the terminal."""

    def __init__(self, total, stream=None):
        self.total = total
        self.stream = sys.stdout if stream is None else stream
        self.interactive = self.stream.isatty()
        self.started = monotonic()
        self.last_update = None
        self.width = 0

    def update(self, completed, force=False, finished=False):
        now = monotonic()
        interval = 0.2 if self.interactive else 1.0
        if not force and self.last_update is not None and now - self.last_update < interval:
            return
        total = completed if finished and self.total is None else self.total
        elapsed = max(0.0, now - self.started)
        percentage = "--.-%"
        eta = "--:--:--"
        if total is not None:
            # Rounding must not show 100% while some ports remain unchecked.
            percent = min(99.9, 100 * completed / total) if completed < total else 100.0
            percentage = f"{percent:.1f}%"
            if completed >= total:
                eta = "00:00:00"
            elif completed and elapsed > 0:
                seconds = math.ceil(elapsed * (total - completed) / completed)
                hours, seconds = divmod(seconds, 3600)
                minutes, seconds = divmod(seconds, 60)
                eta = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        line = f"[Progress] {percentage} | Scanned: {completed}/{total if total is not None else '?'} | ETA: {eta}"
        if self.interactive:
            print("\r" + line.ljust(self.width), end="", file=self.stream, flush=True)
            self.width = len(line)
        else:
            print(line, file=self.stream, flush=True)
        self.last_update = now

    def open_port(self, port):
        if self.interactive and self.width:
            print("\r" + " " * self.width + "\r", end="", file=self.stream)
            self.width = 0
            self.last_update = None
        print(f"[Open Port]: {port}", file=self.stream, flush=True)

    def close(self):
        if self.interactive and self.width:
            print(file=self.stream, flush=True)
            self.width = 0


def check_port(target_ip, port, timeout, stopped):
    """Check one port, closing its socket on success, failure, or cancellation."""
    if stopped.is_set():
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        try:
            result = connection.connect_ex((target_ip, port))
        except OSError as error:
            if isinstance(error, TimeoutError) or error.errno in UNREACHABLE_ERRORS:
                return False
            raise
    if result == 0:
        return True
    if result not in UNREACHABLE_ERRORS:
        raise OSError(result, f"TCP connection failed on port {port}")
    return False


def run_scan(target_ip, ports=range(1, 65536), timeout=1.0, workers=DEFAULT_WORKERS):
    """Check ports concurrently with bounded work and return sorted open ports."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a finite positive number")
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be an integer between 1 and {MAX_WORKERS}")
    try:
        total = len(ports)
    except TypeError:
        # Keep iterator inputs lazy so cancellation does not consume the range.
        total = None
    progress = ScanProgress(total)
    completed = 0
    finished = False
    open_ports = []
    remaining = iter(ports)
    stopped = Event()
    executor = ThreadPoolExecutor(max_workers=workers)
    pending = {}

    def submit_ports(count):
        for _ in range(count):
            port = next(remaining, None)
            if port is None:
                break
            if not 1 <= port <= 65535:
                raise ValueError("Ports must be between 1 and 65535")
            pending[executor.submit(check_port, target_ip, port, timeout, stopped)] = port

    try:
        progress.update(completed, force=True)
        # Keep at most `workers` futures in memory, even for a full-range scan.
        submit_ports(workers)
        while pending:
            done, _ = wait(pending, timeout=0.1, return_when=FIRST_COMPLETED)
            for future in done:
                port = pending.pop(future)
                is_open = future.result()
                completed += 1
                if is_open:
                    progress.open_port(port)
                    open_ports.append(port)
            progress.update(completed)
            submit_ports(len(done))
        finished = True
    finally:
        stopped.set()
        # Queued attempts are discarded; active sockets finish within timeout.
        try:
            executor.shutdown(wait=True, cancel_futures=True)
        finally:
            progress.update(completed, force=True, finished=finished)
            progress.close()
    return sorted(open_ports)


def save_ports(target, open_ports, directory=None):
    """Save one port per line using a portable filename in the output folder."""
    directory = Path.cwd() if directory is None else Path(directory)
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", target)[:100] or "target"
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    path = directory / f"openPorts-{safe_target}-{timestamp}.txt"
    with path.open("x", encoding="utf-8") as report:
        for port in open_ports:
            report.write(f"{port}\n")
    print(f"Open port report saved: {path.resolve()}")
    return path


def show_banner():
    """Use optional terminal decorations when installed."""
    try:
        from colorama import Fore, Style, just_fix_windows_console
        from pyfiglet import Figlet
    except ImportError:
        print("PScan")
        return
    just_fix_windows_console()
    print(Fore.LIGHTRED_EX + Figlet(font="poison").renderText("PScan") + Style.RESET_ALL)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Scan IPv4 TCP ports using connection attempts.")
    parser.add_argument("host", nargs="?", help="IPv4 address or hostname (prompted if omitted)")
    parser.add_argument("--start-port", type=int, default=1)
    parser.add_argument("--end-port", type=int, default=65535)
    parser.add_argument("--timeout", type=float, default=1.0, help="Timeout per port in seconds (default: 1)")
    parser.add_argument(
        "--workers", type=int, default=DEFAULT_WORKERS,
        help=f"Maximum concurrent connections, 1-{MAX_WORKERS} (default: {DEFAULT_WORKERS})",
    )
    args = parser.parse_args(argv)
    if not 1 <= args.start_port <= args.end_port <= 65535:
        parser.error("Port range must satisfy 1 <= start-port <= end-port <= 65535")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("Timeout must be a finite positive number")
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"Workers must be between 1 and {MAX_WORKERS}")
    return args


def main(argv=None):
    args = parse_args(argv)
    show_banner()
    try:
        target = (args.host if args.host is not None else input("Enter the host to be scanned: ")).strip()
        if not target:
            print("Host must not be empty", file=sys.stderr)
            return 1
        target_ip = socket.gethostbyname(target)
        start_time = datetime.now()
        print(f"Scanning target: {target_ip}")
        print(f"TCP ports: {args.start_port}-{args.end_port}; timeout: {args.timeout}s per port")
        print(f"Maximum concurrent connections: {args.workers}")
        print(f"Scanning started at: {start_time}")
        open_ports = run_scan(
            target_ip, range(args.start_port, args.end_port + 1), args.timeout, args.workers,
        )
        finish_time = datetime.now()
        print(f"Scanning finished at: {finish_time}")
        print(f"Scan completion time: {finish_time - start_time}")
        print(f"Total open ports: {len(open_ports)}")
        try:
            save_ports(target, open_ports)
        except OSError as error:
            print(f"Could not save report: {error}", file=sys.stderr)
            return 1
    except KeyboardInterrupt:
        print("\nScan canceled", file=sys.stderr)
        return 130
    except EOFError:
        print("\nNo host provided", file=sys.stderr)
        return 1
    except socket.gaierror as error:
        print(f"Hostname could not be resolved: {error}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError, RuntimeError) as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
