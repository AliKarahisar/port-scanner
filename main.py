"""PScan: an IPv4 TCP connect port scanner by Ali Karahisar."""

import argparse
from datetime import datetime
import errno
import math
from pathlib import Path
import re
import socket
import sys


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


def run_scan(target_ip, ports=range(1, 65536), timeout=1.0):
    """Return ports that accept TCP connections; propagate scan failures."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a finite positive number")
    open_ports = []
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError("Ports must be between 1 and 65535")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            try:
                result = connection.connect_ex((target_ip, port))
            except OSError as error:
                if isinstance(error, TimeoutError) or error.errno in UNREACHABLE_ERRORS:
                    continue
                raise
        if result == 0:
            print(f"[Open Port]: {port}")
            open_ports.append(port)
        elif result not in UNREACHABLE_ERRORS:
            raise OSError(result, f"TCP connection failed on port {port}")
    return open_ports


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
    args = parser.parse_args(argv)
    if not 1 <= args.start_port <= args.end_port <= 65535:
        parser.error("Port range must satisfy 1 <= start-port <= end-port <= 65535")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("Timeout must be a finite positive number")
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
        print(f"Scanning started at: {start_time}")
        open_ports = run_scan(target_ip, range(args.start_port, args.end_port + 1), args.timeout)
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
    except (OSError, UnicodeError) as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
