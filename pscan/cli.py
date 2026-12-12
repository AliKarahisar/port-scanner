"""Command-line parsing, component composition, and user-facing errors."""

import argparse
from datetime import datetime
import socket
import sys

from .console import ConsoleReporter, show_banner
from .engine import PortScanner
from .models import DEFAULT_WORKERS, MAX_WORKERS, ScanConfig
from .reports import REPORT_WRITERS, create_report_writer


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
    parser.add_argument("--service-detection", action="store_true", help="Inspect banners on open ports (opt-in)")
    parser.add_argument("--banner-timeout", type=float, default=2.0,
                        help="Total extra inspection time per open port in seconds (default: 2)")
    parser.add_argument("--output-format", choices=tuple(REPORT_WRITERS), default="txt",
                        help="Report format: txt, json or csv (default: txt)")
    args = parser.parse_args(argv)
    try:
        args.config = ScanConfig(args.start_port, args.end_port, args.timeout, args.workers,
                                 args.service_detection, args.banner_timeout)
    except ValueError as error:
        parser.error(str(error))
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
        detection_options = {"server_name": target} if args.service_detection else {}
        result = PortScanner().scan(target_ip, args.config, observer=ConsoleReporter(), **detection_options)
        finish_time = datetime.now()
        print(f"Scanning finished at: {finish_time}")
        print(f"Scan completion time: {finish_time - start_time}")
        print(f"Total open ports: {len(result.open_ports)}")
        try:
            path = create_report_writer(args.output_format).write(target, result)
            print(f"Open port report saved: {path.resolve()}")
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

