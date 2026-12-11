"""PScan command-line entry point and backwards-compatible helper imports."""

import sys

from pscan.cli import main, parse_args
from pscan.compat import ScanProgress, check_port, run_scan, save_ports
from pscan.console import show_banner


if __name__ == "__main__":
    sys.exit(main())
