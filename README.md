# PScan Port Scanner

PScan checks which IPv4 TCP ports accept connections from your computer. It accepts
an IPv4 address or hostname and saves the open port numbers to a text file.

## Setup

Python 3.9 or later is required. The scanner uses the Python standard library.
For the optional ASCII banner and terminal colors, install:

```sh
python3 -m pip install -r requirements.txt
```

## Usage

Run interactively and enter a host when prompted:

```sh
python3 main.py
```

Or supply a host and optionally limit the inclusive port range and per-port timeout:

```sh
python3 main.py 127.0.0.1 --start-port 8000 --end-port 8100 --timeout 0.5
```

- The default range is **1–65535**, with a **1-second timeout per port**.
- Ports are checked sequentially. A full scan can take about 18 hours if every
  connection attempt times out; a smaller range is useful for quick checks.
- A port is reported as open only when the TCP connection succeeds. Refused,
  timed-out, and unreachable connections are not reported as open. A timeout
  does not prove that a port is closed; filtering can also prevent a connection.
- Hostnames resolve to one IPv4 address. IPv6 and UDP scans are not supported.
- Ctrl+C cancels the scan with exit code 130. Other failures return exit code 1;
  invalid command-line arguments return exit code 2.

After a successful scan, results are written to the current working directory as
`openPorts-<host>-<YYYYMMDD-HHMMSS-microseconds>.txt`, one port per line. Filenames
are sanitized for Windows and Unix. An empty file means no open ports were found.
Canceled or failed scans do not write a report. If saving fails, the ports remain
visible in the terminal and the command returns exit code 1.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Tests cover TCP results, socket cleanup, cancellation, DNS errors, port bounds,
and report writing. The integration test connects only to local loopback sockets.

![screenshot](ss.png)
