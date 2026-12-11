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

Or supply a host and set the inclusive port range, per-port timeout, and concurrency:

```sh
python3 main.py 127.0.0.1 --start-port 8000 --end-port 8100 --timeout 0.5 --workers 50
```

- The default range is **1–65535**, with a **1-second timeout per port**.
- Ports are checked concurrently with **100 workers** by default. `--workers N`
  sets the maximum simultaneous TCP connection attempts (1–1024). Use
  `--workers 1` for sequential scanning. Actual concurrency is also limited by
  the number of ports remaining; increasing workers uses more system resources.
- Only a bounded number of attempts is queued. Open ports appear as they are
  found; the saved report is sorted by port number.
- Progress is shown automatically: percentage, completed/total ports, and
  estimated time remaining in `HH:MM:SS` format. For example:
  `[Progress] 50.0% | Scanned: 500/1000 | ETA: 00:00:05`.
  Completed ports include open, refused, timed-out, and unreachable attempts.
  ETA uses the average completion rate so far and can change with network
  conditions; it shows `--:--:--` until an estimate is available.
  The terminal line refreshes every 0.2 seconds, with extra redraws when open
  ports appear. Redirected output
  uses separate lines at most once per second, plus initial and final status.
- A port is reported as open only when the TCP connection succeeds. Refused,
  timed-out, and unreachable connections are not reported as open. A timeout
  does not prove that a port is closed; filtering can also prevent a connection.
- Hostnames resolve to one IPv4 address. IPv6 and UDP scans are not supported.
- Ctrl+C stops scheduling new attempts and cancels queued work. Active attempts
  are allowed to finish within their per-port timeout before exit code 130.
  Other failures return exit code 1;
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

Tests cover TCP results, concurrency limits, progress and ETA, socket cleanup,
cancellation, DNS errors, port bounds, and report writing. Integration tests
connect only to local loopback sockets.

![screenshot](ss.png)
