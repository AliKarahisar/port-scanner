# PScan Port Scanner

PScan checks which IPv4 TCP ports accept connections from your computer. It accepts
an IPv4 address or hostname and exports open ports and service information as TXT,
JSON or CSV.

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
- When the operating system's service database knows a TCP port, its usual
  service name appears beside the open port, for example:
  `[Open Port]: 443 | Service hint (port-based): https`.
  This is a port-number hint, not confirmation of the actual application or
  version: any application can listen on a different port. Names and coverage
  depend on the local database. Unknown ports keep the plain open-port output.
  No additional connections or application probes are made for these hints.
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
  finish within their current connection or banner-inspection timeout before exit code 130.
  Other failures return exit code 1;
  invalid command-line arguments return exit code 2.

After a successful scan, results are written to the current working directory as
`openPorts-<host>-<YYYYMMDD-HHMMSS-microseconds>.<format>`. Filenames are sanitized
for Windows and Unix. Existing files are never overwritten.
Canceled or failed scans do not write a report. If saving fails, the ports remain
visible in the terminal and the command returns exit code 1.

## Report formats

Select a format with `--output-format txt|json|csv`; **TXT is the default**.
Combine it with `--service-detection` to include banner-derived service and version
information:

```sh
python3 main.py 127.0.0.1 --start-port 1 --end-port 1024 --service-detection --output-format json
python3 main.py 127.0.0.1 --start-port 1 --end-port 1024 --service-detection --output-format csv
python3 main.py 127.0.0.1 --start-port 1 --end-port 1024 --service-detection --output-format txt
```

All formats contain only open ports, sorted numerically. They keep the following
fields separate so a port-based hint is never presented as a banner detection:

| Field | Meaning |
| --- | --- |
| `port`, `protocol`, `status` | Port number, `tcp`, and `open` |
| `service_hint` | Name from the local port/service database |
| `detection_status` | `not_attempted`, `unidentified`, or `identified` |
| `service` | Protocol identified from the response, such as `ssh` or `https` |
| `product` | Advertised software name, such as `OpenSSH` or `nginx` |
| `version` | Advertised software version, if available |
| `banner` | Captured, sanitized banner excerpt |

- **TXT:** readable scan summary and per-port service details. This replaces the
  CLI's previous numeric-only TXT format. Missing values are shown as `-`.
- **JSON:** a document with `schema_version: 1`, target and resolved IP,
  report-generation time, scan status, elapsed seconds, completed-port count,
  scan configuration, and an `open_ports` array. Missing values are `null`.
- **CSV:** one open port per row with the fields above, plus `target`, `target_ip`,
  `generated_at`, and `scan_status`. Missing values are empty cells. Quoting handles
  commas and quotes; formula-like text receives a leading apostrophe so spreadsheet
  applications treat it as text. JSON retains the original field values.

Choosing a format does not enable banner inspection by itself. Without
`--service-detection`, the detection status is `not_attempted` and only available
port-based hints are included. With no open ports, TXT states this explicitly,
JSON has an empty `open_ports` array, and CSV contains only its header.

Library callers can select a writer with
`pscan.reports.create_report_writer("json").write(target, scan_result)`.
The legacy `save_ports()` / `TextReportWriter.write_ports()` helpers still write
numeric-only TXT for callers that supply only port numbers.

## Optional service and version detection

Add `--service-detection` to inspect the responses of open ports:

```sh
python3 main.py 127.0.0.1 --start-port 1 --end-port 1024 --workers 50 --service-detection --banner-timeout 2
```

Example output when the server advertises this software:

```text
[Open Port]: 22 | Detected (banner): ssh / OpenSSH 9.6p1
[Open Port]: 443 | Detected (banner): https / nginx 1.24.0
```

- Detection is **off by default**. Plain scans keep their port-based hints.
- Supported responses are SSH identification lines, recognizable FTP/SMTP
  greetings, and HTTP/1.x responses, including HTTP over TLS (HTTPS). The first
  product in an HTTP `Server` header is reported. Other protocols, STARTTLS,
  and authenticated discovery are not implemented.
- The detector first allows a short interval for a plaintext greeting. If none
  arrives, it sends `HEAD / HTTP/1.1`. A TLS/HTTP attempt is also available within
  the same time budget; ports 443, 8443 and 9443 try TLS first. Port numbers only
  choose the order of probes: identification always requires a matching response.
- This uses up to **two extra connections per open port**, sequentially inside
  the existing worker. `--workers` still bounds concurrent connection attempts.
  At most **4096 bytes of application response data** are read across both probes.
- `--banner-timeout` is a **total additional budget per open port**, defaulting to
  2 seconds, including detection connects, TLS handshake, writes and reads.
  Both transports share this budget; slow or quiet servers may remain unknown.
  Progress counts a port after its inspection has finished, so ETA includes it.
- In detection mode, an unrecognized response shows `Detected (banner): unknown`.
  A missing version is left out; protocol versions are not substituted for
  software versions. Inspection failure does not change a port's open status.
- Banner information is self-reported and can be hidden or misleading. HTTPS
  inspection accepts self-signed certificates and does **not** verify server
  identity. Remote text is bounded and control characters are filtered before
  display. No credentials are sent, and redirects are not followed.

Library callers can use `ScanConfig(service_detection=True, banner_timeout=2)`.
`PortResult.detection` contains `service`, `product`, `version`, and a sanitized
banner excerpt. It is `None` when detection was not attempted; its `service` is
`None` when inspection did not identify a supported protocol. Supply `server_name`
to `PortScanner.scan()` to use a hostname for HTTP Host and TLS SNI; the CLI does
this automatically. `PortScanner(service_detector=...)` supports test injection.
Detected service and version information is included in each selected report format.

Parsing follows the response formats in [SSH RFC 4253 §4.2](https://www.rfc-editor.org/rfc/rfc4253#section-4.2),
[HTTP RFC 9110 §10.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4),
[SMTP RFC 5321](https://www.rfc-editor.org/info/rfc5321/), and
[FTP RFC 959](https://www.rfc-editor.org/rfc/rfc959.html).

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Tests cover TCP results, concurrency limits, progress and ETA, socket cleanup,
cancellation, DNS errors, port bounds, and TXT/JSON/CSV report writing. Integration tests
connect only to local loopback sockets.
Banner tests include fragmented and unknown responses, byte/time limits,
cancellation, HTTP, and HTTPS on arbitrary local ports. The HTTPS integration
test uses `openssl` to generate a temporary self-signed certificate and is
skipped if that executable is unavailable.

## Code structure

The CLI and reusable scanning components are separate. No additional runtime
dependencies are required by this structure.

| Module | Responsibility |
| --- | --- |
| `main.py` | Existing entry point and compatibility imports |
| `pscan/cli.py` | Arguments, DNS resolution, component setup, messages and exit codes |
| `pscan/models.py` | Immutable settings, port results, scan results and progress snapshots |
| `pscan/probe.py` | One TCP connection attempt, error classification and socket cleanup |
| `pscan/services.py` | Local TCP service-name lookup for port-based hints |
| `pscan/detection.py` | Optional bounded banner probes, parsing and TCP-probe decoration |
| `pscan/engine.py` | Bounded concurrency, cancellation and result collection |
| `pscan/progress.py` | Percentage and ETA calculation with an injectable clock |
| `pscan/console.py` | Terminal rendering and output throttling |
| `pscan/reports.py` | Shared report fields and TXT/JSON/CSV writers; returns a path without printing |
| `pscan/compat.py` | Adapters for the original helper functions and `ScanProgress` |

`ScanConfig` validates options for both CLI and library callers. `TcpProbe`
returns a `PortResult` distinguishing open, refused, timed-out, unreachable,
and canceled attempts. Unexpected socket errors still abort the scan.

The engine can be used without console output or file creation:

```python
from pscan import PortScanner, ScanConfig

result = PortScanner().scan("127.0.0.1", ScanConfig(8000, 8100, timeout=0.5, workers=50))
print(result.open_ports)
```

Pass `observer=ConsoleReporter()` from `pscan.console` to display progress, or
implement the small `ScanObserver` protocol for another consumer. Notifications
run on the coordinating thread; worker threads only perform connection checks.
Each scan has its own state. Tests can inject a probe and clock without patching
global networking or time functions.
Service lookup is also injectable through `PortScanner(service_resolver=...)`.

Library callers may pass a `threading.Event` as `cancel_event`. Setting it stops
new attempts, lets active checks finish, and returns a `ScanResult` with canceled
status and the collected results. Ctrl+C continues to propagate to the CLI,
which exits with code 130 and does not write a report.

![screenshot](ss.png)
