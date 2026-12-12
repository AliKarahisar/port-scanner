import contextlib
import csv
import io
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Barrier, Event, Lock, Thread
import unittest
from unittest.mock import Mock

from pscan.console import ConsoleReporter
from pscan.detection import BannerDetector, BannerParser, MAX_BANNER_BYTES, ServiceDetectingProbe
from pscan.engine import PortScanner
from pscan.models import PortResult, PortStatus, ScanConfig, ServiceDetection


class ParserTests(unittest.TestCase):
    def test_supported_banner_content(self):
        cases = [
            (b"Welcome\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", "ssh", "OpenSSH", "9.6p1"),
            (b"SSH-2.0-customSSH\r\n", "ssh", "customSSH", None),
            (b"220 (vsFTPd 3.0.3)\r\n", "ftp", "vsFTPd", "3.0.3"),
            (b"220 ProFTPD 1.3.8 Server\r\n", "ftp", "ProFTPD", "1.3.8"),
            (b"220 mail.example ESMTP Postfix\r\n", "smtp", "Postfix", None),
            (b"220 mail ESMTP Exim 4.97 ready\r\n", "smtp", "Exim", "4.97"),
            (b"HTTP/1.1 200 OK\r\nsErVeR: nginx/1.24.0\r\n\r\n", "http", "nginx", "1.24.0"),
            (b"HTTP/1.0 403 Forbidden\r\nServer: Apache\r\n\r\n", "http", "Apache", None),
            (b"HTTP/1.1 200 OK\r\n\r\n", "http", None, None),
        ]
        for banner, service, product, version in cases:
            with self.subTest(banner=banner):
                result = BannerParser().parse(banner)
                self.assertEqual((result.service, result.product, result.version), (service, product, version))

    def test_unknown_ambiguous_and_incomplete_banners_stay_unknown(self):
        for banner in (b"", b"220 ready\r\n", b"something\r\n", b"SSH-2.0-OpenSSH_9.", b"\x00\xff\x01"):
            with self.subTest(banner=banner):
                self.assertIsNone(BannerParser().parse(banner))

    def test_https_requires_http_response_over_tls(self):
        self.assertEqual(BannerParser().parse(b"HTTP/1.1 200 OK\r\n\r\n", tls=True).service, "https")
        self.assertIsNone(BannerParser().parse(b"random TLS payload\r\n", tls=True))

    def test_http_body_is_not_used_as_server_header(self):
        result = BannerParser().parse(b"HTTP/1.1 200 OK\r\n\r\nServer: fake/99\r\n")
        self.assertIsNone(result.product)
        self.assertIsNone(result.version)

    def test_http_body_cannot_override_the_protocol(self):
        result = BannerParser().parse(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-fake_99\r\n")
        self.assertEqual(result.service, "http")
        self.assertIsNone(result.product)

    def test_hostname_is_not_a_protocol_marker(self):
        self.assertIsNone(BannerParser().parse(b"220 smtp.example.test ready\r\n"))
        self.assertEqual(BannerParser().parse(b"220 smtp.example.test FTP ready\r\n").service, "ftp")

    def test_remote_control_characters_are_not_printed(self):
        result = BannerParser().parse(b"SSH-2.0-OpenSSH_9.6\x1b[31m\r\n")
        output = io.StringIO()
        ConsoleReporter(output).on_result(PortResult(22, PortStatus.OPEN, detection=result))
        self.assertNotIn("\x1b", output.getvalue())
        self.assertNotIn("\x1b", result.banner)


class FakeSocket:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.sent = []
        self.closed = False
        self.timeouts = []
        self.bytes_read = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, address):
        self.address = address

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        chunk = next(self.chunks, b"")
        if isinstance(chunk, BaseException):
            raise chunk
        assert len(chunk) <= size
        self.bytes_read += len(chunk)
        return chunk


class DetectorTests(unittest.TestCase):
    def test_fragmented_ssh_banner_is_reassembled_and_socket_closed(self):
        connection = FakeSocket([b"SSH-2.", b"0-OpenSSH_", b"9.6p1\r\n"])
        detector = BannerDetector(socket_factory=lambda *args: connection)
        result = detector.detect("127.0.0.1", 45678, 1, Event())
        self.assertEqual((result.service, result.version), ("ssh", "9.6p1"))
        self.assertEqual(connection.sent, [])
        self.assertTrue(connection.closed)

    def test_head_request_uses_hostname_and_parses_fragmented_headers(self):
        connection = FakeSocket([socket.timeout(), b"HTTP/1.1 200 OK\r\nServ", b"er: nginx/1.24.0\r\n\r\n"])
        detector = BannerDetector(socket_factory=lambda *args: connection)
        result = detector.detect("127.0.0.1", 8080, 1, Event(), "example.test")
        self.assertEqual(result.product, "nginx")
        self.assertEqual(connection.address, ("127.0.0.1", 8080))
        self.assertEqual(connection.sent, [b"HEAD / HTTP/1.1\r\nHost: example.test:8080\r\nConnection: close\r\n\r\n"])

    def test_header_injection_in_hostname_is_rejected(self):
        connection = FakeSocket([socket.timeout(), b"HTTP/1.1 200 OK\r\n\r\n"])
        BannerDetector(socket_factory=lambda *args: connection).detect(
            "127.0.0.1", 80, 1, Event(), "example.test\r\nInjected: yes",
        )
        self.assertIn(b"Host: 127.0.0.1:80", connection.sent[0])
        self.assertNotIn(b"Injected", connection.sent[0])

    def test_tls_uses_sni_and_only_labels_http_response_as_https(self):
        connection = FakeSocket([b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\n\r\n"])
        connection.do_handshake = Mock()
        context = Mock()
        context.wrap_socket.return_value = connection
        result = BannerDetector(socket_factory=lambda *args: connection, tls_context=context).detect(
            "127.0.0.1", 443, 1, Event(), "example.test",
        )
        self.assertEqual((result.service, result.product, result.version), ("https", "Apache", "2.4.58"))
        context.wrap_socket.assert_called_once_with(connection, server_hostname="example.test", do_handshake_on_connect=False)
        connection.do_handshake.assert_called_once()
        self.assertTrue(connection.closed)

    def test_read_budget_caps_unsolicited_data(self):
        connection = FakeSocket([b"x" * 1024] * 8)
        result = BannerDetector(socket_factory=lambda *args: connection).detect("127.0.0.1", 1234, 1, Event())
        self.assertIsNone(result.service)
        self.assertEqual(connection.bytes_read, MAX_BANNER_BYTES)
        self.assertEqual(connection.sent, [])
        self.assertTrue(connection.closed)

    def test_absolute_deadline_limits_slow_trickle(self):
        now = [0.0]
        connection = FakeSocket([])

        def trickle(size):
            now[0] += 0.1
            return b"x"

        connection.recv = trickle
        detector = BannerDetector(socket_factory=lambda *args: connection, clock=lambda: now[0])
        result = detector.detect("127.0.0.1", 1234, 1, Event())
        self.assertIsNone(result.service)
        self.assertLessEqual(now[0], 1.0)
        self.assertTrue(connection.closed)

    def test_cancellation_opens_no_connections(self):
        stopped = Event()
        stopped.set()
        factory = Mock()
        result = BannerDetector(socket_factory=factory).detect("127.0.0.1", 22, 1, stopped)
        self.assertIsNone(result.service)
        factory.assert_not_called()

    def test_detection_failure_preserves_open_port(self):
        probe, detector = Mock(), Mock()
        probe.check.return_value = PortResult(80, PortStatus.OPEN)
        detector.detect.side_effect = socket.timeout()
        result = ServiceDetectingProbe(probe, detector, 1).check("127.0.0.1", 80, 0.5, Event())
        self.assertEqual(result.status, PortStatus.OPEN)
        self.assertIsNone(result.detection.service)

    def test_cancellation_during_read_closes_socket_without_active_probe(self):
        stopped = Event()
        connection = FakeSocket([])

        def cancel(size):
            stopped.set()
            raise socket.timeout()

        connection.recv = cancel
        factory = Mock(return_value=connection)
        result = BannerDetector(socket_factory=factory).detect("127.0.0.1", 1234, 1, stopped)
        self.assertIsNone(result.service)
        self.assertTrue(connection.closed)
        self.assertEqual(connection.sent, [])
        factory.assert_called_once()

    def test_unknown_detection_does_not_display_a_port_hint_as_detection(self):
        output = io.StringIO()
        ConsoleReporter(output).on_result(PortResult(22, PortStatus.OPEN, "ssh", ServiceDetection()))
        self.assertEqual(output.getvalue(), "[Open Port]: 22 | Detected (banner): unknown\n")

    def test_opt_in_and_closed_port_rules(self):
        probe, detector = Mock(), Mock()
        probe.check.side_effect = lambda ip, port, timeout, stop: PortResult(
            port, PortStatus.OPEN if port == 80 else PortStatus.REFUSED,
        )
        detector.detect.return_value = ServiceDetection("http", "nginx", "1.24.0")
        scanner = PortScanner(probe, service_detector=detector)
        self.assertIsNone(scanner.scan("127.0.0.1", ScanConfig(80, 81)).ports[0].detection)
        detector.detect.assert_not_called()
        result = scanner.scan("127.0.0.1", ScanConfig(80, 81, service_detection=True), server_name="example.test")
        self.assertEqual(result.ports[0].detection.product, "nginx")
        self.assertIsNone(result.ports[1].detection)
        detector.detect.assert_called_once()
        self.assertEqual(detector.detect.call_args.args[-1], "example.test")

    def test_banner_work_obeys_worker_limit(self):
        probe, detector = Mock(), Mock()
        probe.check.side_effect = lambda ip, port, timeout, stop: PortResult(port, PortStatus.OPEN)
        barrier, lock = Barrier(2, timeout=5), Lock()
        active = peak = 0

        def detect(*args):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                barrier.wait()
                return ServiceDetection("ssh")
            finally:
                with lock:
                    active -= 1

        detector.detect.side_effect = detect
        result = PortScanner(probe, service_detector=detector).scan(
            "127.0.0.1", ScanConfig(80, 83, workers=2, service_detection=True),
        )
        self.assertEqual(peak, 2)
        self.assertEqual(active, 0)
        self.assertEqual(len(result.open_ports), 4)


@contextlib.contextmanager
def local_server(handler):
    stopped = Event()
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        listener.settimeout(0.1)

        def serve():
            while not stopped.is_set():
                try:
                    connection, _ = listener.accept()
                except socket.timeout:
                    continue
                with connection:
                    connection.settimeout(1)
                    try:
                        handler(connection)
                    except (OSError, ssl.SSLError):
                        pass  # Normal for the initial connect-only check or a TLS fallback.
                    except Exception as error:
                        errors.append(error)

        thread = Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stopped.set()
            thread.join(3)
            if thread.is_alive():
                raise AssertionError("Local server did not stop")
            if errors:
                raise errors[0]


def http_handler(connection):
    request = bytearray()
    while b"\r\n\r\n" not in request and len(request) < 4096:
        chunk = connection.recv(1024)
        if not chunk:
            return
        request.extend(chunk)
    if request.startswith(b"HEAD / HTTP/1.1\r\n"):
        connection.sendall(b"HTTP/1.1 200 OK\r\nServer: TestHTTP/1.2.3\r\nConnection: close\r\n\r\n")


class DetectionIntegrationTests(unittest.TestCase):
    def test_ssh_on_arbitrary_port(self):
        with local_server(lambda conn: conn.sendall(b"SSH-2.0-OpenSSH_9.6p1\r\n")) as port:
            result = PortScanner().scan("127.0.0.1", ScanConfig(port, port, service_detection=True))
        self.assertEqual(result.ports[0].detection.service, "ssh")
        self.assertEqual(result.ports[0].detection.version, "9.6p1")

    def test_http_cli_exports_detected_service_in_every_format(self):
        with local_server(http_handler) as port:
            for output_format in ("txt", "json", "csv"):
                with self.subTest(output_format=output_format), tempfile.TemporaryDirectory() as directory:
                    process = subprocess.run(
                        [sys.executable, str(Path(__file__).resolve().parents[1] / "main.py"), "127.0.0.1",
                         "--start-port", str(port), "--end-port", str(port), "--service-detection",
                         "--banner-timeout", "1", "--output-format", output_format],
                        cwd=directory, capture_output=True, text=True, timeout=5,
                    )
                    self.assertEqual(process.returncode, 0, process.stderr)
                    self.assertIn("Detected (banner): http / TestHTTP 1.2.3", process.stdout)
                    files = list(Path(directory).glob("openPorts-*"))
                    self.assertEqual(len(files), 1)
                    self.assertEqual(files[0].suffix, "." + output_format)
                    content = files[0].read_text()
                    if output_format == "txt":
                        self.assertIn(f"{port}/tcp open", content)
                        self.assertIn("service=http | product=TestHTTP | version=1.2.3", content)
                    else:
                        row = (json.loads(content)["open_ports"][0] if output_format == "json"
                               else list(csv.DictReader(io.StringIO(content)))[0])
                        self.assertEqual(str(row["port"]), str(port))
                        self.assertEqual((row["service"], row["product"], row["version"]),
                                         ("http", "TestHTTP", "1.2.3"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed to generate a temporary TLS test certificate")
    def test_https_on_arbitrary_port_with_self_signed_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            key, cert = Path(directory) / "key.pem", Path(directory) / "cert.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                           check=True, capture_output=True, timeout=10)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)

            def handle(connection):
                with context.wrap_socket(connection, server_side=True) as encrypted:
                    http_handler(encrypted)

            with local_server(handle) as port:
                result = PortScanner().scan("127.0.0.1", ScanConfig(port, port, service_detection=True),
                                            server_name="localhost")
            self.assertEqual(result.ports[0].detection.service, "https")
            self.assertEqual(result.ports[0].detection.product, "TestHTTP")
