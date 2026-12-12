"""Bounded, opt-in banner inspection. No credentials or state-changing commands."""

from dataclasses import replace
import re
import socket
import ssl
from time import monotonic

from .models import PortStatus, ServiceDetection

MAX_BANNER_BYTES = 4096
TLS_FIRST_PORTS = {443, 8443, 9443}


def safe_text(value):
    """Keep remotely supplied text printable and bounded, including terminal output."""
    return "".join(char if 32 <= ord(char) <= 126 else "?" for char in value)[:512]


class BannerParser:
    """Recognize response content, never a service name inferred from its port."""

    def parse(self, data: bytes, tls=False):
        text = data[:MAX_BANNER_BYTES].decode("ascii", errors="replace")
        # Ignore incomplete lines: a truncated version is not a reliable value.
        lines = [line.rstrip("\r\n") for line in text.splitlines(keepends=True) if line.endswith("\n")]
        if lines and re.fullmatch(r"HTTP/1\.[01] [1-5][0-9]{2}(?: .*)?", lines[0]):
            server = None
            for line in lines[1:]:
                if not line:
                    break
                name, separator, value = line.partition(":")
                if separator and name.lower() == "server":
                    server = value.strip()
                    break
            product = version = None
            if server:
                match = re.match(r"([A-Za-z][A-Za-z0-9_.+-]*)(?:/([A-Za-z0-9][A-Za-z0-9._+-]*))?", server)
                if match:
                    product, version = map(lambda value: safe_text(value) if value else None, match.groups())
            return ServiceDetection("https" if tls else "http", product, version,
                                    safe_text("Server: " + server if server else lines[0]))
        for line in lines:
            ssh = re.fullmatch(r"SSH-(?:2\.0|1\.99|1\.5)-([^\s]+)(?: .*)?", line)
            if ssh:
                software = ssh.group(1)
                version = re.fullmatch(r"(.+?)[_/](\d[^\s]*)", software)
                return ServiceDetection(
                    "ssh", safe_text(version.group(1) if version else software),
                    safe_text(version.group(2)) if version else None, safe_text(line),
                )
        for line in lines:
            if not re.match(r"220[ -]", line):
                continue
            smtp = re.search(r"(?<![\w.-])(?:E?SMTP|Postfix|Exim|Sendmail)(?![\w.-])", line, re.I)
            ftp = re.search(r"(?<![\w.-])(?:FTP|vsFTPd|ProFTPD|Pure-FTPd|FileZilla)(?![\w.-])", line, re.I)
            if not smtp and not ftp:
                continue  # A bare 220 greeting is ambiguous (SMTP and FTP share it).
            names = r"Postfix|Exim|Sendmail" if smtp else r"vsFTPd|ProFTPD|Pure-FTPd|FileZilla"
            product = re.search(r"\b(" + names + r")\b(?:[ /]+(?:v(?:ersion)?\s*)?(\d[\w.+-]*))?", line, re.I)
            return ServiceDetection("smtp" if smtp else "ftp",
                                    safe_text(product.group(1)) if product else None,
                                    safe_text(product.group(2)) if product and product.group(2) else None,
                                    safe_text(line))
        return None


class BannerDetector:
    def __init__(self, socket_factory=None, clock=monotonic, tls_context=None):
        self._socket_factory = socket.socket if socket_factory is None else socket_factory
        self._clock = clock
        self._parser = BannerParser()
        if tls_context is None:
            # Discovery accepts self-signed certificates; it does not verify identity.
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls_context.check_hostname = False
            tls_context.verify_mode = ssl.CERT_NONE
        self._tls_context = tls_context

    def _set_timeout(self, connection, deadline, stopped):
        remaining = deadline - self._clock()
        if stopped.is_set() or remaining <= 0:
            raise TimeoutError("Banner inspection stopped")
        connection.settimeout(remaining)

    def _read(self, connection, deadline, stopped, budget, tls=False):
        data = bytearray()
        while budget[0] > 0:
            try:
                self._set_timeout(connection, deadline, stopped)
                chunk = connection.recv(min(1024, budget[0]))
            except OSError:
                break
            if not chunk:
                break
            data.extend(chunk)
            budget[0] -= len(chunk)
            if b"\r\n\r\n" in data or b"\n\n" in data:
                break
            parsed = self._parser.parse(bytes(data), tls)
            if parsed is not None and parsed.service not in ("http", "https"):
                break
        return bytes(data)

    def _http(self, connection, host, port, deadline, stopped, budget, tls):
        self._set_timeout(connection, deadline, stopped)
        request = f"HEAD / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
        connection.sendall(request.encode("ascii"))
        return self._parser.parse(self._read(connection, deadline, stopped, budget, tls), tls)

    def detect(self, target_ip, port, timeout, stopped, server_name=None):
        deadline = self._clock() + timeout
        budget = [MAX_BANNER_BYTES]
        host = server_name or target_ip
        # Host/SNI comes from user input; never interpolate control characters.
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in host):
            host = target_ip
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            host = target_ip
        modes = (True, False) if port in TLS_FIRST_PORTS else (False, True)
        for index, tls in enumerate(modes):
            if stopped.is_set() or budget[0] <= 0 or self._clock() >= deadline:
                break
            # Reserve time for the other transport rather than doubling timeout.
            attempt_deadline = (self._clock() + deadline) / 2 if index == 0 else deadline
            try:
                with self._socket_factory(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    self._set_timeout(raw, attempt_deadline, stopped)
                    raw.connect((target_ip, port))
                    if tls:
                        with self._tls_context.wrap_socket(raw, server_hostname=host,
                                                           do_handshake_on_connect=False) as connection:
                            self._set_timeout(connection, attempt_deadline, stopped)
                            connection.do_handshake()
                            parsed = self._http(connection, host, port, attempt_deadline, stopped, budget, True)
                    else:
                        greeting_deadline = min(attempt_deadline, self._clock() + min(0.25, timeout / 4))
                        greeting = self._read(raw, greeting_deadline, stopped, budget)
                        if greeting:
                            # Finish a fragmented greeting without sending commands to it.
                            parsed = self._parser.parse(greeting)
                            if parsed is None and budget[0] > 0:
                                greeting += self._read(raw, attempt_deadline, stopped, budget)
                                parsed = self._parser.parse(greeting)
                            return parsed or ServiceDetection()
                        parsed = self._http(raw, host, port, attempt_deadline, stopped, budget, False)
                    if parsed is not None:
                        return parsed
            except (OSError, ValueError):
                continue  # Banner failure never changes an already open TCP port.
        return ServiceDetection()


class ServiceDetectingProbe:
    """Decorate a TCP probe so detection stays inside the same worker limit."""

    def __init__(self, probe, detector, timeout, server_name=None):
        self._probe = probe
        self._detector = detector
        self._timeout = timeout
        self._server_name = server_name

    def check(self, target_ip, port, timeout, stopped):
        result = self._probe.check(target_ip, port, timeout, stopped)
        if result.status is not PortStatus.OPEN or stopped.is_set():
            return result
        try:
            detection = self._detector.detect(target_ip, port, self._timeout, stopped, self._server_name)
        except OSError:
            detection = ServiceDetection()
        return replace(result, detection=detection)
