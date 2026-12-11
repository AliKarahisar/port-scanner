"""TCP connection checks, independent of scheduling and presentation."""

import errno
import socket
from threading import Event
from typing import Protocol

from .models import PortResult, PortStatus


class PortProbe(Protocol):
    def check(self, target_ip: str, port: int, timeout: float, stopped: Event) -> PortResult:
        ...


REFUSED_ERRORS = {errno.ECONNREFUSED, 10061}
TIMEOUT_ERRORS = {errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK, 10035, 10060}
UNREACHABLE_ERRORS = {errno.EHOSTUNREACH, errno.ENETUNREACH, 10064, 10065, 10051}
if hasattr(errno, "EHOSTDOWN"):
    UNREACHABLE_ERRORS.add(errno.EHOSTDOWN)


class TcpProbe:
    def __init__(self, socket_factory=None):
        self._socket_factory = socket.socket if socket_factory is None else socket_factory

    @staticmethod
    def _status(code):
        if code == 0:
            return PortStatus.OPEN
        if code in REFUSED_ERRORS:
            return PortStatus.REFUSED
        if code in TIMEOUT_ERRORS:
            return PortStatus.TIMED_OUT
        if code in UNREACHABLE_ERRORS:
            return PortStatus.UNREACHABLE
        return None

    def check(self, target_ip: str, port: int, timeout: float, stopped: Event) -> PortResult:
        if stopped.is_set():
            return PortResult(port, PortStatus.CANCELLED)
        with self._socket_factory(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            try:
                code = connection.connect_ex((target_ip, port))
            except OSError as error:
                status = PortStatus.TIMED_OUT if isinstance(error, TimeoutError) else self._status(error.errno)
                if status is None or status is PortStatus.OPEN:
                    raise
                return PortResult(port, status)
        status = self._status(code)
        if status is None:
            raise OSError(code, f"TCP connection failed on port {port}")
        return PortResult(port, status)
