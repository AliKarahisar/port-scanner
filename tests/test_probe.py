import errno
import socket
from threading import Event
import unittest
from unittest.mock import MagicMock

from pscan.models import PortStatus
from pscan.probe import TcpProbe


class ProbeTests(unittest.TestCase):
    def connection(self, code=0, error=None):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.connect_ex.return_value = code
        connection.connect_ex.side_effect = error
        return connection

    def test_tcp_results_are_distinct_and_sockets_always_close(self):
        cases = [
            (0, PortStatus.OPEN), (errno.ECONNREFUSED, PortStatus.REFUSED),
            (errno.ETIMEDOUT, PortStatus.TIMED_OUT), (errno.EAGAIN, PortStatus.TIMED_OUT),
            (errno.EHOSTUNREACH, PortStatus.UNREACHABLE), (errno.ENETUNREACH, PortStatus.UNREACHABLE),
            (10061, PortStatus.REFUSED), (10060, PortStatus.TIMED_OUT), (10065, PortStatus.UNREACHABLE),
        ]
        for code, expected in cases:
            with self.subTest(code=code):
                connection = self.connection(code)
                factory = MagicMock(return_value=connection)
                result = TcpProbe(factory).check("192.0.2.1", 443, 0.25, Event())
                self.assertEqual(result.status, expected)
                self.assertEqual(result.port, 443)
                factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
                connection.connect_ex.assert_called_once_with(("192.0.2.1", 443))
                connection.settimeout.assert_called_once_with(0.25)
                connection.bind.assert_not_called()
                connection.__exit__.assert_called_once()

    def test_expected_exceptions_are_classified(self):
        for error, status in (
            (socket.timeout(), PortStatus.TIMED_OUT),
            (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), PortStatus.REFUSED),
            (OSError(errno.EHOSTUNREACH, "unreachable"), PortStatus.UNREACHABLE),
        ):
            with self.subTest(error=error):
                connection = self.connection(error=error)
                result = TcpProbe(lambda *args: connection).check("192.0.2.1", 80, 1, Event())
                self.assertEqual(result.status, status)
                connection.__exit__.assert_called_once()

    def test_unexpected_errors_and_interrupts_propagate_after_cleanup(self):
        for connection, expected in (
            (self.connection(errno.EMFILE), OSError),
            (self.connection(error=OSError(errno.EMFILE, "too many files")), OSError),
            (self.connection(error=OSError(0, "unexpected failure")), OSError),
            (self.connection(error=KeyboardInterrupt()), KeyboardInterrupt),
        ):
            with self.assertRaises(expected):
                TcpProbe(lambda *args: connection).check("192.0.2.1", 80, 1, Event())
            connection.__exit__.assert_called_once()

    def test_cancelled_probe_does_not_open_socket(self):
        stopped = Event()
        stopped.set()
        factory = MagicMock()
        result = TcpProbe(factory).check("192.0.2.1", 80, 1, stopped)
        self.assertEqual(result.status, PortStatus.CANCELLED)
        factory.assert_not_called()

    def test_real_loopback_open_and_non_listening_ports(self):
        with socket.socket() as listener, socket.socket() as non_listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            non_listener.bind(("127.0.0.1", 0))
            probe = TcpProbe()
            self.assertEqual(probe.check("127.0.0.1", listener.getsockname()[1], 0.5, Event()).status,
                             PortStatus.OPEN)
            self.assertEqual(probe.check("127.0.0.1", non_listener.getsockname()[1], 0.5, Event()).status,
                             PortStatus.REFUSED)
