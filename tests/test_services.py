import io
import unittest
from unittest.mock import Mock

from pscan.console import ConsoleReporter
from pscan.engine import PortScanner
from pscan.models import PortResult, PortStatus, ScanConfig
from pscan.services import ServiceResolver


class ServiceTests(unittest.TestCase):
    def test_lookup_requests_tcp_service_name(self):
        lookup = Mock(return_value="https")
        self.assertEqual(ServiceResolver(lookup).resolve(443), "https")
        lookup.assert_called_once_with(443, "tcp")

    def test_missing_or_unavailable_database_produces_no_hint(self):
        for lookup in (Mock(side_effect=OSError("not found")), Mock(return_value="")):
            with self.subTest(lookup=lookup):
                self.assertIsNone(ServiceResolver(lookup).resolve(65000))

    def test_engine_enriches_only_open_results_and_notifies_observer(self):
        probe = Mock()
        probe.check.side_effect = lambda ip, port, timeout, stop: PortResult(
            port, PortStatus.OPEN if port == 443 else PortStatus.REFUSED,
        )
        lookup = Mock(return_value="https")
        output = io.StringIO()
        result = PortScanner(probe, service_resolver=ServiceResolver(lookup)).scan(
            "192.0.2.1", ScanConfig(443, 444), observer=ConsoleReporter(output),
        )
        lookup.assert_called_once_with(443, "tcp")
        self.assertEqual(result.ports[0].service_hint, "https")
        self.assertIsNone(result.ports[1].service_hint)
        self.assertEqual(result.open_ports, (443,))
        self.assertIn("[Open Port]: 443 | Service hint (port-based): https", output.getvalue())

    def test_unknown_service_does_not_discard_open_port(self):
        probe = Mock()
        probe.check.return_value = PortResult(65000, PortStatus.OPEN)
        output = io.StringIO()
        result = PortScanner(probe, service_resolver=ServiceResolver(Mock(side_effect=OSError))).scan(
            "192.0.2.1", ScanConfig(65000, 65000), observer=ConsoleReporter(output),
        )
        self.assertEqual(result.open_ports, (65000,))
        self.assertIsNone(result.ports[0].service_hint)
        self.assertIn("[Open Port]: 65000\n", output.getvalue())
        self.assertNotIn("Service hint", output.getvalue())

    def test_console_keeps_hint_separate_from_confirmed_open_status(self):
        output = io.StringIO()
        reporter = ConsoleReporter(output)
        reporter.on_result(PortResult(22, PortStatus.OPEN, "ssh"))
        reporter.on_result(PortResult(80, PortStatus.REFUSED, "http"))
        self.assertEqual(output.getvalue(), "[Open Port]: 22 | Service hint (port-based): ssh\n")
