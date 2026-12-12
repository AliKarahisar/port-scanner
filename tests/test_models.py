from dataclasses import FrozenInstanceError
import unittest

from pscan.models import PortResult, PortStatus, ScanConfig, ScanResult, validate_port


class ModelTests(unittest.TestCase):
    def test_default_and_single_port_ranges_are_inclusive(self):
        config = ScanConfig()
        self.assertEqual(config.ports, range(1, 65536))
        self.assertEqual(config.workers, 100)
        self.assertEqual(config.timeout, 1.0)
        self.assertEqual(list(ScanConfig(65535, 65535).ports), [65535])

    def test_invalid_configuration_is_rejected_without_io(self):
        cases = [
            {"start_port": 0}, {"end_port": 65536}, {"start_port": 90, "end_port": 80},
            {"start_port": True}, {"end_port": 1.5},
            *({"timeout": value} for value in (0, -1, float("nan"), float("inf"), True, "1")),
            *({"workers": value} for value in (0, -1, 1025, 1.5, True)),
            {"service_detection": "yes"},
            *({"banner_timeout": value} for value in (0, -1, float("nan"), float("inf"), True)),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ScanConfig(**kwargs)
        self.assertEqual(ScanConfig(workers=1024).workers, 1024)

    def test_port_validation_is_shared_by_custom_iterables(self):
        for value in (0, 65536, None, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_port(value)

    def test_configuration_and_results_are_immutable(self):
        config = ScanConfig()
        port = PortResult(80, PortStatus.OPEN)
        result = ScanResult("127.0.0.1", config, (port, PortResult(81, PortStatus.TIMED_OUT)), 1)
        for item, attribute, value in ((config, "workers", 5), (port, "port", 443), (result, "elapsed", 2)):
            with self.subTest(attribute=attribute), self.assertRaises(FrozenInstanceError):
                setattr(item, attribute, value)
        self.assertEqual(result.open_ports, (80,))
        self.assertEqual(result.completed, 2)
