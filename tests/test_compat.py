import contextlib
import io
import socket
import tempfile
from threading import Event
import unittest

import main


class CompatibilityTests(unittest.TestCase):
    def test_original_helpers_keep_return_types_and_output(self):
        output = io.StringIO()
        with socket.socket() as listener, tempfile.TemporaryDirectory() as directory:
            listener.bind(("127.0.0.1", 0))
            listener.listen(5)
            port = listener.getsockname()[1]
            with contextlib.redirect_stdout(output):
                self.assertIs(main.check_port("127.0.0.1", port, 0.5, Event()), True)
                ports = main.run_scan("127.0.0.1", [port], timeout=0.5, workers=2)
                self.assertEqual(ports, [port])
                path = main.save_ports("localhost", ports, directory)
                self.assertEqual(path.read_text(), f"{port}\n")
        self.assertIn("100.0% | Scanned: 1/1 | ETA: 00:00:00", output.getvalue())
        self.assertIn("Open port report saved:", output.getvalue())

    def test_original_progress_api_is_an_adapter(self):
        output = io.StringIO()
        progress = main.ScanProgress(1, output, clock=lambda: 0)
        progress.update(0)
        progress.open_port(80)
        progress.update(1, force=True, finished=True)
        progress.close()
        self.assertIn("[Open Port]: 80", output.getvalue())
        self.assertIn("100.0% | Scanned: 1/1 | ETA: 00:00:00", output.getvalue())
