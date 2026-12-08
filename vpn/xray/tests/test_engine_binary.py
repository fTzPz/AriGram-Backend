import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class BinaryFileTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Linux executable verification")
    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "not-an-executable"
            os.mkfifo(fifo, 0o600)
            # A separate process makes regression to blocking open fail within
            # the test deadline instead of hanging the entire test runner.
            script = """
import sys
from vpn.xray.engine_binary import EngineBinaryError, verify_binary
try:
    verify_binary(sys.argv[1], '0' * 64)
except EngineBinaryError as error:
    print(str(error))
else:
    raise SystemExit(2)
"""
            result = subprocess.run(
                [sys.executable, "-c", script, str(fifo)],
                cwd=Path(__file__).resolve().parents[3],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "unsafe_binary_permissions")
            self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
