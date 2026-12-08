import base64
from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from vpn.xray.config import ConfigurationError, NodeSettings
from vpn.xray.download_core import EXECUTABLE_SHA256
from vpn.xray.validate_installation import InstallationError, validate_installation


def local_settings():
    encoded = lambda value: base64.urlsafe_b64encode(value * 32).rstrip(b"=").decode("ascii")
    return NodeSettings(
        backend_origin="https://backend.example.invalid", node_id="owned-node",
        node_token=encoded(b"T"), reality_private_key=encoded(b"K"),
        reality_server_name="cover.example.invalid", reality_short_id="0123456789abcdef",
        reality_target="127.0.0.1:18443", catalog_digest="c" * 64,
        listen_port=8443,
    )


class InstallationValidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "node.json"
        self.path.write_text(json.dumps(asdict(local_settings())))
        self.path.chmod(0o600)

    def test_controller_check_rejects_wrong_node_and_permissions_without_executing_core(self):
        with patch("vpn.xray.validate_installation.verify_binary") as verifier:
            validate_installation(self.path, "owned-node")
            with self.assertRaises(InstallationError):
                validate_installation(self.path, "different-node")
            self.path.chmod(0o644)
            with self.assertRaises(ConfigurationError):
                validate_installation(self.path, "owned-node")
            verifier.assert_not_called()

    def test_remote_check_tests_empty_membership_and_cleans_private_candidate(self):
        paths = []

        def core_test(command, **kwargs):
            self.assertEqual(command[:4], ["/verified/xray", "run", "-test", "-config"])
            path = Path(command[-1])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            content = path.read_text()
            self.assertNotIn(local_settings().node_token, content)
            self.assertEqual(json.loads(content)["inbounds"][0]["settings"]["clients"], [])
            self.assertNotIn("shell", kwargs)
            paths.append(path)
            return subprocess.CompletedProcess(command, 0)

        with patch("vpn.xray.validate_installation.verify_binary", return_value="/verified/xray") as verifier, \
                patch("vpn.xray.validate_installation.subprocess.run", side_effect=core_test):
            validate_installation(self.path, "owned-node", "/verified/xray", "a" * 64)
        verifier.assert_called_once_with("/verified/xray", "a" * 64)
        self.assertFalse(paths[0].parent.exists())

    def test_failed_core_test_removes_secret_candidate(self):
        paths = []

        def rejected(command, **kwargs):
            paths.append(Path(command[-1]))
            return subprocess.CompletedProcess(command, 1)

        with patch("vpn.xray.validate_installation.verify_binary", return_value="/verified/xray"), \
                patch("vpn.xray.validate_installation.subprocess.run", side_effect=rejected):
            with self.assertRaises(InstallationError):
                validate_installation(self.path, "owned-node", "/verified/xray", "a" * 64)
        self.assertFalse(paths[0].parent.exists())

    def test_cli_failure_never_prints_enrollment_credentials(self):
        result = subprocess.run(
            [sys.executable, "-m", "vpn.xray.validate_installation", "--settings", str(self.path), "--node-id", "wrong-node"],
            capture_output=True, text=True, timeout=3, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(local_settings().node_token, result.stderr)
        self.assertNotIn(local_settings().reality_private_key, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @unittest.skipUnless(os.getenv("ARIGRAM_XRAY_BINARY"), "Set ARIGRAM_XRAY_BINARY for the real pinned core check")
    def test_pinned_real_core_accepts_the_installation_candidate_without_starting_a_node(self):
        validate_installation(self.path, "owned-node", os.environ["ARIGRAM_XRAY_BINARY"], EXECUTABLE_SHA256)


if __name__ == "__main__":
    unittest.main()
