import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlencode

from vpn.xray.probe import ProbeError, client_config, load_profile, main, probe


class ProbeInputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "profile.json"
        self.identity = "9a449d0b-2532-42d2-b7c8-d8789ddc5f4d"
        query = urlencode({
            "type": "tcp", "security": "reality", "fp": "chrome", "flow": "xtls-rprx-vision",
            "encryption": "none", "sni": "cover.example", "sid": "0123456789abcdef",
            "pbk": base64.urlsafe_b64encode(b"P" * 32).decode().rstrip("="),
        })
        self.document = {
            "version": 1, "title": "AriVPN", "expires_at": int(time.time()) + 3600,
            "servers": [{"id": "test-node", "name": "Test node", "country": "DE", "tier": "FREE",
                         "transport": "vless_reality",
                         "uri": f"vless://{self.identity}@vpn.example:443?{query}#{quote('Test node')}"}],
        }
        self.write(self.document)

    def write(self, document):
        self.path.write_text(json.dumps(document))
        self.path.chmod(0o600)

    def run_probe(self, **changes):
        arguments = {
            "profile_path": self.path, "node_id": "test-node", "binary": "/not/executed",
            "expected_sha256": "0" * 64, "url": "https://operator.example/health",
        }
        arguments.update(changes)
        return probe(**arguments)

    def test_private_manifest_compiles_only_the_fixed_client_transport(self):
        profile = load_profile(self.path, "test-node")
        config = client_config(profile, 12345)
        self.assertEqual(config["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(config["inbounds"][0]["settings"], {"auth": "noauth", "udp": False})
        self.assertEqual(config["outbounds"][0]["streamSettings"]["network"], "raw")
        self.assertEqual(config["outbounds"][0]["streamSettings"]["security"], "reality")
        self.assertNotIn("allowInsecure", json.dumps(config))
        self.assertNotIn(self.identity, repr(profile))

    def test_permissions_and_symlink_fail_before_executable_verification(self):
        with patch("vpn.xray.probe.verify_binary") as verifier:
            self.path.chmod(0o644)
            self.assertEqual(self.run_probe()["error_code"], "unsafe_profile_permissions")
            self.path.chmod(0o600)
            alias = self.path.with_name("alias.json")
            alias.symlink_to(self.path)
            self.assertEqual(self.run_probe(profile_path=alias)["error_code"], "profile_unreadable")
            verifier.assert_not_called()

    def test_unknown_fields_duplicate_query_and_insecure_transports_are_rejected(self):
        original_uri = self.document["servers"][0]["uri"]
        cases = [
            original_uri.replace("security=reality", "security=none"),
            original_uri.replace("type=tcp", "type=ws"),
            original_uri.replace("#", "&allowInsecure=1#"),
            original_uri.replace("#", "&sni=other.example#"),
            original_uri.replace("flow=xtls-rprx-vision", "flow=unknown"),
        ]
        for uri in cases:
            with self.subTest(change=cases.index(uri)):
                document = copy.deepcopy(self.document)
                document["servers"][0]["uri"] = uri
                self.write(document)
                with self.assertRaisesRegex(ProbeError, "^invalid_profile$"):
                    load_profile(self.path, "test-node")
        self.write({**self.document, "outbounds": [{"protocol": "freedom"}]})
        with self.assertRaisesRegex(ProbeError, "^invalid_profile$"):
            load_profile(self.path, "test-node")

    def test_expired_duplicate_json_and_ambiguous_nodes_are_rejected(self):
        self.write({**self.document, "expires_at": int(time.time()) - 1})
        with self.assertRaisesRegex(ProbeError, "^profile_expired$"):
            load_profile(self.path, "test-node")
        self.path.write_text('{"version":1,"version":1}')
        with self.assertRaisesRegex(ProbeError, "^invalid_profile$"):
            load_profile(self.path, "test-node")
        self.write({**self.document, "servers": self.document["servers"] * 2})
        with self.assertRaisesRegex(ProbeError, "^duplicate_node_id$"):
            load_profile(self.path, "test-node")

    def test_probe_cannot_disable_tls_or_send_credentials_in_health_url(self):
        with patch("vpn.xray.probe.verify_binary") as verifier:
            report = self.run_probe(tls_context=ssl._create_unverified_context())
            self.assertEqual(report["error_code"], "tls_verification_required")
            for url in ("http://operator.example/health", "https://user:secret@operator.example/health",
                        "https://operator.example/health?token=secret", "https://operator.example/health#secret",
                        "https://operator.example:0/health", "https://" + "long." * 60 + "example/health"):
                self.assertEqual(self.run_probe(url=url)["error_code"], "invalid_probe_url")
            verifier.assert_not_called()
            self.assertEqual(set(report), {"node_id", "ok", "latency_ms", "error_code"})
            self.assertNotIn(self.identity, json.dumps(report))

    def test_cleanup_failure_after_successful_request_reports_failure_and_exit_one(self):
        temporary_directory = tempfile.TemporaryDirectory

        @contextlib.contextmanager
        def failed_directory_cleanup(*args, **kwargs):
            with temporary_directory(*args, **kwargs) as directory:
                yield directory
            raise OSError("cleanup failure must not escape into diagnostics")

        for failure, expected in (("process", "probe_timed_out"), ("directory", "probe_connection_failed")):
            with self.subTest(cleanup=failure), contextlib.ExitStack() as stack:
                stack.enter_context(patch("vpn.xray.probe.verify_binary", return_value="/verified/xray"))
                stack.enter_context(patch("vpn.xray.probe.subprocess.run", return_value=subprocess.CompletedProcess([], 0)))
                process = stack.enter_context(patch("vpn.xray.probe.subprocess.Popen"))
                process.return_value.poll.return_value = None
                stack.enter_context(patch("vpn.xray.probe.socket.create_connection"))
                request = stack.enter_context(patch("vpn.xray.probe._https"))
                stop = stack.enter_context(patch("vpn.xray.probe._stop"))
                if failure == "process":
                    stop.side_effect = subprocess.TimeoutExpired("redacted", 2)
                else:
                    stack.enter_context(patch("vpn.xray.probe.tempfile.TemporaryDirectory", failed_directory_cleanup))
                report = self.run_probe()
                request.assert_called_once()
                self.assertFalse(report["ok"])
                self.assertEqual(report["error_code"], expected)
                self.assertNotIn("cleanup failure", json.dumps(report))

                argv = ["probe", "--profile", str(self.path), "--node-id", "test-node",
                        "--xray", "/verified/xray", "--xray-sha256", "0" * 64,
                        "--url", "https://operator.example/health"]
                output = io.StringIO()
                with patch.object(sys, "argv", argv), patch("vpn.xray.probe.probe", return_value=report), contextlib.redirect_stdout(output):
                    self.assertEqual(main(), 1)
                self.assertFalse(json.loads(output.getvalue())["ok"])



if __name__ == "__main__":
    unittest.main()
