import subprocess
import unittest
from unittest.mock import patch

from report_health import build_report, send_report


class HealthReportTests(unittest.TestCase):
    def test_reads_port_link_and_forwarding_and_reports_normalized_load(self):
        port = subprocess.CompletedProcess(["wg"], 0, stdout="51820\n")
        link = subprocess.CompletedProcess(["ip"], 0, stdout='[{"ifname":"ari0","flags":["UP"]}]')
        with patch("report_health.subprocess.run", side_effect=[port, link, port]) as probe, \
                patch("report_health.Path.read_text", return_value="1\n") as forwarding, \
                patch("report_health.os.cpu_count", return_value=2), \
                patch("report_health.os.getloadavg", return_value=(1, 0, 0)), \
                patch("report_health.time.time", return_value=12345):
            report = build_report("ari0", 51820)
            wrong_port = build_report("ari0", 51821)
        self.assertEqual(report, {"observed_at": 12345, "ready": True, "load_percent": 50})
        self.assertFalse(wrong_port["ready"])
        self.assertEqual([call.args[0] for call in probe.call_args_list], [
            ["wg", "show", "ari0", "listen-port"], ["ip", "-j", "link", "show", "dev", "ari0"],
            ["wg", "show", "ari0", "listen-port"],
        ])
        forwarding.assert_called_once_with(encoding="ascii")

    def test_down_invalid_or_wrong_link_is_not_ready(self):
        port = subprocess.CompletedProcess(["wg"], 0, stdout="51820\n")
        for status, output in ((0, '[{"ifname":"ari0","flags":[]}]'), (0, "not-json"),
                               (0, '[{"ifname":"other","flags":["UP"]}]'), (0, "[]"),
                               (0, '[{"ifname":"ari0","flags":"UP"}]'), (1, "")):
            with self.subTest(status=status, output=output), \
                    patch("report_health.subprocess.run", side_effect=[port, subprocess.CompletedProcess(["ip"], status, stdout=output)]), \
                    patch("report_health.Path.read_text") as forwarding:
                self.assertFalse(build_report("ari0", 51820)["ready"])
                forwarding.assert_not_called()

    def test_disabled_forwarding_is_not_ready(self):
        port = subprocess.CompletedProcess(["wg"], 0, stdout="51820\n")
        link = subprocess.CompletedProcess(["ip"], 0, stdout='[{"ifname":"ari0","flags":["UP"]}]')
        with patch("report_health.subprocess.run", side_effect=[port, link]), \
                patch("report_health.Path.read_text", return_value="0\n"):
            self.assertFalse(build_report("ari0", 51820)["ready"])

    def test_rejects_plain_http_and_embedded_credentials(self):
        for origin in ("http://example.invalid", "https://@example.invalid", "https://user@example.invalid"):
            with self.assertRaises(ValueError):
                send_report(origin, "node-test", "A" * 43, {})
