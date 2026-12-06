import subprocess
import unittest
from unittest.mock import patch

from report_health import build_report, send_report


class HealthReportTests(unittest.TestCase):
    def test_reads_only_wireguard_port_and_reports_normalized_load(self):
        response = subprocess.CompletedProcess(["wg"], 0, stdout="51820\n")
        with patch("report_health.subprocess.run", return_value=response) as probe, \
                patch("report_health.os.cpu_count", return_value=2), \
                patch("report_health.os.getloadavg", return_value=(1, 0, 0)), \
                patch("report_health.time.time", return_value=12345):
            report = build_report("ari0", 51820)
            wrong_port = build_report("ari0", 51821)
        self.assertEqual(report, {"observed_at": 12345, "ready": True, "load_percent": 50})
        self.assertFalse(wrong_port["ready"])
        self.assertEqual(probe.call_args.args[0], ["wg", "show", "ari0", "listen-port"])

    def test_rejects_plain_http_and_embedded_credentials(self):
        for origin in ("http://example.invalid", "https://@example.invalid", "https://user@example.invalid"):
            with self.assertRaises(ValueError):
                send_report(origin, "node-test", "A" * 43, {})
