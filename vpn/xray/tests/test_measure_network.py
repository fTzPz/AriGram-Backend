import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from vpn.xray.measure_network import MeasurementError, measure, recommend, write_report


NOW = 1800000000


class NetworkMeasurementTests(unittest.TestCase):
    def batch(self, outcomes, **changes):
        remaining = {node: list(values) for node, values in outcomes.items()}
        calls = []

        def runner(**arguments):
            calls.append(arguments)
            node_id = arguments["node_id"]
            value = remaining[node_id].pop(0)
            if isinstance(value, BaseException):
                raise value
            if isinstance(value, dict):
                return {"node_id": node_id, **value}
            return {"node_id": node_id, "ok": value is not None,
                    "latency_ms": value if value is not None else 0,
                    "error_code": None if value is not None else "probe_timed_out"}

        arguments = {
            "profile_path": "/private/profile.json", "node_ids": list(outcomes), "binary": "/verified/xray",
            "expected_sha256": "0" * 64, "url": "https://operator.example/health",
            "network": "t2_mobile", "site": "north-zone", "attempts": len(next(iter(outcomes.values()))),
            "probe_runner": runner, "clock": lambda: NOW,
        }
        arguments.update(changes)
        return measure(**arguments), calls

    def test_reliability_precedes_latency_and_failed_timing_never_counts(self):
        report, calls = self.batch({"reliable": [200, 220, 210], "partial": [1, 2, None], "failed": [None] * 3})
        self.assertEqual([node["node_id"] for node in report["nodes"]], ["reliable", "partial", "failed"])
        self.assertEqual(report["recommendation"]["node_id"], "reliable")
        self.assertEqual(report["status"], "provisional_probe_candidate")
        partial = report["nodes"][1]
        self.assertEqual((partial["samples"], partial["successes"], partial["success_rate"]), (3, 2, 2 / 3))
        self.assertEqual((partial["median_ms"], partial["p95_ms"]), (1.5, 2))
        self.assertEqual(partial["errors"], {"probe_timed_out": 1})
        self.assertIsNone(partial["measurements"][-1]["latency_ms"])
        self.assertIsNone(report["nodes"][2]["p95_ms"])
        self.assertEqual([call["node_id"] for call in calls], ["reliable", "partial", "failed"] * 3)
        self.assertEqual(len(calls), report["planned_attempts"])

    def test_all_successful_candidates_are_ordered_by_p95_not_median(self):
        report, _ = self.batch({"spiky": [1, 1, 100], "steady": [30, 30, 30]})
        self.assertEqual(report["recommendation"]["node_id"], "steady")
        self.assertEqual(report["recommendation"]["valid_until"], NOW + 300)
        self.assertEqual([node["node_id"] for node in report["nodes"]], ["steady", "spiky"])
        self.assertEqual(report["nodes"][1]["median_ms"], 1)
        self.assertEqual(report["nodes"][1]["p95_ms"], 100)

    def test_partial_success_never_becomes_a_provisional_candidate(self):
        report, _ = self.batch({"fast": [1, 1, 1, 1, None], "down": [None] * 5})
        self.assertEqual(report["nodes"][0]["success_rate"], .8)
        self.assertIsNone(report["recommendation"])
        self.assertEqual(report["status"], "unverified")

    def test_recommendation_requires_the_same_declared_network_and_site(self):
        report, _ = self.batch({"node": [10, 11, 12]})
        self.assertIsNone(recommend(report, "wifi", "north-zone", now=NOW))
        self.assertIsNone(recommend(report, "t2_mobile", "south-zone", now=NOW))
        self.assertIsNone(recommend(report | {"labels_declared": False}, "t2_mobile", "north-zone", now=NOW))
        self.assertIsNotNone(recommend(report, "t2_mobile", "north-zone", now=NOW))

    def test_restricted_results_cannot_be_reused_as_normal_or_allowlist(self):
        report, _ = self.batch({"node": [10, 11, 12]}, condition="restricted")
        self.assertEqual(report["recommendation"]["condition"], "restricted")
        self.assertIsNone(recommend(report, "t2_mobile", "north-zone", now=NOW))
        self.assertIsNone(recommend(report, "t2_mobile", "north-zone", now=NOW, condition="allowlist_observed"))
        self.assertIsNotNone(recommend(report, "t2_mobile", "north-zone", now=NOW, condition="restricted"))
        legacy = dict(report)
        legacy.pop("condition")
        self.assertIsNone(recommend(legacy, "t2_mobile", "north-zone", now=NOW, condition="restricted"))
        with self.assertRaisesRegex(MeasurementError, "invalid_network_condition"):
            self.batch({"node": [10, 11, 12]}, condition="guaranteed")

    def test_missing_stale_future_and_insufficient_fresh_data_are_unverified(self):
        report, _ = self.batch({"node": [10, 11, 12, 13, 14]})
        self.assertIsNone(recommend(report | {"nodes": []}, "t2_mobile", "north-zone", now=NOW))
        self.assertIsNone(recommend(report, "t2_mobile", "north-zone", now=NOW + 300))
        self.assertIsNone(recommend(report, "t2_mobile", "north-zone", now=NOW - 1))
        modified = copy.deepcopy(report)
        modified["started_at"] = NOW - 300
        for record in modified["nodes"][0]["measurements"][:3]:
            record["measured_at"] = NOW - 300
        self.assertIsNone(recommend(modified, "t2_mobile", "north-zone", now=NOW))
        modified["nodes"][0]["measurements"][2]["measured_at"] = NOW
        candidate = recommend(modified, "t2_mobile", "north-zone", now=NOW)
        self.assertEqual(candidate["samples"], 3)
        # Serialized candidate/aggregates never make old measurements current.
        modified["recommendation"] = report["recommendation"]
        self.assertIsNone(recommend(modified, "t2_mobile", "north-zone", now=NOW + 300))

    def test_samples_outside_the_report_interval_are_unverified_even_if_fresh(self):
        report, _ = self.batch({"node": [10, 11, 12]})
        for measured_at in (NOW - 1, NOW + 1):
            with self.subTest(measured_at=measured_at):
                inconsistent = copy.deepcopy(report)
                inconsistent["nodes"][0]["measurements"][0]["measured_at"] = measured_at
                self.assertIsNone(recommend(inconsistent, "t2_mobile", "north-zone", now=NOW + 2))

    def test_untrusted_probe_fields_exceptions_and_failed_latency_are_redacted(self):
        secret = "private-subscription-token"
        report, _ = self.batch({"node": [
            {"ok": False, "latency_ms": 0, "error_code": secret, "uri": "vless://" + secret},
            RuntimeError("https://private.example/" + secret),
            {"ok": True, "latency_ms": 1, "error_code": secret, "uuid": secret},
        ]})
        encoded = json.dumps(report)
        self.assertNotIn(secret, encoded)
        self.assertNotIn("https://", encoded)
        self.assertNotIn("vless://", encoded)
        self.assertEqual(report["nodes"][0]["successes"], 0)
        self.assertIsNone(report["nodes"][0]["median_ms"])
        self.assertEqual(report["nodes"][0]["errors"], {"invalid_probe_result": 1, "probe_failed": 2})

    def test_batch_bounds_are_checked_before_any_probe(self):
        runner = Mock()
        valid = dict(profile_path="unused", node_ids=["node"], binary="unused", expected_sha256="0" * 64,
                     url="https://operator.example/health", network="wifi", site="north-zone", probe_runner=runner)
        for change in ({"node_ids": []}, {"node_ids": ["node"] * 2},
                       {"node_ids": [f"node-{index}" for index in range(33)]},
                       {"attempts": 2}, {"attempts": 11}, {"timeout": 0}, {"timeout": 31},
                       {"timeout": float("nan")}, {"network": "auto-sim"}, {"site": "exact.address.example"}):
            with self.subTest(field=next(iter(change))), self.assertRaises(MeasurementError):
                measure(**(valid | change))
        runner.assert_not_called()

    def test_report_is_private_and_existing_files_or_symlinks_are_never_replaced(self):
        report, _ = self.batch({"node": [10, 11, 12]})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "measurement.json"
            write_report(path, report)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_text()), report)
            before = path.read_bytes()
            with self.assertRaisesRegex(MeasurementError, "^output_exists$"):
                write_report(path, {"replacement": True})
            self.assertEqual(path.read_bytes(), before)
            alias = path.with_name("alias.json")
            alias.symlink_to(path)
            with self.assertRaisesRegex(MeasurementError, "^output_exists$"):
                write_report(alias, {"replacement": True})
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(Path(directory).glob(".arivpn-measure-*")), [])


if __name__ == "__main__":
    unittest.main()
