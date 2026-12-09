import json
import unittest
from pathlib import Path

from arigram.guard import inspect_message


VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "docs" / "ARISHIELD_TEST_VECTORS.json").read_text(encoding="utf-8")
)


class GuardVectorTests(unittest.TestCase):
    def test_shared_contract_vectors(self):
        self.assertEqual(VECTORS["schema_version"], 1)
        self.assertEqual(VECTORS["engine"], "arigram.guard.inspect_message")
        self.assertGreaterEqual(len(VECTORS["cases"]), 15)
        seen = set()
        for case in VECTORS["cases"]:
            with self.subTest(vector=case["id"]):
                self.assertNotIn(case["id"], seen)
                seen.add(case["id"])
                result = inspect_message(case["text"])
                self.assertEqual(result["level"], case["expected_level"])
                self.assertEqual(result["signals"], case["expected_signals"])
                self.assertFalse(result["conclusive"])
