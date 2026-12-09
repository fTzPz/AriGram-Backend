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

    def test_native_tsv_is_an_exact_mirror_of_json_contract(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "ARISHIELD_TEST_VECTORS.tsv"
        rows = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(rows[0], "id\\texpected_level\\texpected_signals\\ttext")
        parsed = []
        for line in rows[1:]:
            fields = line.split("\\t", 3)
            self.assertEqual(len(fields), 4)
            parsed.append({
                "id": fields[0],
                "expected_level": fields[1],
                "expected_signals": [] if fields[2] == "-" else fields[2].split(","),
                "text": fields[3],
            })
        self.assertEqual(parsed, VECTORS["cases"])
