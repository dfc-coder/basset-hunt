"""The evaluation runner scores recall per family by scanning each vector with a fake detector."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import eval as evaluation  # noqa: E402

# A stand-in for `basset stdin`: reports every "TOKEN" in the text as a finding at its line and byte column.
FAKE = r'''#!/usr/bin/env python3
import json, sys
text = sys.stdin.buffer.read().decode()
records = 0
for number, line in enumerate(text.split("\n"), 1):
    start = line.find("TOKEN")
    while start != -1:
        column = len(line[:start].encode()) + 1
        print(json.dumps({"detector": "fake", "line": number, "column": column,
                          "location": {"path": "vector.txt", "source": "stdin"}}))
        records += 1
        start = line.find("TOKEN", start + 1)
print(json.dumps({"reported": records}))
sys.exit(1 if records else 0)
'''


def vector(vid="v-1", before="key = ", secret=("TO", "KEN"), after="", origin="provider-documented"):
    return {"id": vid, "origin": origin, "before": before, "secret": list(secret), "after": after}


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / "fake"
        self.binary.write_text(FAKE)
        self.binary.chmod(0o755)

    def detected(self, v):
        return evaluation.detects(str(self.binary), v)

    def test_finding_at_the_secret_detects_the_vector(self):
        self.assertTrue(self.detected(vector()))

    def test_text_without_a_finding_is_not_detected(self):
        self.assertFalse(self.detected(vector(secret=("AB", "CD"))))

    def test_columns_are_byte_offsets_so_non_ascii_context_still_matches(self):
        self.assertTrue(self.detected(vector(before="clé ü = ")))

    def test_a_finding_in_the_context_before_the_secret_counts(self):
        self.assertTrue(self.detected(vector(before="TOKEN = ", secret=("AB", "CD"))))

    def test_a_finding_only_after_the_secret_does_not_count(self):
        self.assertFalse(self.detected(vector(secret=("AB", "CD"), after=" TOKEN")))

    def test_multi_line_secret_is_detected_by_a_finding_on_any_of_its_lines(self):
        self.assertTrue(self.detected(vector(before="", secret=("-----BEGIN\n", "TOKEN\n-----END"))))

    def test_incomplete_scan_stops_the_evaluation(self):
        failing = Path(self.tmp.name) / "failing"
        failing.write_text("#!/bin/sh\nexit 2\n")
        failing.chmod(0o755)
        with self.assertRaises(SystemExit):
            evaluation.detects(str(failing), vector())


class RecallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / "fake"
        self.binary.write_text(FAKE)
        self.binary.chmod(0o755)

    def test_recall_per_family_is_computed_from_detected_vectors(self):
        vectors = {"alpha": [vector("a-1"), vector("a-2", secret=("AB", "CD")), vector("a-3")],
                   "beta": [vector("b-1", secret=("AB", "CD"))]}
        result = evaluation.recall(str(self.binary), vectors)
        self.assertEqual(result["scoring"]["alpha"], {"vectors": 3, "detected": 2, "recall": round(2 / 3, 4),
                                                      "missed": ["a-2"]})
        self.assertEqual(result["scoring"]["beta"]["recall"], 0.0)

    def test_internal_regression_vectors_are_counted_and_never_scored(self):
        vectors = {"alpha": [vector("a-1"), vector("a-2", origin="internal-regression")]}
        result = evaluation.recall(str(self.binary), vectors)
        self.assertEqual(result["scoring"]["alpha"]["vectors"], 1)
        self.assertEqual(result["internal_regression"], {"vectors": 1, "detected": 1})

    def test_family_with_only_internal_regression_vectors_has_no_scoring_entry(self):
        vectors = {"alpha": [vector("a-1", origin="internal-regression")]}
        self.assertEqual(evaluation.recall(str(self.binary), vectors)["scoring"], {})


if __name__ == "__main__":
    unittest.main()
