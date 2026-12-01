"""Exercise the benchmark release gate with fabricated reports."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
GATE = BENCH / "gate.py"
sys.path.insert(0, str(BENCH))
import noise  # noqa: E402


def tool(recall, precision=1.0, time_s=0.1, leaked=0):
    families = {family: {"recall": value} for family, value in recall.items()}
    return {"families": families, "precision": precision, "time_s": time_s, "leaked_values": leaked}


def noise_block(basset=1, kingfisher=3):
    repositories = {name: {"commit": spec["commit"], "basset": basset, "kingfisher": kingfisher}
                    for name, spec in noise.REPOSITORIES.items()}
    return {"versions": {"basset": "1.0.2", "kingfisher": "2.20.0"}, "repositories": repositories}


def report(basset, gitleaks=None, trufflehog=None, kingfisher=None):
    gitleaks = gitleaks or tool({"token": 0.9, "api-key": 1.0})
    trufflehog = trufflehog or tool({"token": 1.0, "api-key": 0.5}, time_s=3.0)
    kingfisher = kingfisher or tool({"token": 0.95, "api-key": 0.8}, time_s=2.0)
    return {"corpus": "internal-regression",
            "tools": {"basset": basset, "gitleaks": gitleaks, "trufflehog": trufflehog, "kingfisher": kingfisher},
            "noise": noise_block()}


def passing_basset():
    return tool({"token": 1.0, "api-key": 1.0}, time_s=0.2)


class GateTests(unittest.TestCase):
    def run_gate(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(data))
            result = subprocess.run([sys.executable, str(GATE), str(path)], capture_output=True, text=True)
            gate_file = Path(tmp) / "gate.json"
            return result, json.loads(gate_file.read_text()) if gate_file.exists() else None

    def test_pass_records_report(self) -> None:
        result, gate = self.run_gate(report(passing_basset()))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(gate["passed"])
        self.assertEqual(len(gate["report_sha256"]), 64)

    def test_tie_with_kingfisher_passes_and_records_hash(self) -> None:
        data = report(passing_basset(), kingfisher=tool({"token": 1.0, "api-key": 1.0}, time_s=2.0))
        data["noise"] = noise_block(basset=2, kingfisher=2)
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(gate["report_sha256"], hashlib.sha256(json.dumps(data).encode()).hexdigest())

    def test_zero_noise_tie_passes(self) -> None:
        data = report(passing_basset())
        data["noise"] = noise_block(basset=0, kingfisher=0)
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(gate["passed"])

    def test_fail_names_family_and_threshold(self) -> None:
        basset = tool({"token": 0.95, "api-key": 1.0}, precision=0.9, time_s=0.3, leaked=1)
        result, gate = self.run_gate(report(basset))
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        for expected in ("recall[token]: basset 0.95 < best rival 1.0", "precision:", "time:", "leak: 1"):
            self.assertIn(expected, result.stdout)
        self.assertNotIn("recall[api-key]", result.stdout)

    def test_family_missing_in_basset_fails(self) -> None:
        result, _ = self.run_gate(report(tool({"token": 1.0})))
        self.assertIn("recall[api-key]: basset 0.0", result.stdout)

    def test_kingfisher_recall_above_basset_fails_naming_family(self) -> None:
        kingfisher = tool({"token": 1.0, "api-key": 0.8}, time_s=2.0)
        trufflehog = tool({"token": 0.5, "api-key": 0.5}, time_s=3.0)
        basset = tool({"token": 0.95, "api-key": 1.0}, time_s=0.2)
        result, gate = self.run_gate(report(basset, trufflehog=trufflehog, kingfisher=kingfisher))
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("recall[token]: basset 0.95 < best rival 1.0", result.stdout)
        self.assertNotIn("recall[api-key]", result.stdout)
        self.assertNotIn("noise", result.stdout)

    def test_noise_excess_names_repository_and_both_counts(self) -> None:
        data = report(passing_basset())
        data["noise"] = noise_block(basset=1, kingfisher=3)
        data["noise"]["repositories"]["rails/rails"]["basset"] = 12
        data["noise"]["repositories"]["rails/rails"]["kingfisher"] = 3
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("noise[rails/rails]: basset 12 > kingfisher 3", result.stdout)
        self.assertNotIn("noise[schollz/croc]", result.stdout)
        self.assertNotIn("noise[django/django]", result.stdout)

    def test_kingfisher_tool_missing_fails(self) -> None:
        data = report(passing_basset())
        del data["tools"]["kingfisher"]
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("kingfisher: missing from report", result.stdout)

    def test_kingfisher_family_missing_fails(self) -> None:
        data = report(passing_basset(), kingfisher=tool({"token": 0.95}))
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("recall[api-key]: kingfisher family missing from report", result.stdout)

    def test_kingfisher_recall_missing_fails(self) -> None:
        data = report(passing_basset())
        del data["tools"]["kingfisher"]["families"]["token"]["recall"]
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("recall[token]: invalid kingfisher recall", result.stdout)

    def test_noise_block_missing_fails(self) -> None:
        data = report(passing_basset())
        del data["noise"]
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("noise: block missing", result.stdout)

    def test_noise_repository_missing_fails(self) -> None:
        data = report(passing_basset())
        del data["noise"]["repositories"]["rails/rails"]
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("noise[rails/rails]: missing", result.stdout)

    def test_noise_commit_mismatch_fails(self) -> None:
        data = report(passing_basset())
        data["noise"]["repositories"]["django/django"]["commit"] = "0" * 40
        result, gate = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(gate)
        self.assertIn("noise[django/django]: commit", result.stdout)

    def test_noise_invalid_counts_fail_naming_repository(self) -> None:
        invalid = {"missing": None, "bool": True, "negative": -1, "float": 1.0, "string": "2"}
        for label, value in invalid.items():
            with self.subTest(label=label):
                data = report(passing_basset())
                entry = data["noise"]["repositories"]["schollz/croc"]
                if value is None:
                    del entry["kingfisher"]
                else:
                    entry["kingfisher"] = value
                result, gate = self.run_gate(data)
                self.assertEqual(result.returncode, 1)
                self.assertIsNone(gate)
                self.assertIn("noise[schollz/croc]: invalid count for kingfisher", result.stdout)

    def test_historical_failures_remain_with_noise_failure(self) -> None:
        basset = tool({"token": 0.95, "api-key": 1.0}, precision=0.9, time_s=0.3)
        data = report(basset)
        data["noise"] = noise_block(basset=5, kingfisher=3)
        result, _ = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        for expected in ("recall[token]: basset 0.95", "precision:", "time:", "noise[schollz/croc]: basset 5 > kingfisher 3"):
            self.assertIn(expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
