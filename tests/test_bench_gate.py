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
import gate  # noqa: E402
import noise  # noqa: E402

BASELINE = json.loads(gate.BASELINE.read_text())["noise"]


def tool(recall, time_s=0.1, leaked=0):
    return {"families": {family: {"recall": value} for family, value in recall.items()},
            "precision": 1.0, "time_s": time_s, "leaked_values": leaked}


def noise_block(extra=0):
    repositories = {name: {"commit": spec["commit"], "basset": BASELINE[name]["locations"] + extra}
                    for name, spec in noise.REPOSITORIES.items()}
    return {"versions": {"basset": "0.2.0-beta.1"}, "repositories": repositories}


def report(basset=None):
    basset = basset or tool({"token": 1.0, "api-key": 1.0})
    return {"corpus": "internal-regression", "tools": {"basset": basset}, "noise": noise_block()}


class GateTests(unittest.TestCase):
    def run_gate(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(data))
            result = subprocess.run([sys.executable, str(GATE), str(path)], capture_output=True, text=True)
            gate_file = Path(tmp) / "gate.json"
            return result, json.loads(gate_file.read_text()) if gate_file.exists() else None

    def test_pass_records_basset_report(self) -> None:
        data = report()
        result, record = self.run_gate(data)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(record["passed"])
        self.assertEqual(record["report_sha256"], hashlib.sha256(json.dumps(data).encode()).hexdigest())

    def test_corpus_regression_leak_and_noise_name_what_failed(self) -> None:
        data = report(tool({"token": 0.95, "api-key": 1.0}, leaked=1))
        data["noise"] = noise_block(extra=1)
        result, record = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(record)
        for expected in ("recall[token]: basset 0.95 < 1.0", "leak: 1",
                         "noise[schollz/croc]: basset 1 > baseline 0",
                         "noise[rails/rails]: basset 22 > baseline 21",
                         "noise[django/django]: basset 6 > baseline 5"):
            self.assertIn(expected, result.stdout)
        self.assertNotIn("recall[api-key]", result.stdout)

    def test_release_requires_the_same_candidate_and_timely_pinned_workloads(self) -> None:
        evaluation = {"binary": {"sha256": "candidate"}}
        timing = {"sha256": {"candidate": "candidate"}, "workloads": {
            name: {"commit": spec["commit"], "ratio": 0.8} for name, spec in noise.REPOSITORIES.items()}}
        timing["workloads"]["generic-keywords"] = {"ratio": 0.8}
        self.assertEqual(gate.timing_failures(timing, evaluation), [])
        timing["sha256"]["candidate"] = "another-binary"
        timing["workloads"]["rails/rails"] = {"commit": "wrong", "ratio": 0.79}
        errors = "\n".join(gate.timing_failures(timing, evaluation))
        self.assertIn("candidate differs", errors)
        self.assertIn("throughput[rails/rails]: missing or wrong commit", errors)
        self.assertIn("throughput[rails/rails]: 0.790x", errors)

    def test_noise_block_must_cover_every_pinned_repository(self) -> None:
        data = report()
        del data["noise"]["repositories"]["rails/rails"]
        data["noise"]["repositories"]["django/django"]["commit"] = "0" * 40
        data["noise"]["repositories"]["schollz/croc"]["basset"] = True
        result, _ = self.run_gate(data)
        self.assertEqual(result.returncode, 1)
        for expected in ("noise[rails/rails]: missing", "noise[django/django]: commit", "noise[schollz/croc]: invalid count"):
            self.assertIn(expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
