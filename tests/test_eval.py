"""The evaluation runner scores recall per family by scanning each vector with a fake detector."""
import json
import os
from pathlib import Path
import subprocess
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


def make_remote(root, name):
    """A local repository with one commit; returns the repositories entry noise.materialize expects."""
    path = Path(root) / name
    path.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(path)]
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    (path / "config.env").write_text("a\nb\n")
    subprocess.run([*git, "add", "config.env"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)
    sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    return {"url": path.as_uri(), "commit": sha, "mode": "fs"}


def finding(rule, line, path="config.env"):
    return {"detector": rule, "line": line, "column": 1,
            "location": {"path": path, "revision": None, "source": "filesystem"}}


def fake_basset(directory, findings, rules=("r1", "r2")):
    """A `basset` that lists rules and reports fixed findings for fs and git scans."""
    lines = "".join(json.dumps(f) + "\n" for f in findings)
    ids = "".join(json.dumps({"id": r}) + "\n" for r in rules)
    script = f"""#!/bin/sh
case "$1" in
  --version) echo "basset 9.9.9" ;;
  rules) if [ "$2" = "--list" ]; then printf '%s' '{ids}'; else echo '{{"catalog_rules":2,"compiled_rules":2,"engine":"fake"}}'; fi ;;
  stdin) cat >/dev/null ;;
  fs|git) printf '%s' '{lines}'; exit 1 ;;
esac
"""
    path = Path(directory) / "basset"
    path.write_text(script)
    path.chmod(0o755)
    return str(path)


FAMILIES = [{"id": "a", "status": "covered"}, {"id": "b", "status": "pending"}, {"id": "c", "status": "omitted"},
            {"id": "d", "status": "covered"}]


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.repositories = {"owner/repo": make_remote(self.tmp, "remote")}

    def build(self, findings, labels=None, **options):
        binary = fake_basset(self.tmp, findings)
        return evaluation.build_report(binary, self.repositories, {}, FAMILIES, labels or {}, seed=1, **options)

    def test_noise_counts_unique_path_and_line_locations_not_rules(self):
        report = self.build([finding("r1", 1), finding("r2", 1), finding("r1", 2)])
        self.assertEqual(report["noise"]["owner/repo"]["locations"], 2)
        self.assertEqual(report["noise"]["owner/repo"]["findings"], 3)
        self.assertEqual(report["noise"]["owner/repo"]["commit"], self.repositories["owner/repo"]["commit"])

    def test_precision_uses_labels_and_counts_unlabeled_as_false(self):
        import eval_labels
        found = [finding("r1", 1), finding("r1", 2), finding("r2", 1)]
        entry = lambda f, label: {"finding": {"repo": "owner/repo", "path": "config.env", "line": f["line"],
                                              "rule": f["detector"]}, "label": label, "labeler": "Ana", "date": "2026-12-01"}
        labels = {eval_labels.key(e["finding"]): e for e in (entry(found[0], "true-positive"), entry(found[1], "unknown"))}
        precision = self.build(found, labels)["precision"]
        self.assertEqual((precision["true_positive"], precision["false_positive"], precision["unknown"]), (1, 1, 1))
        self.assertEqual(precision["precision"], 0.5)

    def test_family_statuses_are_counted(self):
        statuses = self.build([])["families"]["statuses"]
        self.assertEqual(statuses, {"covered": 2, "pending": 1, "omitted": 1})

    def test_binary_version_and_rule_counts_are_reported(self):
        binary = self.build([])["binary"]
        self.assertEqual((binary["version"], binary["rules"]["catalog_rules"]), ("9.9.9", 2))

    def test_long_tail_lists_previous_rules_the_current_catalog_lacks(self):
        self.assertEqual(evaluation.long_tail(["a", "b", "c"], ["b", "x"]), {"previous_rules": 3, "lost": ["a", "c"]})

    def test_report_states_the_limits_of_the_measurement(self):
        limits = " ".join(self.build([])["limits"])
        self.assertIn("format recognition", limits)
        self.assertIn("alerts", limits)

    def test_unfetchable_source_leaves_no_report(self):
        self.repositories["owner/repo"]["commit"] = "c" * 40
        out = self.tmp / "report.json"
        binary = fake_basset(self.tmp, [])
        with self.assertRaises(SystemExit):
            evaluation.evaluate(binary, out, self.repositories, {}, FAMILIES, {}, seed=1)
        self.assertFalse(out.exists())

    def test_report_file_is_written_only_on_success(self):
        out = self.tmp / "report.json"
        evaluation.evaluate(fake_basset(self.tmp, []), out, self.repositories, {}, FAMILIES, {}, seed=1)
        self.assertEqual(json.loads(out.read_text())["schema"], 1)


if __name__ == "__main__":
    unittest.main()
