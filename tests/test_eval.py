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
import eval_gate  # noqa: E402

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


class EvaluationGateTests(unittest.TestCase):
    def test_all_required_evidence_is_checked(self):
        manifest = [{"id": "sample", "status": "covered"}]
        pins = {"owner/repo": {"commit": "a" * 40, "mode": "fs"}}
        data = {"schema": 1, "binary": {"rules": {"catalog_rules": 100, "compiled_rules": 90}},
                "families": {"statuses": {"covered": 1}, "scoring": {
                    "sample": {"vectors": 2, "detected": 2, "recall": 1.0, "missed": []}}},
                "precision": {"precision": 1.0, "true_positive": 1, "false_positive": 0,
                              "unknown": 0, "unlabeled": 0, "sampled": 1, "findings": 1},
                "noise": {"owner/repo": {**pins["owner/repo"], "locations": 1, "findings": 1}}}
        baseline = {"noise": data["noise"].copy(), "precision": data["precision"].copy()}
        self.assertEqual(eval_gate.failures(data, baseline, manifest, pins, {"sample": 2}), [])
        data["families"]["scoring"]["sample"].update(detected=1, recall=0.5, missed=["case-2"])
        data["families"]["statuses"]["pending"] = 1
        data["noise"]["owner/repo"] = {**pins["owner/repo"], "locations": 2, "findings": 2}
        data["precision"].update(precision=0.0, true_positive=0, false_positive=1, unlabeled=1)
        data["binary"]["rules"].update(catalog_rules=99, compiled_rules=89)
        errors = "\n".join(eval_gate.failures(data, baseline, manifest, pins, {"sample": 2}))
        for expected in ("recall[sample]", "pending", "noise[owner/repo]", "precision", "unlabeled",
                         "catalog_rules", "compiled_rules"):
            self.assertIn(expected, errors)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / "fake"
        self.binary.write_text(FAKE)
        self.binary.chmod(0o755)

    def detected(self, v):
        return evaluation.detects(str(self.binary), v)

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
        vectors = {"alpha": [vector("a-1"), vector("a-2", origin="internal-regression")],
                   "beta": [vector("b-1", origin="internal-regression")]}
        result = evaluation.recall(str(self.binary), vectors)
        self.assertEqual(set(result["scoring"]), {"alpha"})
        self.assertEqual(result["scoring"]["alpha"]["vectors"], 1)
        self.assertEqual(result["internal_regression"], {"vectors": 2, "detected": 2})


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


def finding(rule, line, path="config.env", column=1, revision=None):
    return {"detector": rule, "line": line, "column": column,
            "location": {"path": path, "revision": revision, "source": "filesystem"}, "value": "must-not-escape"}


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
        report, _ = evaluation.build_report(binary, self.repositories, {}, FAMILIES, labels or {}, seed=1, **options)
        return report

    def test_precision_keys_include_column_and_revision_while_noise_deduplicates_line(self):
        import eval_labels
        found = [finding("r1", 1, column=4), finding("r1", 1, column=8),
                 finding("r1", 1, column=4, revision="a" * 40)]
        label_entries = [
            {"finding": {"repo": "owner/repo", "path": "config.env", "line": 1, "column": f["column"],
                          "revision": f["location"]["revision"], "rule": "r1"},
             "label": label, "labeler": "Ana", "date": "2026-12-01"}
            for f, label in zip(found, ("true-positive", "false-positive", "true-positive"))]
        labels = {eval_labels.key(e["finding"]): e for e in label_entries}
        report = self.build(found, labels)
        self.assertEqual(report["precision"]["true_positive"], 2)
        self.assertEqual(report["precision"]["false_positive"], 1)
        self.assertEqual(report["precision"]["precision"], 2 / 3)
        self.assertEqual(report["noise"]["owner/repo"]["locations"], 1)
        self.assertEqual(report["noise"]["owner/repo"]["findings"], 3)
        self.assertEqual(self.build(found, reference=report)["precision"]["unlabeled"], 0)
        shifted = [finding("r1", 1, column=5), *found[1:]]
        self.assertEqual(self.build(shifted, reference=report)["precision"]["unlabeled"], 3)

    def test_precision_uses_labels_and_counts_unlabeled_as_false(self):
        import eval_labels
        found = [finding("r1", 1), finding("r1", 2), finding("r2", 1)]
        entry = lambda f, label: {"finding": {"repo": "owner/repo", "path": "config.env", "line": f["line"],
                                              "column": f["column"], "revision": f["location"]["revision"],
                                              "rule": f["detector"]}, "label": label, "labeler": "Ana", "date": "2026-12-01"}
        labels = {eval_labels.key(e["finding"]): e for e in (entry(found[0], "true-positive"), entry(found[1], "unknown"))}
        report = self.build(found, labels)
        precision = report["precision"]
        self.assertEqual((precision["true_positive"], precision["false_positive"], precision["unknown"]), (1, 1, 1))
        self.assertEqual(precision["precision"], 0.5)
        self.assertEqual(report["noise"]["owner/repo"]["locations"], 2)
        self.assertEqual(report["noise"]["owner/repo"]["commit"], self.repositories["owner/repo"]["commit"])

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

    def test_sample_output_projects_only_allowed_metadata_scored_by_precision(self):
        found = [finding("r1", 1, column=7, revision="a" * 40)]
        out, sample_out = self.tmp / "report.json", self.tmp / "sample.json"
        evaluation.evaluate(fake_basset(self.tmp, found), out, self.repositories, {}, FAMILIES, {}, seed=13,
                            sample_out=sample_out)
        sample = json.loads(sample_out.read_text())
        self.assertEqual(sample, {"seed": 13, "findings": [{"repo": "owner/repo", "path": "config.env", "line": 1,
                                                               "column": 7, "revision": "a" * 40, "rule": "r1"}]})
        report = json.loads(out.read_text())
        self.assertEqual(report["precision"]["unlabeled"], 1)
        self.assertNotIn("precision_sample", report)
        self.assertNotIn("value", sample["findings"][0])

    def test_report_and_sample_cannot_share_a_path(self):
        out = self.tmp / "report.json"
        with self.assertRaisesRegex(ValueError, "different paths"):
            evaluation.evaluate(fake_basset(self.tmp, []), out, self.repositories, {}, FAMILIES, {}, seed=1,
                                sample_out=out)
        self.assertFalse(out.exists())

    def test_unfetchable_source_leaves_no_report(self):
        self.repositories["owner/repo"]["commit"] = "c" * 40
        out, sample_out = self.tmp / "report.json", self.tmp / "sample.json"
        binary = fake_basset(self.tmp, [])
        with self.assertRaises(SystemExit):
            evaluation.evaluate(binary, out, self.repositories, {}, FAMILIES, {}, seed=1, sample_out=sample_out)
        self.assertFalse(out.exists())
        self.assertFalse(sample_out.exists())

    def test_incomplete_scan_leaves_no_report_or_sample(self):
        out, sample_out = self.tmp / "report.json", self.tmp / "sample.json"
        binary = fake_basset(self.tmp, [])
        script = Path(binary).read_text().replace("printf '%s' ''; exit 1", "exit 2")
        Path(binary).write_text(script)
        with self.assertRaises(SystemExit):
            evaluation.evaluate(binary, out, self.repositories, {}, FAMILIES, {}, seed=1, sample_out=sample_out)
        self.assertFalse(out.exists())
        self.assertFalse(sample_out.exists())

    def test_report_file_is_written_only_on_success(self):
        out = self.tmp / "report.json"
        evaluation.evaluate(fake_basset(self.tmp, []), out, self.repositories, {}, FAMILIES, {}, seed=1)
        self.assertEqual(json.loads(out.read_text())["schema"], 1)


if __name__ == "__main__":
    unittest.main()
