"""Findings are sampled reproducibly and labeled by a named person who did not write the rules."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import eval_labels  # noqa: E402


def finding(rule, n, repo="owner/repo", path="a.env", column=1, revision=None):
    return {"repo": repo, "path": path, "line": n, "column": column, "revision": revision, "rule": rule}


def findings(counts):
    return [finding(rule, n) for rule, count in counts.items() for n in range(1, count + 1)]


def entry(f, label="true-positive", labeler="Ana", date="2026-12-01"):
    return {"finding": f, "label": label, "labeler": labeler, "date": date}


def labels_file(*entries, authors=("Bruno",), schema=1):
    return {"schema": schema, "rule_authors": list(authors), "labels": list(entries)}


def load(document):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "labels.json"
        path.write_text(json.dumps(document))
        return eval_labels.load(path)


class SampleTests(unittest.TestCase):
    def test_few_findings_are_all_labeled(self):
        pool = findings({"a": 120, "b": 80})
        self.assertEqual(len(eval_labels.sample(pool, seed=1)), 200)

    def test_many_findings_give_at_least_one_hundred_stratified_by_rule(self):
        pool = findings({"a": 300, "b": 200, "c": 5})
        chosen = eval_labels.sample(pool, seed=1)
        self.assertGreaterEqual(len(chosen), 100)
        self.assertEqual({f["rule"] for f in chosen}, {"a", "b", "c"})
        self.assertEqual(sum(f["rule"] == "c" for f in chosen), 5)

    def test_same_seed_and_findings_select_the_same_findings_in_any_input_order(self):
        pool = findings({"a": 300, "b": 200})
        first = eval_labels.sample(pool, seed=7)
        second = eval_labels.sample(list(reversed(pool)), seed=7)
        self.assertEqual(first, second)

    def test_another_seed_selects_other_findings(self):
        pool = findings({"a": 300, "b": 200})
        self.assertNotEqual(eval_labels.sample(pool, seed=1), eval_labels.sample(pool, seed=2))

    def test_findings_of_a_new_rule_are_included_up_to_twenty(self):
        pool = findings({"a": 400, "b": 100, "fresh": 50})
        chosen = eval_labels.sample(pool, seed=3, introduced={"fresh"})
        self.assertGreaterEqual(sum(f["rule"] == "fresh" for f in chosen), 20)
        small = eval_labels.sample(findings({"a": 400, "fresh": 7}), seed=3, introduced={"fresh"})
        self.assertEqual(sum(f["rule"] == "fresh" for f in small), 7)

    def test_no_findings_give_an_empty_sample(self):
        self.assertEqual(eval_labels.sample([], seed=1), [])


class LabelTests(unittest.TestCase):
    def test_column_and_revision_distinguish_findings_at_same_line(self):
        first = finding("a", 1, column=2)
        second = finding("a", 1, column=3)
        third = finding("a", 1, column=2, revision="a" * 40)
        self.assertEqual(len({eval_labels.key(f) for f in (first, second, third)}), 3)
        loaded = load(labels_file(entry(first), entry(second), entry(third, label="unknown")))
        self.assertEqual(len(loaded), 3)
        self.assertEqual(loaded[eval_labels.key(third)]["label"], "unknown")

    def test_invalid_label_files_are_rejected_with_the_field(self):
        f = finding("a", 1)
        without_revision = {k: v for k, v in f.items() if k != "revision"}
        cases = {
            "missing revision": (labels_file(entry(without_revision)), "revision"),
            "unknown label value": (labels_file(entry(f, label="maybe")), "label"),
            "no labeler": (labels_file(entry(f, labeler=" ")), "labeler"),
            "bad date": (labels_file(entry(f, date="soon")), "date"),
            "labeler wrote the rules": (labels_file(entry(f, labeler="Bruno")), "labeler"),
            "duplicate finding": (labels_file(entry(f), entry(f, label="false-positive")), "duplicate"),
            "finding without a line": (labels_file(entry({"repo": "r", "path": "p", "rule": "a"})), "line"),
            "zero byte column": (labels_file(entry({**f, "column": 0})), "column"),
            "invalid history revision": (labels_file(entry({**f, "revision": "A" * 40})), "revision"),
            "wrong schema": (labels_file(entry(f), schema=2), "schema"),
            "no declared authors": ({"schema": 1, "labels": [entry(f)]}, "rule_authors"),
        }
        for label, (document, field) in cases.items():
            with self.subTest(label), self.assertRaises(eval_labels.LabelError) as caught:
                load(document)
            self.assertIn(field, str(caught.exception))

    def test_labels_hold_no_secret_value(self):
        f = finding("a", 1)
        document = labels_file(entry({**f, "secret": "AKIA" + "0123456789ABCDEF"}))
        with self.assertRaises(eval_labels.LabelError) as caught:
            load(document)
        self.assertIn("secret", str(caught.exception))


class PrecisionTests(unittest.TestCase):
    def labeled(self, scope, **by_line):
        return {eval_labels.key(f): entry(f, label=by_line[str(f["line"])]) for f in scope if str(f["line"]) in by_line}

    def test_precision_counts_true_over_true_plus_false(self):
        scope = findings({"a": 4})
        labels = self.labeled(scope, **{"1": "true-positive", "2": "true-positive", "3": "true-positive", "4": "false-positive"})
        result = eval_labels.precision(scope, labels)
        self.assertEqual((result["true_positive"], result["false_positive"]), (3, 1))
        self.assertEqual(result["precision"], 0.75)

    def test_an_unlabeled_finding_counts_as_a_false_positive(self):
        scope = findings({"a": 2})
        result = eval_labels.precision(scope, self.labeled(scope, **{"1": "true-positive"}))
        self.assertEqual((result["false_positive"], result["unlabeled"]), (1, 1))
        self.assertEqual(result["precision"], 0.5)

    def test_unknown_is_excluded_from_precision_and_counted(self):
        scope = findings({"a": 3})
        labels = self.labeled(scope, **{"1": "true-positive", "2": "unknown", "3": "false-positive"})
        result = eval_labels.precision(scope, labels)
        self.assertEqual(result["unknown"], 1)
        self.assertEqual(result["precision"], 0.5)

    def test_labels_outside_the_scope_are_ignored(self):
        scope = findings({"a": 1})
        other = finding("b", 9)
        result = eval_labels.precision(scope, {eval_labels.key(other): entry(other, label="false-positive")})
        self.assertEqual(result["false_positive"], 1)

    def test_nothing_to_score_has_no_precision(self):
        self.assertIsNone(eval_labels.precision([], {})["precision"])
        scope = findings({"a": 1})
        self.assertIsNone(eval_labels.precision(scope, self.labeled(scope, **{"1": "unknown"}))["precision"])


if __name__ == "__main__":
    unittest.main()
