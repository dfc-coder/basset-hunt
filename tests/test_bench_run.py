"""Exercise the comparative benchmark runner's Kingfisher support with fabricated tool output."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

RUN = Path(__file__).resolve().parents[1] / "bench" / "run.py"
SPEC = importlib.util.spec_from_file_location("bench_run", RUN)
bench_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench_run)


def finding(path, line, commit_id=None):
    record = {
        "rule": {"id": "kingfisher.example.1", "name": "example"},
        "finding": {"snippet": "<redacted>", "line": line, "path": path, "confidence": "medium"},
    }
    if commit_id is not None:
        record["finding"]["git_metadata"] = {"commit": {"id": commit_id}, "file": {"path": path}}
    return record


def kingfisher_output(findings):
    first = {"findings": findings, "audit": {"schema": "kingfisher.repository-audit.v1"}}
    summary = {"successful_validations": 0, "findings_by_rule": {"kingfisher.example.1": len(findings)}}
    return json.dumps(first) + "\n" + json.dumps(summary) + "\n"


SHA = "0123456789abcdef0123456789abcdef01234567"


class KingfisherParseTests(unittest.TestCase):
    def test_reads_only_first_document_findings(self) -> None:
        raw = kingfisher_output([finding("./config.env", 2), finding("archives/bundle.zip!config/app.env", 5)])
        hits = bench_run.parse("kingfisher", "fs", raw, root="/nonexistent-root")
        self.assertEqual(hits, [
            {"path": "config.env", "line": 2, "commit": None},
            {"path": "archives/bundle.zip!config/app.env", "line": 5, "commit": None},
        ])

    def test_git_commit_comes_from_git_metadata(self) -> None:
        raw = kingfisher_output([finding("deploy.env", 2, SHA), finding("./feature.env", 1)])
        hits = bench_run.parse("kingfisher", "git", raw, root="/nonexistent-root")
        self.assertEqual(hits, [
            {"path": "deploy.env", "line": 2, "commit": SHA},
            {"path": "feature.env", "line": 1, "commit": None},
        ])

    def test_absolute_path_is_relative_to_scan_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "tree")
            raw = kingfisher_output([finding(os.path.join(root, "files", "a.env"), 3)])
            hits = bench_run.parse("kingfisher", "fs", raw, root=root)
        self.assertEqual(hits, [{"path": os.path.join("files", "a.env"), "line": 3, "commit": None}])

    def test_empty_findings_is_a_valid_result(self) -> None:
        self.assertEqual(bench_run.parse("kingfisher", "fs", kingfisher_output([]), root="/x"), [])

    def test_unexpected_output_fails_instead_of_counting_as_empty(self) -> None:
        for raw in ("", '{"items": []}', "not json"):
            with self.subTest(raw=raw), self.assertRaises(SystemExit):
                bench_run.parse("kingfisher", "fs", raw, root="/x")


class KingfisherCommandTests(unittest.TestCase):
    def test_fs_command_skips_history_and_redacts(self) -> None:
        argv, report = bench_run.commands("kingfisher", "kingfisher", "fs", ".", None)
        self.assertEqual(argv, ["kingfisher", "scan", ".", "--no-validate", "--no-update-check", "--no-dedup",
                                "--format", "json", "--redact", "--git-history", "none"])
        self.assertIsNone(report)

    def test_git_command_scans_full_history(self) -> None:
        argv, _ = bench_run.commands("kingfisher", "/opt/kf", "git", "/repo", None)
        self.assertEqual(argv, ["/opt/kf", "scan", "/repo", "--no-validate", "--no-update-check", "--no-dedup",
                                "--format", "json", "--redact", "--git-history", "full"])


class VersionTests(unittest.TestCase):
    def fake_binary(self, directory: str, version: str) -> str:
        path = Path(directory) / "kingfisher"
        path.write_text(f"#!/bin/sh\necho 'kingfisher {version}'\n")
        path.chmod(0o755)
        return str(path)

    def test_pinned_version_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(bench_run.check_version("kingfisher", self.fake_binary(tmp, "2.20.0")), "2.20.0")

    def test_other_version_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(SystemExit):
            bench_run.check_version("kingfisher", self.fake_binary(tmp, "2.19.0"))


class MissingKingfisherTests(unittest.TestCase):
    def test_missing_kingfisher_fails_before_writing_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fakes = {}
            for tool, version in (("basset", "1.0.2"), ("gitleaks", "8.30.1"), ("trufflehog", "3.100.1")):
                path = Path(tmp) / tool
                path.write_text(f"#!/bin/sh\necho '{tool} {version}'\n")
                path.chmod(0o755)
                fakes[tool] = str(path)
            out = Path(tmp) / "bench"
            result = subprocess.run(
                [sys.executable, str(RUN), str(out), "--basset", fakes["basset"], "--gitleaks", fakes["gitleaks"],
                 "--trufflehog", fakes["trufflehog"], "--kingfisher", str(Path(tmp) / "absent-kingfisher")],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("kingfisher not found", result.stderr)
            self.assertFalse(out.exists())


class InternalRegressionTests(unittest.TestCase):
    def test_runner_labels_both_report_formats_as_internal_regression(self):
        def generate(argv, **_):
            corpus = Path(argv[2])
            for name in ("files", "encoded", "archives"):
                (corpus / name).mkdir(parents=True)
            (corpus / "labels.json").write_text(json.dumps({"cases": [], "secret_values": []}))

        def measure(argv, cwd, out):
            out.touch()
            Path(f"{out}.err").touch()
            if "-r" in argv:
                Path(argv[argv.index("-r") + 1]).touch()
            return 0, 0, 0

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bench"
            with (patch.object(sys, "argv", [str(RUN), str(out)]),
                  patch.object(bench_run, "check_version", return_value="test"),
                  patch.object(bench_run.subprocess, "run", side_effect=generate),
                  patch.object(bench_run, "measure", side_effect=measure),
                  patch.object(bench_run, "parse", return_value=[]),
                  patch.object(bench_run, "score", return_value={"families": {}, "categories": {}, "precision": 1,
                                                                  "recall": 1, "fp": 0}),
                  patch("builtins.print")):
                bench_run.main()
            self.assertEqual(json.loads((out / "report.json").read_text())["corpus"], "internal-regression")
            markdown = (out / "report.md").read_text()
            self.assertIn("internal-regression", markdown)
            self.assertIn("not evidence", markdown)


if __name__ == "__main__":
    unittest.main()
