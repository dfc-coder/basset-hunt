"""Check that the internal regression reports need only Basset."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import run as bench_run  # noqa: E402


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
            return 0, 0, 0

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bench"
            binary = str(Path(tmp) / "basset")
            with (patch.object(sys, "argv", [str(BENCH / "run.py"), str(out), "--basset", binary]),
                  patch.object(bench_run, "check_version", return_value="test") as version,
                  patch.object(bench_run.subprocess, "run", side_effect=generate),
                  patch.object(bench_run, "measure", side_effect=measure) as scans,
                  patch.object(bench_run, "score", return_value={"families": {}, "categories": {},
                                                                  "precision": 1, "recall": 1, "fp": 0}),
                  patch("builtins.print")):
                bench_run.main()
            version.assert_called_once_with(binary)
            self.assertEqual([call.args[0][:2] for call in scans.call_args_list],
                             [[binary, "fs"], [binary, "git"]])
            report = json.loads((out / "report.json").read_text())
            self.assertEqual(report["corpus"], "internal-regression")
            self.assertEqual(list(report["tools"]), ["basset"])
            markdown = (out / "report.md").read_text()
            self.assertIn("internal-regression", markdown)
            self.assertIn("not evidence", markdown)


if __name__ == "__main__":
    unittest.main()
