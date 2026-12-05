"""Scan the seeded synthetic corpus at the default and `low` thresholds and compare the positives.

The corpus comes from bench/generate.py and is scored with bench/run.py, so the
labels and matching rules are the benchmark's own. Usage: test_confidence_recall.py <basset>.
"""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bench_run", ROOT / "bench" / "run.py")
bench_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench_run)

BIN = Path(sys.argv[1]).resolve()
SEED = 1
POSITIVE_CASES = 52
THRESHOLDS = {"default": (), "low": ("--confidence", "low")}


def scan(mode, cwd, target, flags):
    """Return (mode, hit) independently of which rule ID reported it."""
    run = subprocess.run([BIN, "fs" if mode == "fs" else "git", target, "--format", "jsonl", *flags],
                         cwd=cwd, capture_output=True, text=True)
    assert run.returncode in (0, 1), run.stderr
    findings = []
    for line in run.stdout.splitlines():
        record = json.loads(line)
        location = record["location"]
        hit = bench_run.hit(location["path"], record["line"], location["revision"])
        findings.append((mode, hit))
    return findings


def labeled_positives(cases, findings):
    return {case["id"] for case in cases if case["secret"]
            and any(bench_run.matches(case, mode, hit) for mode, hit in findings)}


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        corpus = root / "corpus"
        subprocess.run([sys.executable, str(ROOT / "bench" / "generate.py"), str(corpus),
                        "--seed", str(SEED)], check=True)
        tree = root / "tree"
        for name in ("files", "encoded", "archives"):
            shutil.copytree(corpus / name, tree / name)
        cases = json.loads((corpus / "labels.json").read_text())["cases"]
        positives = {case["id"] for case in cases if case["secret"]}
        assert len(positives) == POSITIVE_CASES, len(positives)

        detected_by_threshold = {}
        for threshold, flags in THRESHOLDS.items():
            findings = scan("fs", tree, ".", flags) + scan("git", corpus / "repo", str(corpus / "repo"), flags)
            detected_by_threshold[threshold] = labeled_positives(cases, findings)
            score = bench_run.score(cases, findings)
            assert detected_by_threshold[threshold] == positives, (
                threshold, sorted(positives - detected_by_threshold[threshold])
            )
            assert score["recall"] == 1.0, (threshold, score["recall"], score["categories"])

        assert detected_by_threshold["default"] == detected_by_threshold["low"]

    print(f"confidence recall checks passed: {POSITIVE_CASES} positives at default and low")


if __name__ == "__main__":
    main()
