"""Scan the seeded synthetic corpus at the default and `low` thresholds and compare the positives.

The corpus comes from bench/generate.py and is scored with bench/run.py, so the
labels and matching rules are the benchmark's own. Usage: test_confidence_recall.py <basset>.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
import run as bench_run  # noqa: E402
from eval import recall  # noqa: E402
from eval_vectors import load_all  # noqa: E402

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

    family = "authorization-header"
    authorization = recall(str(BIN), {family: load_all()[family]})["scoring"][family]
    assert authorization["detected"] == authorization["vectors"] == 3, authorization["missed"]
    print(f"confidence recall checks passed: {POSITIVE_CASES} synthetic positives and 3 Authorization vectors")


if __name__ == "__main__":
    main()
