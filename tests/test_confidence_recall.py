"""Scan the seeded synthetic corpus at the default and `low` thresholds and compare the positives.

The corpus comes from bench/generate.py and is scored with bench/run.py, so the
labels and matching rules are the benchmark's own. Usage: test_confidence_recall.py <basset>.
"""
import base64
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


def check_credential_files():
    value = "x4Nq" + "8uBb2"
    docker_auth = base64.b64encode(f"fixture-user:{value}".encode()).decode()
    cases = (
        (".pypirc", "settings.ini", f"[pypi]\npassword = {value}\n", value, "pypirc-password"),
        (".docker/config.json", "config.json",
         json.dumps({"auths": {"registry.invalid": {"auth": docker_auth}}}), docker_auth, "docker-auth"),
    )
    for path, unrelated, body, secret, kind in cases:
        detector = [f"credential-files.{kind}"]
        windows_path = "fixtures\\" + path.replace("/", "\\")
        for name, expected in ((path, detector), (windows_path, detector), (unrelated, [])):
            result = subprocess.run([BIN, "stdin", "--name", name, "--format", "jsonl"],
                                    input=body, capture_output=True, text=True)
            assert result.returncode == (1 if expected else 0), (name, result.returncode)
            assert all(secret not in output for output in (result.stdout, result.stderr)), name
            detectors = [row["detector"] for row in map(json.loads, result.stdout.splitlines())
                         if "location" in row]
            assert detectors == expected, (name, detectors)


def main():
    check_credential_files()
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
    print(f"confidence recall checks passed: {POSITIVE_CASES} synthetic positives, 3 Authorization vectors and credential files")


if __name__ == "__main__":
    main()
