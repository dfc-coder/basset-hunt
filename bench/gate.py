#!/usr/bin/env python3
"""Apply the release thresholds to a benchmark report.

Exit 0 and write gate.json next to the report when every threshold holds;
otherwise exit 1 and name each failed threshold, family or noise repository.
"""
import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

import eval_gate
import noise
import throughput

BASELINE = eval_gate.BASELINE


def failures(report):
    """The internal corpus must be fully detected and Basset's own output must hold no secret value."""
    basset = report["tools"]["basset"]
    found = [f"recall[{family}]: basset {stats.get('recall')} < 1.0"
             for family, stats in sorted(basset["families"].items()) if stats.get("recall") != 1.0]
    if not basset["families"]:
        found.append("recall: no families in the report")
    if basset["leaked_values"]:
        found.append(f"leak: {basset['leaked_values']} secret values in basset output")
    return found


def valid_count(value):
    return type(value) is int and value >= 0


def noise_failures(report):
    """Every pinned noise repository needs its commit and a valid count, and Basset may not exceed the baseline."""
    block = report.get("noise")
    repositories = block.get("repositories") if isinstance(block, dict) else None
    if not isinstance(repositories, dict):
        return ["noise: block missing or has no repositories"]
    baseline = json.loads(BASELINE.read_text())["noise"]
    found = []
    for name, pinned in noise.REPOSITORIES.items():
        entry = repositories.get(name)
        if not isinstance(entry, dict):
            found.append(f"noise[{name}]: missing")
            continue
        if entry.get("commit") != pinned["commit"]:
            found.append(f"noise[{name}]: commit {entry.get('commit')} != pinned {pinned['commit']}")
        if not valid_count(entry.get("basset")):
            found.append(f"noise[{name}]: invalid count for basset")
        elif entry["basset"] > baseline[name]["locations"]:
            found.append(f"noise[{name}]: basset {entry['basset']} > baseline {baseline[name]['locations']} unique locations")
    return found


def timing_failures(report, evaluation):
    found = []
    if report["sha256"]["candidate"] != evaluation["binary"]["sha256"]:
        found.append("throughput: candidate differs from the evaluated binary")
    for name in (*noise.REPOSITORIES, "generic-keywords"):
        row = report["workloads"].get(name, {})
        ratio = row.get("ratio")
        if name in noise.REPOSITORIES and row.get("commit") != noise.REPOSITORIES[name]["commit"]:
            found.append(f"throughput[{name}]: missing or wrong commit")
        if type(ratio) not in (float, int) or not math.isfinite(ratio):
            found.append(f"throughput[{name}]: missing or invalid ratio")
        elif ratio < throughput.MIN_RATIO:
            found.append(f"throughput[{name}]: {ratio:.3f}x; required {throughput.MIN_RATIO}x")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--evaluation", type=Path)
    parser.add_argument("--throughput", type=Path)
    args = parser.parse_args()
    if bool(args.evaluation) != bool(args.throughput):
        parser.error("release checks require both --evaluation and --throughput")
    path = args.report
    approval = path.with_name("gate.json")
    if approval in (path, args.evaluation, args.throughput):
        parser.error("gate.json is reserved for the gate result")
    approval.unlink(missing_ok=True)
    data = path.read_bytes()
    try:
        report = json.loads(data)
        found = failures(report) + noise_failures(report)
        if args.evaluation:
            evaluation = json.loads(args.evaluation.read_bytes())
            timing = json.loads(args.throughput.read_bytes())
            found += eval_gate.check(evaluation) + timing_failures(timing, evaluation)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("gate failed: invalid or incomplete evidence")
    result = {"passed": not found, "failures": found, "report_sha256": hashlib.sha256(data).hexdigest()}
    if found:
        print("gate failed:\n" + "\n".join(f"  - {f}" for f in found))
        sys.exit(1)
    if args.evaluation:
        for name in ("evaluation", "throughput"):
            result[name + "_sha256"] = hashlib.sha256(getattr(args, name).read_bytes()).hexdigest()
    approval.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"gate passed (report sha256 {result['report_sha256']})")


if __name__ == "__main__":
    main()
