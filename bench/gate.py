#!/usr/bin/env python3
"""Apply the release thresholds to a benchmark report.

Exit 0 and write gate.json next to the report when every threshold holds;
otherwise exit 1 and name each failed threshold, family or noise repository.
"""
import hashlib
import json
import sys
from pathlib import Path

import noise

ROOT = Path(__file__).resolve().parents[1]
# Noise counts of the last published release; comparison tools in the report are informative only.
BASELINE = ROOT / "bench" / "eval" / "baseline" / "v1.0.2-linux-x86_64.json"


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


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: gate.py REPORT.json")
    path = Path(sys.argv[1])
    data = path.read_bytes()
    report = json.loads(data)
    found = failures(report) + noise_failures(report)
    result = {"passed": not found, "failures": found, "report_sha256": hashlib.sha256(data).hexdigest()}
    if found:
        print("gate failed:\n" + "\n".join(f"  - {f}" for f in found))
        sys.exit(1)
    path.with_name("gate.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"gate passed (report sha256 {result['report_sha256']})")


if __name__ == "__main__":
    main()
