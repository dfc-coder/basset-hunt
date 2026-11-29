#!/usr/bin/env python3
"""Apply the v1.0 release thresholds to a benchmark report.

Exit 0 and write gate.json next to the report when every threshold holds;
otherwise exit 1 and name each failed threshold, family or noise repository.
"""
import hashlib
import json
import sys
from pathlib import Path

import noise

RIVALS = ("gitleaks", "trufflehog", "kingfisher")
NOISE_TOOLS = ("basset", "kingfisher")
MAX_TIME_RATIO = 2.0


def failures(report):
    tools = report["tools"]
    if "kingfisher" not in tools:
        return ["kingfisher: missing from report"]
    basset = tools["basset"]
    found = []
    families = sorted({f for t in tools.values() for f in t["families"]})
    kingfisher_families = tools["kingfisher"]["families"]
    for family in families:
        if family not in kingfisher_families:
            found.append(f"recall[{family}]: kingfisher family missing from report")
            continue
        recall = kingfisher_families[family].get("recall")
        if type(recall) not in (int, float) or not 0 <= recall <= 1:
            found.append(f"recall[{family}]: invalid kingfisher recall")
            continue
        ours = basset["families"].get(family, {}).get("recall", 0.0)
        best = max(tools[r]["families"].get(family, {}).get("recall", 0.0) for r in RIVALS)
        if ours < best:
            found.append(f"recall[{family}]: basset {ours} < best rival {best}")
    if basset["precision"] < tools["gitleaks"]["precision"]:
        found.append(f"precision: basset {basset['precision']} < gitleaks {tools['gitleaks']['precision']}")
    limit = MAX_TIME_RATIO * tools["gitleaks"]["time_s"]
    if basset["time_s"] > limit:
        found.append(f"time: basset {basset['time_s']}s > {MAX_TIME_RATIO}x gitleaks ({round(limit, 3)}s)")
    if basset["leaked_values"]:
        found.append(f"leak: {basset['leaked_values']} secret values in basset output")
    return found


def valid_count(value):
    return type(value) is int and value >= 0


def noise_failures(report):
    """Every pinned noise repository needs its commit and valid counts, and Basset may not exceed Kingfisher."""
    block = report.get("noise")
    repositories = block.get("repositories") if isinstance(block, dict) else None
    if not isinstance(repositories, dict):
        return ["noise: block missing or has no repositories"]
    found = []
    for name, pinned in noise.REPOSITORIES.items():
        entry = repositories.get(name)
        if not isinstance(entry, dict):
            found.append(f"noise[{name}]: missing")
            continue
        if entry.get("commit") != pinned["commit"]:
            found.append(f"noise[{name}]: commit {entry.get('commit')} != pinned {pinned['commit']}")
        invalid = [t for t in NOISE_TOOLS if not valid_count(entry.get(t))]
        if invalid:
            found.append(f"noise[{name}]: invalid count for {', '.join(invalid)}")
        elif entry["basset"] > entry["kingfisher"]:
            found.append(f"noise[{name}]: basset {entry['basset']} > kingfisher {entry['kingfisher']} unique locations")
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
