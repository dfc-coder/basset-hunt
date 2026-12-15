#!/usr/bin/env python3
"""Check the candidate's independent evaluation against the pinned reference."""
import collections
import json
import sys
from pathlib import Path

import eval_vectors
import families
import noise

BASELINE = Path(__file__).resolve().parent / "eval" / "baseline" / "reference-linux-x86_64.json"


def valid_count(value):
    return type(value) is int and value >= 0


def failures(report, baseline, manifest, repositories, vector_counts):
    found = []
    if report.get("schema") != 1:
        return ["evaluation: unsupported report schema"]
    measured = report["families"]
    statuses = collections.Counter(family["status"] for family in manifest)
    if statuses["pending"] or measured["statuses"].get("pending"):
        found.append("families: pending coverage")
    if statuses != measured["statuses"]:
        found.append("families: reported statuses do not match the manifest")
    for family in manifest:
        if family["status"] not in ("covered", "context-only"):
            continue
        name = family["id"]
        vectors = vector_counts.get(name, 0)
        row = measured["scoring"].get(name, {})
        detected = row.get("detected")
        if not vectors or row.get("vectors") != vectors or not valid_count(detected) or detected > vectors:
            found.append(f"recall[{name}]: invalid or missing counts (expected {vectors} vectors)")
            continue
        floor = 1 if vectors < 20 else 0.95
        recall = detected / vectors
        if recall < floor or row.get("recall") != round(recall, 4):
            found.append(f"recall[{name}]: {detected}/{vectors} ({recall:.4f}); required {floor}")
    for name, minimum in (("catalog_rules", 100), ("compiled_rules", 90)):
        count = report["binary"]["rules"].get(name)
        if not valid_count(count) or count < minimum:
            found.append(f"{name}: expected at least {minimum}")
    total = 0
    for name, pin in repositories.items():
        row = report["noise"].get(name, {})
        maximum = baseline["noise"][name]["locations"]
        locations, count = row.get("locations"), row.get("findings")
        if any(row.get(field) != pin[field] for field in ("commit", "mode")):
            found.append(f"noise[{name}]: pin or scan mode differs from manifest")
        if not valid_count(locations) or not valid_count(count) or locations > count:
            found.append(f"noise[{name}]: invalid counts")
            continue
        total += count
        if locations > maximum:
            found.append(f"noise[{name}]: {locations} > baseline {maximum}")
    precision = report["precision"]
    tp, fp, unknown, unlabeled, sampled, findings = (precision.get(name) for name in
        ("true_positive", "false_positive", "unknown", "unlabeled", "sampled", "findings"))
    if not all(map(valid_count, (tp, fp, unknown, unlabeled, sampled, findings))):
        return found + ["precision: invalid counts"]
    if findings != total or tp + fp + unknown != sampled or not min(total, 100) <= sampled <= total:
        found.append("precision: inconsistent scope or sample size")
    if total <= 200 and sampled != total:
        found.append("precision: expected labels over all findings for a small sample")
    if unlabeled:
        found.append(f"precision: {unlabeled} unlabeled findings")
    measured_precision = tp / (tp + fp) if tp + fp else None
    reference_precision = baseline["precision"]["precision"]
    if (measured_precision is None or precision.get("precision") != measured_precision
            or measured_precision < reference_precision):
        found.append(f"precision: {measured_precision} does not meet baseline {reference_precision}")
    return found


def check(report):
    vectors = {name: sum(v["origin"] == "provider-documented" for v in rows)
               for name, rows in eval_vectors.load_all().items()}
    return failures(report, json.loads(BASELINE.read_text(encoding="utf-8")),
                    families.load(), noise.REPOSITORIES, vectors)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: eval_gate.py EVALUATION.json")
    try:
        errors = check(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        sys.exit("evaluation: invalid or incomplete evidence")
    if errors:
        sys.exit("evaluation failed:\n- " + "\n- ".join(errors))
    print("independent evaluation gate passed")


if __name__ == "__main__":
    main()
