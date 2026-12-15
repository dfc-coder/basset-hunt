#!/usr/bin/env python3
"""Sample findings for manual labeling and score precision from the labels.

A finding is identified by repository, path, line, byte column, revision and rule, never by its value.
Precision uses every finding when there are at most ALL_BELOW, otherwise a seeded sample stratified by rule. A finding without a label counts as a false
positive; `unknown` is left out of precision and counted.
"""
import datetime
import hashlib
import json
import random
import re
import sys
from pathlib import Path

SCHEMA = 1
LABELS = ("true-positive", "false-positive", "unknown")
FINDING_FIELDS = {"repo", "path", "line", "column", "revision", "rule"}
ALL_BELOW = 200
MINIMUM = 100
NEW_RULE_CAP = 20


class LabelError(ValueError):
    pass


def key(finding):
    return json.dumps([finding["repo"], finding["path"], finding["line"], finding["column"],
                       finding["revision"], finding["rule"]])


def sample_digest(findings):
    """Hash only the ordered metadata identities, never the labels or credential values."""
    keys = sorted(map(key, findings))
    return hashlib.sha256(json.dumps(keys).encode("utf-8")).hexdigest()


def sample(findings, seed, introduced=frozenset()):
    """Return the findings to label, sorted by key; the same seed and findings give the same sample."""
    pool = sorted(findings, key=key)
    if len(pool) <= ALL_BELOW:
        return pool
    rng = random.Random(seed)
    by_rule = {}
    for finding in pool:
        by_rule.setdefault(finding["rule"], []).append(finding)
    for rule in sorted(by_rule):
        rng.shuffle(by_rule[rule])
    chosen = {}
    for rule in sorted(introduced & by_rule.keys()):
        for finding in by_rule[rule][:NEW_RULE_CAP]:
            chosen[key(finding)] = finding
    # One finding per rule in turn, so small rules are not crowded out, until the minimum is reached.
    for position in range(max(map(len, by_rule.values()))):
        for rule in sorted(by_rule):
            if len(chosen) >= MINIMUM:
                break
            if position < len(by_rule[rule]):
                chosen[key(by_rule[rule][position])] = by_rule[rule][position]
    return sorted(chosen.values(), key=key)


def validate_finding(finding):
    if not isinstance(finding, dict):
        raise LabelError("a label has no finding object")
    extra = set(finding) - FINDING_FIELDS
    if extra:
        raise LabelError(f"finding has unexpected field {sorted(extra)[0]!r}: labels never hold values")
    for field in ("repo", "path", "rule"):
        if not isinstance(finding.get(field), str) or not finding[field]:
            raise LabelError(f"finding {field} is missing or not text")
    if type(finding.get("line")) is not int or finding["line"] < 1:
        raise LabelError("finding line is missing or not a positive integer")
    if type(finding.get("column")) is not int or finding["column"] < 1:
        raise LabelError("finding column is missing or not a positive integer")
    if "revision" not in finding:
        raise LabelError("finding revision is missing")
    revision = finding["revision"]
    if revision is not None and (not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40}", revision) is None):
        raise LabelError("finding revision must be null or a lowercase 40-character commit SHA")


def load(path):
    """Return {finding key: label entry}; the labeler must be named, dated and not a rule author."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise LabelError(f"{path}: cannot read labels: {error}") from None
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise LabelError(f"{path}: schema must be {SCHEMA}")
    authors = document.get("rule_authors")
    if not isinstance(authors, list) or not all(isinstance(a, str) and a.strip() for a in authors):
        raise LabelError(f"{path}: rule_authors must list the people who wrote the rules")
    loaded = {}
    for entry in document.get("labels", []):
        validate_finding(entry.get("finding") if isinstance(entry, dict) else None)
        name = key(entry["finding"])
        if entry.get("label") not in LABELS:
            raise LabelError(f"{name}: label must be one of {', '.join(LABELS)}")
        labeler = entry.get("labeler")
        if not isinstance(labeler, str) or not labeler.strip():
            raise LabelError(f"{name}: labeler is missing or empty")
        if labeler in authors:
            raise LabelError(f"{name}: labeler {labeler!r} wrote the rules and cannot label their findings")
        try:
            datetime.date.fromisoformat(str(entry.get("date")))
        except ValueError:
            raise LabelError(f"{name}: date is not a YYYY-MM-DD date") from None
        if name in loaded:
            raise LabelError(f"{name}: duplicate label")
        loaded[name] = entry
    return loaded


def precision(scope, labels):
    """Score the findings in scope; a finding with no label counts as false, unknown is excluded."""
    counts = {"true_positive": 0, "false_positive": 0, "unlabeled": 0, "unknown": 0}
    for finding in scope:
        entry = labels.get(key(finding))
        if entry is None:
            counts["unlabeled"] += 1
            counts["false_positive"] += 1
        elif entry["label"] == "true-positive":
            counts["true_positive"] += 1
        elif entry["label"] == "false-positive":
            counts["false_positive"] += 1
        else:
            counts["unknown"] += 1
    scored = counts["true_positive"] + counts["false_positive"]
    return {**counts, "precision": counts["true_positive"] / scored if scored else None}


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: eval_labels.py LABELS.json")
    try:
        labels = load(sys.argv[1])
    except LabelError as error:
        sys.exit(str(error))
    print(f"{len(labels)} labels")


if __name__ == "__main__":
    main()
