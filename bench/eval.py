#!/usr/bin/env python3
"""Evaluate a Basset binary against the independent evaluation set.

Recall is measured per family on the provider-documented vectors: each vector is scanned as its own
document and counts as detected when a finding starts between the beginning of its context and the end
of its secret. Basset reports only where a finding starts, so this is the strictest attribution the
output allows. Vectors written by this project (`internal-regression`) are counted and never scored.
"""
import json
import subprocess
import sys

import eval_vectors

OK_EXIT_CODES = (0, 1)  # 1 means findings were reported; 2 means the scan was incomplete.


def line_starts(text):
    """Byte offset of the start of each line, 1-based line numbers as the index plus one."""
    starts, offset = [], 0
    for line in text.split("\n"):
        starts.append(offset)
        offset += len(line.encode("utf-8")) + 1
    return starts


def detects(binary, vector):
    """True when `binary stdin` reports a finding that starts at or before the end of the vector's secret."""
    text, _, secret_end = eval_vectors.assemble(vector)
    done = subprocess.run([binary, "stdin", "--name", "vector.txt"], input=text, capture_output=True,
                          text=True, encoding="utf-8")
    if done.returncode not in OK_EXIT_CODES:
        sys.exit(f"{binary} exited {done.returncode} on vector {vector['id']}")
    starts = line_starts(text)
    for raw in done.stdout.splitlines():
        record = json.loads(raw)
        if "location" not in record:
            continue  # the closing summary line
        line, column = record["line"], record["column"]
        if line <= len(starts) and starts[line - 1] + column - 1 <= secret_end:
            return True
    return False


def recall(binary, vectors_by_family):
    """Per-family recall over scoring vectors, plus the counts of internal-regression vectors."""
    scoring, internal = {}, {"vectors": 0, "detected": 0}
    for family, vectors in sorted(vectors_by_family.items()):
        row = {"vectors": 0, "detected": 0, "missed": []}
        for vector in vectors:
            found = detects(binary, vector)
            if vector["origin"] == "internal-regression":
                internal["vectors"] += 1
                internal["detected"] += found
                continue
            row["vectors"] += 1
            row["detected"] += found
            if not found:
                row["missed"].append(vector["id"])
        if row["vectors"]:
            scoring[family] = {"vectors": row["vectors"], "detected": row["detected"],
                               "recall": round(row["detected"] / row["vectors"], 4), "missed": row["missed"]}
    return {"scoring": scoring, "internal_regression": internal}
