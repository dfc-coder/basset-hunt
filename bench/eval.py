#!/usr/bin/env python3
"""Evaluate a Basset binary against the independent evaluation set.

Recall is measured per family on the provider-documented vectors: each vector is scanned as its own
document and counts as detected when a finding starts between the beginning of its context and the end
of its secret. Basset reports only where a finding starts, so this is the strictest attribution the
output allows. Vectors written by this project (`internal-regression`) are counted and never scored.
"""
import argparse
import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import eval_labels
import eval_vectors
import families as family_manifest
import noise

SCHEMA = 1
LIMITS = (
    "Vectors written by providers test format recognition, not realism: a provider's example value may be one "
    "a scanner should ignore.",
    "Noise counts are alerts on public repositories, not confirmed credentials.",
    "Precision covers the labeled findings only; a finding without a label counts as a false positive.",
    "Vectors this project wrote are internal regression checks and never count toward acceptance.",
)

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
    text, secret_start, secret_end = eval_vectors.assemble(vector)
    done = subprocess.run([binary, "stdin", "--name", "vector.txt"], input=text, capture_output=True,
                          text=True, encoding="utf-8")
    if done.returncode not in OK_EXIT_CODES:
        sys.exit(f"{binary} exited {done.returncode} on vector {vector['id']}")
    secret = text.encode("utf-8")[secret_start:secret_end].decode("utf-8")
    if len(secret) >= 8 and any(secret in output for output in (done.stdout, done.stderr)):
        sys.exit(f"evaluation: unredacted value on vector {vector['id']}")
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


def run(binary, *args, cwd=None):
    done = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8")
    if done.returncode not in OK_EXIT_CODES:
        sys.exit(f"{binary} {args[0]} exited {done.returncode}")
    return done.stdout


def rule_ids(binary):
    return [json.loads(line)["id"] for line in run(binary, "rules", "--list").splitlines() if line.strip()]


def long_tail(previous, current):
    """Rules the previous release had that the current catalog lacks. Information only; it never gates."""
    return {"previous_rules": len(set(previous)), "lost": sorted(set(previous) - set(current))}


def scan_findings(binary, repository, work):
    """Return rule, path, line, byte column and snapshot/history revision for each finding."""
    argv = ("fs", ".") if repository["mode"] == "fs" else ("git", str(work))
    found = []
    for raw in run(binary, *argv, cwd=work).splitlines():
        record = json.loads(raw)
        if "location" in record:
            found.append({"rule": record["detector"], "path": os.path.normpath(record["location"]["path"]),
                          "line": record["line"],
                          "column": record["column"], "revision": record["location"]["revision"]})
    return found


def build_report(binary, repositories, vectors, family_list, labels, seed, previous=None, introduced=frozenset(),
                 reference=None):
    """Return the aggregate report and its positional sample after every source was measured."""
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        del os.environ[name]
    version = run(binary, "--version").split()[-1]
    with open(shutil.which(binary), "rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    report = {"schema": SCHEMA,
              "binary": {"version": version, "sha256": digest, "rules": json.loads(run(binary, "rules"))},
              "families": {"statuses": dict(collections.Counter(f["status"] for f in family_list)),
                           **recall(binary, vectors)},
              "noise": {}, "limits": list(LIMITS)}
    scope = []
    with tempfile.TemporaryDirectory(prefix="basset-eval-") as tmp:
        root = Path(tmp).resolve()
        for name, repository in repositories.items():
            work = noise.materialize(name, repository, root)
            found = scan_findings(binary, repository, work)
            report["noise"][name] = {"commit": repository["commit"], "mode": repository["mode"],
                                     "locations": len({(f["path"], f["line"]) for f in found}),
                                     "findings": len(found)}
            scope.extend({"repo": name, **finding} for finding in found)
    sampled = eval_labels.sample(scope, seed, introduced)
    sample_sha = eval_labels.sample_digest(sampled)
    scores = eval_labels.precision(sampled, labels)
    if reference is not None and reference["noise"] == report["noise"]:
        reference_precision = reference["precision"]
        if reference_precision.get("sample_sha256") == sample_sha:
            # Reuse the aggregate only for identical findings on identical pinned inputs.
            scores = {name: reference_precision[name] for name in scores}
    report["precision"] = {**scores, "findings": len(scope), "sampled": len(sampled),
                           "seed": seed, "sample_sha256": sample_sha}
    report["long_tail"] = long_tail(rule_ids(previous), rule_ids(binary)) if previous else None
    return report, sampled


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(data, file, indent=2, sort_keys=True)
            file.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def evaluate(binary, out, repositories, vectors, family_list, labels, seed, sample_out=None, **options):
    """Publish outputs only when every source was measured; replace each file atomically."""
    out = Path(out)
    sample_out = Path(sample_out) if sample_out is not None else None
    if sample_out is not None and out.resolve() == sample_out.resolve():
        raise ValueError("report and sample need different paths")
    report, sampled = build_report(binary, repositories, vectors, family_list, labels, seed, **options)
    if sample_out is not None:
        write_json(sample_out, {"seed": seed, "findings": sampled})
    write_json(out, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="report file to write")
    parser.add_argument("--binary", default="target/release/basset")
    parser.add_argument("--previous", help="binary of the previous release, for the long-tail comparison")
    labeling = parser.add_mutually_exclusive_group()
    labeling.add_argument("--labels", type=Path, help="manual labels file (see eval_labels.py)")
    labeling.add_argument("--reuse-reference-labels", action="store_true",
                          help="reuse the aggregate only if the sample matches the pinned reference exactly")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--sample-out", type=Path, help="write the scored, metadata-only precision sample")
    args = parser.parse_args()
    try:
        labels = eval_labels.load(args.labels) if args.labels else {}
        vectors = eval_vectors.load_all()
        family_list = family_manifest.load()
    except (eval_labels.LabelError, eval_vectors.VectorError, family_manifest.FamilyError) as error:
        sys.exit(str(error))
    if args.sample_out is not None and args.out.resolve() == args.sample_out.resolve():
        parser.error("report and sample need different paths")
    resolve = lambda path: str(Path(path).resolve()) if os.sep in path else path
    reference = None
    if args.reuse_reference_labels:
        from eval_gate import BASELINE
        reference = json.loads(BASELINE.read_text(encoding="utf-8"))
    binary = resolve(args.binary)
    previous = resolve(args.previous) if args.previous else None
    introduced = set(rule_ids(binary)) - set(rule_ids(previous)) if previous else frozenset()
    report = evaluate(binary, args.out, noise.REPOSITORIES, vectors, family_list, labels, args.seed,
                      sample_out=args.sample_out, previous=previous, introduced=introduced, reference=reference)
    scored = report["families"]["scoring"]
    print(f"{len(scored)} families scored, precision {report['precision']['precision']}, report in {args.out}")


if __name__ == "__main__":
    main()
