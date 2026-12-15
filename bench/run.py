#!/usr/bin/env python3
"""Score Basset on the internal regression corpus."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

EXIT_CODES = (0, 1)
CATEGORIES = ["plain", "encoded", "archive", "git-file", "git-message", "git-notes", "merge-resolution"]


def category(case):
    if case["source"] == "files":
        return "archive" if "archive" in case else "plain" if case["encoding"] == "plain" else "encoded"
    if case.get("scenario") == "merge-resolution":
        return "merge-resolution"
    return f"git-{case['field']}"


def measure(argv, cwd, out_file):
    """Run argv, capturing stdout and stderr; return (exit code, seconds, peak RSS in KB)."""
    start = time.monotonic()
    with open(out_file, "wb") as out, open(f"{out_file}.err", "wb") as err:
        proc = subprocess.Popen(argv, cwd=cwd, stdout=out, stderr=err)
        _, status, usage = os.wait4(proc.pid, 0)
    return os.waitstatus_to_exitcode(status), time.monotonic() - start, usage.ru_maxrss


def hit(path, line, commit=None):
    return {"path": os.path.normpath(path) if path else None, "line": line, "commit": commit}


def parse(raw):
    hits = []
    for line in raw.splitlines():
        rec = json.loads(line)
        if "location" in rec:
            hits.append(hit(rec["location"]["path"], rec["line"], rec["location"]["revision"]))
    return hits


def matches(case, mode, h):
    if (case["source"] == "git") != (mode == "git"):
        return False
    if "archive" in case:
        return (h["path"] or "").split("!")[0] == case["path"]
    field = case.get("field", "file")
    if field == "file":
        return h["path"] == case["path"] and h["line"] in (case["line"], case.get("companion_line"))
    if field == "message":
        return h["commit"] == case["commit"] and h["path"] in (None, f"{case['commit']}:message")
    return h["path"] in (case["commit"], f"{case['commit']}:notes")


def scan_command(binary, mode, work):
    return [binary, mode, "." if mode == "fs" else str(work.resolve()), "--format", "jsonl"]


def check_version(binary):
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, text=True)
    except OSError:
        sys.exit(f"basset not found: {binary}")
    fields = result.stdout.split()
    if result.returncode or len(fields) != 2 or fields[0] != "basset":
        sys.exit(f"basset version check failed: {binary}")
    return fields[1]


def leaked(values, texts):
    """Count secret values (or private key body lines) that appear in any output text."""
    needles = [part for v in values for part in v.splitlines() if "PRIVATE KEY" not in part]
    return sum(any(n in t for t in texts) for n in needles)


def score(cases, hits):
    detected = {c["id"] for c in cases if c["secret"] and any(matches(c, m, h) for m, h in hits)}
    fp = [h for m, h in hits if not any(c["secret"] and matches(c, m, h) for c in cases)]
    positives = [c for c in cases if c["secret"]]

    def group(key):
        rows = {}
        for c in positives:
            row = rows.setdefault(key(c), {"tp": 0, "misses": 0, "missed": []})
            if c["id"] in detected:
                row["tp"] += 1
            else:
                row["misses"] += 1
                row["missed"].append(c["id"])
        for row in rows.values():
            row["recall"] = round(row["tp"] / (row["tp"] + row["misses"]), 4)
        return rows

    tp = len(detected)
    return {"families": group(lambda c: c["family"]), "categories": group(category),
            "tp": tp, "fp": len(fp), "precision": round(tp / (tp + len(fp)), 4) if tp + len(fp) else 1.0,
            "recall": round(tp / len(positives), 4)}


def markdown(report):
    r = report["tools"]["basset"]
    lines = [f"Corpus: `{report['corpus']}` (seed {report['seed']}). Basset {r['version']}", "",
             "These project-authored cases are not evidence of detection quality on real sources.", ""]
    for title, key in (("Recall by family", "families"), ("Recall by category", "categories")):
        lines += [f"## {title}", "", "| | recall |", "|---|---|"]
        lines += [f"| {name} | {stats['recall']} |" for name, stats in sorted(r[key].items())]
        lines.append("")
    lines += ["## Overall", "", "| precision | recall | false positives | time (s) | peak RSS (MB) |", "|---|---|---|---|---|"]
    lines.append(f"| {r['precision']} | {r['recall']} | {r['fp']} | {r['time_s']} | {round(r['max_rss_kb'] / 1024)} |")
    missed = sorted(case for row in r["families"].values() for case in row["missed"])
    lines += ["", "## Missed cases", "", ", ".join(missed) or "none"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="output directory; must not exist")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--basset", default="target/release/basset")
    args = parser.parse_args()
    if args.out.exists():
        parser.error(f"{args.out} already exists")
    binary = str(Path(args.basset).resolve()) if os.sep in args.basset else args.basset
    version = check_version(binary)
    corpus = args.out / "corpus"
    subprocess.run([sys.executable, str(Path(__file__).with_name("generate.py")), str(corpus), "--seed", str(args.seed)], check=True)
    tree = args.out / "tree"
    for name in ("files", "encoded", "archives"):
        shutil.copytree(corpus / name, tree / name)
    labels = json.loads((corpus / "labels.json").read_text())
    cases = labels["cases"]
    hits, seconds, rss, texts = [], 0.0, 0, []
    for mode, cwd in (("fs", tree), ("git", corpus / "repo")):
        raw_file = args.out / f"basset-{mode}.out"
        code, spent, peak = measure(scan_command(binary, mode, cwd), cwd, raw_file)
        if code not in EXIT_CODES:
            sys.exit(f"basset {mode} exited {code}")
        raw = raw_file.read_text()
        hits += [(mode, h) for h in parse(raw)]
        texts += [raw, Path(f"{raw_file}.err").read_text(errors="replace")]
        seconds, rss = seconds + spent, max(rss, peak)
    stats = score(cases, hits) | {"version": version, "time_s": round(seconds, 3), "max_rss_kb": rss,
                                 "leaked_values": leaked(labels["secret_values"], texts)}
    report = {"version": 1, "corpus": "internal-regression", "seed": args.seed, "tools": {"basset": stats}}
    (args.out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (args.out / "report.md").write_text(markdown(report))
    print(markdown(report))


if __name__ == "__main__":
    main()
