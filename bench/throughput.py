#!/usr/bin/env python3
"""Compare same-machine input throughput against a published Basset binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from noise import REPOSITORIES, git, materialize

MIN_RATIO = 0.8
TRIALS = 3


def input_bytes(work, mode):
    if mode == "fs":
        entries = subprocess.check_output(["git", "ls-files", "-z"], cwd=work).split(b"\0")
        paths = (work / os.fsdecode(name) for name in entries if name)
        return sum(p.stat().st_size for p in paths if not p.is_symlink() and p.is_file())
    objects = git(work, "rev-list", "--objects", "--no-object-names", "--all", "HEAD")
    sizes = subprocess.check_output(["git", "cat-file", "--batch-check=%(objecttype) %(objectsize)"],
                                    input=objects + "\n", text=True, cwd=work)
    return sum(int(row.split()[1]) for row in sizes.splitlines() if row.startswith("blob "))


def measure(binaries, command, cwd, size, data=None):
    if size <= 0:
        raise ValueError("throughput input is empty")
    timings = {name: [] for name in binaries}
    for trial in range(TRIALS):
        order = list(binaries.items())
        if trial % 2:
            order.reverse()
        for name, binary in order:
            start = time.perf_counter()
            # v1.0.2 has no --format; both binaries use JSONL when stdout is not a TTY.
            proc = subprocess.run([binary, *command], cwd=cwd, input=data,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
            elapsed = time.perf_counter() - start
            if proc.returncode not in (0, 1):
                raise ValueError(f"{name}: {command[0]} exited {proc.returncode}; no comparison produced")
            timings[name].append(elapsed)
    median = {name: statistics.median(values) for name, values in timings.items()}
    return {"input_bytes": size, "samples_seconds": timings, "median_seconds": median,
            "MB_per_second": {name: size / 1_000_000 / seconds for name, seconds in median.items()},
            "ratio": median["published"] / median["candidate"]}


def compare(binaries, root, repositories):
    workloads = {}
    for name, repository in repositories.items():
        work = materialize(name, repository, root)
        mode = repository["mode"]
        size = input_bytes(work, mode)
        workloads[name] = {"mode": mode, "commit": repository["commit"],
                           **measure(binaries, [mode, "."], work, size)}

    # Paired synthetic input measures the extra cost of common keywords, not individual rule latency.
    generic = b"key=example\ntoken=example\nsecret=example\npassword=example\n"
    control = b"a01=example\nb0002=example\nc00003=example\nd0000004=example\n"
    for name, row in (("generic-keywords", generic), ("control", control)):
        data = row * 18750
        workloads[name] = measure(binaries, ["stdin"], root, len(data), data)
    return workloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("published", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    binaries = {name: getattr(args, name).resolve(strict=True) for name in ("published", "candidate")}
    for key in list(os.environ):
        if key.startswith("GIT_"):
            del os.environ[key]
    try:
        hashes = {}
        for name, binary in binaries.items():
            with binary.open("rb") as handle:
                hashes[name] = hashlib.file_digest(handle, "sha256").hexdigest()
        with tempfile.TemporaryDirectory(prefix="basset-throughput-") as tmp:
            workloads = compare(binaries, Path(tmp), REPOSITORIES)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"throughput: {error}\n")
    measured = {*REPOSITORIES, "generic-keywords"}
    passed = all(workloads[name]["ratio"] >= MIN_RATIO for name in measured)
    print(json.dumps({"minimum_ratio": MIN_RATIO, "sha256": hashes,
                      "workloads": workloads, "passed": passed}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
