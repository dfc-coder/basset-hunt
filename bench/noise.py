#!/usr/bin/env python3
"""Count unique reported locations of Basset on a fixed public-repository noise corpus.

Adds a `noise` block to OUT/report.json and keeps the fields run.py wrote there. Nothing is published
unless every repository was fetched at its pinned commit and scanned to completion.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import run as bench_run

# "git" scans the full history with `basset git`; "fs" fetches only a depth-1 snapshot and scans it with `basset fs`.
REPOSITORIES = {
    "schollz/croc": {"url": "https://github.com/schollz/croc.git",
                     "commit": "91f07e7cecf0dce2951f3f58a5c6313f3b69ef8d", "mode": "git"},
    "rails/rails": {"url": "https://github.com/rails/rails.git",
                    "commit": "3f290b759c8e2ffe7c257951b1255740751355e4", "mode": "fs"},
    "django/django": {"url": "https://github.com/django/django.git",
                      "commit": "47fe39af56ecd0ad73b9c7562511015e96b91b80", "mode": "fs"},
}


def git(work, *args):
    """Run git in work and return its stdout; a failure stops the run without repository output."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    done = subprocess.run(["git", "-C", str(work), *args], capture_output=True, text=True, env=env)
    if done.returncode:
        sys.exit(f"git {args[0]} failed in {work.name} (exit {done.returncode})")
    return done.stdout.strip()


def check_head(name, pinned, head):
    if head != pinned:
        sys.exit(f"{name}: checked out {head}, pinned {pinned}")


def materialize(name, repository, root):
    """Fetch only the pinned commit into a new repository with no refs, then check it out detached."""
    work = root / name.replace("/", "__")
    work.mkdir()
    git(work, "init", "--quiet")
    # Repository content must not run hooks, so they are pointed at a path that holds none.
    git(work, "config", "core.hooksPath", os.devnull)
    depth = ["--depth", "1"] if repository["mode"] == "fs" else []
    git(work, "fetch", "--quiet", "--no-tags", *depth, repository["url"], repository["commit"])
    git(work, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    check_head(name, repository["commit"], git(work, "rev-parse", "HEAD"))
    return work


def locations(raw):
    """Count a (path, line) pair once, even if it appears across several commits."""
    return {(h["path"], h["line"]) for h in bench_run.parse(raw)}


def scan(binary, mode, name, work):
    argv = bench_run.scan_command(binary, mode, work)
    result = subprocess.run(argv, cwd=work, capture_output=True, encoding="utf-8")
    if result.returncode not in bench_run.EXIT_CODES:
        sys.exit(f"basset exited {result.returncode} on {name}")
    return locations(result.stdout)


def strip_noise(out):
    """Remove a noise block left by an earlier run, so a run that fails cannot leave it looking current."""
    path = out / "report.json"
    if not path.exists():
        return
    report = json.loads(path.read_text())
    if "noise" in report:
        del report["noise"]
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


def publish(out, block):
    """Write the noise block into report.json next to the run.py fields, creating the directory if needed."""
    path = out / "report.json"
    report = json.loads(path.read_text()) if path.exists() else {}
    report["noise"] = block
    out.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name("report.json.tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def run_noise(out, basset, repositories):
    """Scan every repository, then publish the noise block only when all of them completed."""
    # An inherited GIT_DIR would retarget git and the scanners, which must only see the paths they are given.
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        del os.environ[name]
    strip_noise(out)
    block = {"versions": {"basset": bench_run.check_version(basset)}, "repositories": {}}
    with tempfile.TemporaryDirectory(prefix="basset-noise-") as tmp:
        root = Path(tmp).resolve()
        for name, repository in repositories.items():
            work = materialize(name, repository, root)
            count = len(scan(basset, repository["mode"], name, work))
            block["repositories"][name] = {"commit": repository["commit"], "basset": count}
    publish(out, block)
    return block


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="benchmark directory; created when missing, report.json is updated")
    parser.add_argument("--basset", default="target/release/basset")
    args = parser.parse_args()
    basset = str(Path(args.basset).resolve()) if os.sep in args.basset else args.basset
    block = run_noise(args.out, basset, REPOSITORIES)
    for name, result in block["repositories"].items():
        print(f"{name} {result['commit'][:12]}: basset {result['basset']}")


if __name__ == "__main__":
    main()
