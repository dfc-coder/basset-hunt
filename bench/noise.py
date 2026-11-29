#!/usr/bin/env python3
"""Count unique reported locations of Basset and Kingfisher on a fixed public-repository noise corpus.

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
# Kingfisher counts these audit fields when the repository scan did not finish.
INCOMPLETE_FIELDS = ("scan_partial", "scan_failed", "fetch_failed", "pending")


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


def kingfisher_incomplete(raw):
    """True when the first JSON document says a repository scan did not finish."""
    try:
        document = json.JSONDecoder().raw_decode(raw.lstrip())[0]
    except ValueError:
        sys.exit("kingfisher output is not JSON")
    audit = document.get("audit") if isinstance(document, dict) else None
    summary = audit.get("summary") if isinstance(audit, dict) else None
    if not isinstance(summary, dict) or any(type(summary.get(key)) is not int or summary[key] < 0
                                             for key in INCOMPLETE_FIELDS):
        sys.exit("kingfisher output has an invalid audit summary")
    return any(summary[key] for key in INCOMPLETE_FIELDS)


def locations(tool, mode, raw, root):
    """Unique (path, line) pairs. Commits are left out so both tools are counted the same way."""
    return {(h["path"], h["line"]) for h in bench_run.parse(tool, mode, raw, root)}


def scan(tool, binary, mode, name, work):
    argv, _ = bench_run.commands(tool, binary, mode, "." if mode == "fs" else str(work), None)
    result = subprocess.run(argv, cwd=work, capture_output=True, encoding="utf-8")
    if result.returncode not in bench_run.EXIT_CODES[tool]:
        sys.exit(f"{tool} exited {result.returncode} on {name}")
    if tool == "kingfisher" and kingfisher_incomplete(result.stdout):
        sys.exit(f"kingfisher reported an incomplete scan on {name}")
    return locations(tool, mode, result.stdout, work)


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


def run_noise(out, basset, kingfisher, repositories):
    """Scan every repository, then publish the noise block only when all of them completed."""
    # An inherited GIT_DIR would retarget git and the scanners, which must only see the paths they are given.
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        del os.environ[name]
    strip_noise(out)
    block = {"versions": {"basset": bench_run.check_version("basset", basset),
                          "kingfisher": bench_run.check_version("kingfisher", kingfisher)},
             "repositories": {}}
    with tempfile.TemporaryDirectory(prefix="basset-noise-") as tmp:
        root = Path(tmp).resolve()
        for name, repository in repositories.items():
            work = materialize(name, repository, root)
            counts = {tool: len(scan(tool, binary, repository["mode"], name, work))
                      for tool, binary in (("basset", basset), ("kingfisher", kingfisher))}
            block["repositories"][name] = {"commit": repository["commit"], **counts}
    publish(out, block)
    return block


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="benchmark directory; created when missing, report.json is updated")
    parser.add_argument("--basset", default="target/release/basset")
    parser.add_argument("--kingfisher", default="kingfisher")
    args = parser.parse_args()
    binaries = {t: str(Path(getattr(args, t)).resolve()) if os.sep in getattr(args, t) else getattr(args, t)
                for t in ("basset", "kingfisher")}
    block = run_noise(args.out, binaries["basset"], binaries["kingfisher"], REPOSITORIES)
    for name, result in block["repositories"].items():
        print(f"{name} {result['commit'][:12]}: basset {result['basset']}, kingfisher {result['kingfisher']}")


if __name__ == "__main__":
    main()
