#!/usr/bin/env python3
"""Black-box hostile-input checks for the basset binary.

Usage: fuzz_cli.py BASSET_BINARY [ITERATIONS]
Every run must end with exit 0, 1 or 2 inside the time and memory limits, with no panic
text, no file written outside the scan directory, and without printing the synthetic secret.
"""
import gzip
import io
import json
import os
import random
import resource
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

BIN = str(Path(sys.argv[1]).resolve())
ITERATIONS = int(sys.argv[2]) if len(sys.argv) > 2 else 150
SEED = int(os.environ.get("BASSET_FUZZ_SEED", "1"))
SECRET = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
TIME_LIMIT = 20
MEMORY_LIMIT = 1 << 30
rng = random.Random(SEED)
failures = []


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))


def run(name, args, cwd, stdin=None, allowed=(0, 1, 2), time_limit=TIME_LIMIT, rss_mb=MEMORY_LIMIT >> 20):
    started = time.perf_counter()
    try:
        proc = subprocess.run([BIN, *args], input=stdin, capture_output=True, cwd=cwd,
                              timeout=time_limit, preexec_fn=limits)
    except subprocess.TimeoutExpired:
        failures.append(f"{name}: no result within {time_limit}s")
        return None
    elapsed = time.perf_counter() - started
    text = proc.stdout + proc.stderr
    if proc.returncode not in allowed:
        failures.append(f"{name}: exit {proc.returncode}: {text[-300:]!r}")
    if b"panicked" in text or b"RUST_BACKTRACE" in text:
        failures.append(f"{name}: panic text: {text[-300:]!r}")
    if SECRET.encode() in text:
        failures.append(f"{name}: secret value in output")
    return proc, elapsed


def peak_rss_mb(args, cwd):
    """Peak RSS of the children, measured with a wrapper process."""
    code = ("import resource,subprocess,sys;"
            "subprocess.run(sys.argv[1:],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
            "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss//1024)")
    out = subprocess.run([sys.executable, "-c", code, BIN, *args], capture_output=True, cwd=cwd, text=True, timeout=60)
    return int(out.stdout.strip())


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def tar_bytes(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def adversarial(root: Path):
    cases = {}
    payload = f"TOKEN={SECRET}\n".encode()
    # Decompression bomb: ~1 GiB of zeros in about 1 MiB.
    comp = zlib.compressobj(9, zlib.DEFLATED, 31)
    bomb = b"".join(comp.compress(b"\0" * (1 << 20)) for _ in range(1024)) + comp.flush()
    cases["gzip-bomb"] = bomb
    nested = payload
    for _ in range(40):
        nested = gzip.compress(nested)
    cases["gzip-nested-40"] = nested
    cases["zip-20000-entries"] = zip_bytes([(f"f{i}", b"x") for i in range(20000)])
    cases["zip-bomb"] = zip_bytes([("zeros", b"\0" * (200 << 20))])
    header = bytearray(tar_bytes([("a", b"x")])[:512])
    header[124:136] = b"77777777777\0"            # claims ~8 GiB
    cases["tar-huge-claimed-size"] = bytes(header) + b"short"
    cases["tar-traversal-names"] = tar_bytes([("../../escape", payload), ("/abs/escape", payload)])
    cases["zip-traversal-names"] = zip_bytes([("../../escape", payload), ("/abs/escape", payload), ("C:\\x\\escape", payload)])
    b64 = payload
    import base64
    for _ in range(45):
        b64 = base64.b64encode(b64)
    cases["base64-nested-45"] = b64
    cases["base64-1MiB-run"] = base64.b64encode(os.urandom(750 << 10))
    cases["percent-hex-soup"] = (b"%41" * 400000) + b"=" + (b"41" * 400000)
    cases["long-single-line"] = b"a" * (8 << 20)
    cases["many-short-lines"] = b"x=1\n" * 2_000_000
    cases["zip-truncated"] = zip_bytes([("a", payload)])[:-10]
    cases["zip-lying-central-dir"] = zip_bytes([("a", payload)]).replace(b"PK\x01\x02", b"PK\x01\x02", 1)[:40] + b"\xff" * 200
    for name, data in cases.items():
        path = root / "scan" / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    return cases


def check_adversarial():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scan").mkdir()
        cases = adversarial(root)
        before = {p for p in root.rglob("*")}
        for name in cases:
            result = run(f"adversarial/{name}", ["fs", str(root / "scan" / name)], root)
            if result is None:
                continue
            proc, elapsed = result
            rss = peak_rss_mb(["fs", str(root / "scan" / name)], root)
            print(f"  {name:28} exit {proc.returncode} {elapsed:5.2f}s rss {rss:4d} MB")
            if rss > 700:
                failures.append(f"adversarial/{name}: peak RSS {rss} MB")
        created = {p for p in root.rglob("*")} - before
        if created:
            failures.append(f"files appeared while scanning: {sorted(map(str, created))[:5]}")
        assert not (root.parent / "escape").exists() and not Path("/abs/escape").exists()


def mutate(data: bytes) -> bytes:
    data = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(5)
        if op == 0 and data:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif op == 1 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif op == 2:
            at = rng.randrange(len(data) + 1)
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        elif op == 3 and data:
            start = rng.randrange(len(data))
            del data[start:start + rng.randint(1, 32)]
        else:
            del data[rng.randrange(len(data) + 1):]
    return bytes(data)


def check_mutated_files():
    payload = f"TOKEN={SECRET}\n".encode()
    seeds = [zip_bytes([("a/b", payload), ("c", b"x")]), tar_bytes([("a", payload)]),
             gzip.compress(payload), gzip.compress(tar_bytes([("n", payload)])),
             payload, b"V" + __import__("base64").b64encode(payload), b"%67hp_" + payload]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for i in range(ITERATIONS):
            data = mutate(rng.choice(seeds))
            path = root / f"in{i % 8}"
            path.write_bytes(data)
            run(f"mutated-file[{i}]", ["fs", str(path)], root, time_limit=10)
            run(f"mutated-stdin[{i}]", ["stdin"], root, stdin=data, time_limit=10)


def check_mutated_config():
    rule = ("[[rules]]\nid = 'fuzz-rule'\nregex = 'fz_[A-Z0-9]{8}'\nkeywords = ['fz_']\n"
            "description = 'fuzz'\n").encode()
    baseline = json.dumps({"version": 1, "entries": [{"rule": "r", "location_fingerprint": "sha256:" + "0" * 16}]}).encode()
    hostile_rules = [
        b"[[rules]]\nid='a'\nregex='(a+)+$'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='(a|aa)+$'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='a{1000}{1000}'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='(((((((((((((((((((((a)))))))))))))))))))))'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='\\p{L}{1000}\\p{L}{1000}\\p{L}{1000}'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='(?i)(?:\\w+\\s*){100000}'\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='['\nkeywords=['a']\n",
        b"[[rules]]\nid='a'\nregex='.*'\nkeywords=[]\n",
        b"\xff\xfe\x00",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "target.txt"
        target.write_bytes(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!\n" * 20000)
        for i, hostile in enumerate(hostile_rules):
            (root / "rules.toml").write_bytes(hostile)
            result = run(f"hostile-rules[{i}]", ["fs", str(target), "--rules", str(root / "rules.toml")], root, time_limit=15)
            if result:
                print(f"  hostile-rules[{i}] exit {result[0].returncode} {result[1]:5.2f}s")
        for i in range(ITERATIONS):
            (root / "rules.toml").write_bytes(mutate(rule))
            (root / "base.json").write_bytes(mutate(baseline))
            run(f"mutated-rules[{i}]", ["stdin", "--rules", str(root / "rules.toml")], root, stdin=b"fz_ABCD1234 ok", time_limit=10)
            run(f"mutated-baseline[{i}]", ["stdin", "--baseline", str(root / "base.json")], root, stdin=f"x={SECRET}\n".encode(), time_limit=10)


def main():
    print(f"seed {SEED}, {ITERATIONS} iterations")
    for stage in (check_adversarial, check_mutated_files, check_mutated_config):
        print(stage.__name__)
        stage()
    if failures:
        print(f"\n{len(failures)} FAILURES")
        for failure in failures[:40]:
            print(" -", failure)
        sys.exit(1)
    print("hostile-input checks passed")


if __name__ == "__main__":
    main()
