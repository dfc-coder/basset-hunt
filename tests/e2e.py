"""Run against the compiled CLI. All credential-shaped values are synthetic."""
import base64
import gzip
import hashlib
import hmac
import io
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import signal
import sqlite3
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile

BIN = Path(sys.argv[1]).resolve()
TOKEN = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
INTERNAL_TOKEN = "acme_internal_" + "".join(
    secrets.choice(string.ascii_uppercase + string.digits) for _ in range(24)
)
KEY = secrets.token_bytes(32)
ENV = {**os.environ, "BASSET_HMAC_KEY": KEY.hex()}
# Split so this file does not match the URL-credential rules and needs no line-based baseline entries.
SEP = ":" + "//"


def detector_ids(legacy: str) -> set[str]:
    rules = Path(__file__).resolve().parents[1] / "rules"
    return {legacy} | {
        rule["id"] for path in rules.glob("*.toml")
        for rule in tomllib.loads(path.read_text(encoding="utf-8")).get("rules", [])
        if legacy in rule.get("replaces", [])
    }


def scan(*args: str, data: str = "", code: int = 0) -> list[dict]:
    run = subprocess.run([BIN, *args], input=data, text=True, capture_output=True, env=ENV)
    assert TOKEN not in run.stdout + run.stderr, "source value exposed in output"
    assert INTERNAL_TOKEN not in run.stdout + run.stderr, "custom source value exposed in output"
    assert run.returncode == code, (args, run.returncode, run.stderr)
    return [json.loads(line) for line in run.stdout.splitlines()]


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def startup_budget() -> None:
    started = time.perf_counter()
    run = subprocess.run(
        [BIN, "stdin"], input="ok", text=True, capture_output=True, env=ENV, timeout=2
    )
    elapsed = time.perf_counter() - started
    assert run.returncode == 0 and not run.stdout, run.stderr
    assert elapsed < 0.3, f"2-byte stdin scan took {elapsed:.3f}s"

    with tempfile.TemporaryDirectory() as temp:
        rules = Path(temp) / "startup-rules.toml"
        rules.write_text(
            "[[rules]]\nid = 'startup-custom-rule'\nregex = 'startup_[A-Z0-9]{8}'\n"
            "keywords = ['startup_']\n"
        )
        started = time.perf_counter()
        custom = subprocess.run(
            [BIN, "stdin", "--rules", str(rules)], input="ok", text=True,
            capture_output=True, env=ENV, timeout=2,
        )
        custom_elapsed = time.perf_counter() - started
        assert custom.returncode == 0 and not custom.stdout, custom.stderr
        assert custom_elapsed < 0.3, f"2-byte stdin scan with --rules took {custom_elapsed:.3f}s"

    if sys.platform == "linux":
        import resource

        rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
        assert rss_mib < 100, f"2-byte stdin scan used {rss_mib:.1f} MiB RSS"


def binary_throughput() -> None:
    """Keyword-dense binary data must not push the regex engine into its slow fallback."""
    import random

    rng = random.Random(7)
    words = [b"api_key=", b"password:", b"token ", b"secret=", b"Authorization: Bearer ", b"AKIA"]
    data = b"".join(rng.randbytes(48) + rng.choice(words) for _ in range(130000))
    started = time.perf_counter()
    run = subprocess.run([BIN, "stdin", "--max-decode-depth", "0"], input=data,
                         capture_output=True, env=ENV, timeout=60)
    elapsed = time.perf_counter() - started
    assert run.returncode in (0, 1), run.stderr
    assert elapsed < 1.5, f"{len(data) >> 20} MiB of binary data took {elapsed:.1f}s"


def assert_no_fragment(output: str, secret: str, size: int = 8) -> None:
    """No run of `size` characters of the secret may appear, not just the whole value."""
    for start in range(len(secret) - size + 1):
        assert secret[start:start + size] not in output, f"secret fragment at {start} in output"


def init_repo(repo: Path) -> None:
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "Test User")
    git(repo, "config", "user.email", "test@invalid.local")


def commit_file(repo: Path, name: str, message: str) -> str:
    (repo / name).write_text("ordinary content\n")
    git(repo, "add", "--", name)
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


def commit_metadata() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        leaked = commit_file(repo, "a.txt", f"seed\n\nAPI token {TOKEN}\n")
        clean = commit_file(repo, "b.txt", "clean commit")
        added = commit_file(repo, "c.txt", f"add c\n\nline two\nTOKEN={TOKEN}\n")

        history = scan("git", str(repo), code=1)
        messages = {r["location"]["revision"]: r for r in history if r.get("field") == "message"}
        assert set(messages) == {leaked, added}, messages.keys()
        assert messages[added]["line"] == 4 and messages[leaked]["line"] == 3
        assert messages[added]["location"]["path"] == f"{added}:message"
        assert messages[added]["location"]["blob"] is None

        ranged = scan("git-range", str(repo), "--base", clean, "--head", added, code=1)
        assert [r["location"]["revision"] for r in ranged if r.get("field") == "message"] == [added]
        assert not any(r.get("field") == "message" and r["location"]["revision"] == leaked for r in ranged)
        scan("git-range", str(repo), "--base", leaked, "--head", clean)

        git(repo, "notes", "--ref=review", "add", "-m", f"reviewed\nTOKEN={TOKEN}", clean)
        notes = [r for r in scan("git", str(repo), code=1) if r.get("field") == "notes"]
        assert [(r["location"]["revision"], r["line"]) for r in notes] == [(clean, 2)], notes
        assert notes[0]["location"]["path"] == f"{clean}:notes"
        in_range = scan("git-range", str(repo), "--base", leaked, "--head", clean, code=1)
        assert [r["location"]["revision"] for r in in_range if r.get("field") == "notes"] == [clean]
        outside = scan("git-range", str(repo), "--base", clean, "--head", added, code=1)
        assert not any(r.get("field") == "notes" for r in outside)

        sarif_run = subprocess.run(
            [BIN, "git-range", str(repo), "--base", clean, "--head", added, "--format", "sarif"],
            text=True, capture_output=True, env=ENV)
        assert sarif_run.returncode == 1 and TOKEN not in sarif_run.stdout + sarif_run.stderr
        results = json.loads(sarif_run.stdout)["runs"][0]["results"]
        assert len(results) == 1, results
        location = results[0]["locations"][0]
        assert "physicalLocation" not in location
        assert location["logicalLocations"][0]["name"] == "message"
        assert location["logicalLocations"][0]["fullyQualifiedName"] == f"{added}:message"
        assert results[0]["properties"]["field"] == "message" and results[0]["properties"]["line"] == 4
        assert results[0]["message"]["text"] == "Potential secret detected."

        commit_file(repo, "d.txt", "long message\n" + "x" * 3000)
        scan("git", str(repo), "--max-bytes", "1024", code=2)

    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        base = commit_file(repo, "a.txt", "seed")
        (repo / "b.txt").write_text("ordinary content\n")
        git(repo, "add", "--", "b.txt")
        identity = {**os.environ, "GIT_AUTHOR_NAME": f"dev {TOKEN}",
                    "GIT_COMMITTER_EMAIL": f"{TOKEN}@invalid.local"}
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "identity"], env=identity, check=True)
        head = git(repo, "rev-parse", "HEAD")
        found = scan("git", str(repo), code=1)
        assert {(r["location"]["revision"], r["field"], r["line"]) for r in found if r.get("field")} == {
            (head, "author", 1), (head, "committer", 1)}, found
        assert {r["location"]["path"] for r in found} == {f"{head}:author", f"{head}:committer"}
        ranged = scan("git-range", str(repo), "--base", base, "--head", head, code=1)
        assert {r["field"] for r in ranged} == {"author", "committer"}
        scan("git-range", str(repo), "--base", head, "--head", head, code=2)


def binaries_in_range() -> None:
    """A binary the range adds is scanned whole; one it modifies has no line map and is incomplete."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        base = commit_file(repo, "a.txt", "base")
        (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00 binary payload")
        git(repo, "add", "--", "logo.png")
        git(repo, "commit", "-qm", "add image")
        image = git(repo, "rev-parse", "HEAD")
        scan("git-range", str(repo), "--base", base, "--head", image)

        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("app/config", f"x\nGITHUB_TOKEN={TOKEN}\n")
        (repo / "bundle.zip").write_bytes(bundle.getvalue())
        git(repo, "add", "--", "bundle.zip")
        git(repo, "commit", "-qm", "add archive with a secret")
        archived = git(repo, "rev-parse", "HEAD")
        rows = scan("git-range", str(repo), "--base", image, "--head", archived, code=1)
        assert [(r["location"]["path"], r["archive_entry"], r["line"]) for r in rows] == [("bundle.zip", "app/config", 2)], rows

        (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00 changed payload")
        git(repo, "add", "--", "logo.png")
        git(repo, "commit", "-qm", "change image")
        changed = git(repo, "rev-parse", "HEAD")
        scan("git-range", str(repo), "--base", archived, "--head", changed, code=2)


def octopus_merge() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        (repo / "f.txt").write_text("one\ntwo\n")
        git(repo, "add", "--", "f.txt")
        git(repo, "commit", "-qm", "base")
        base = git(repo, "rev-parse", "HEAD")
        for branch in ("b1", "b2"):
            git(repo, "switch", "-qc", branch, base)
            commit_file(repo, f"{branch}.txt", f"add {branch}")
        git(repo, "switch", "-q", "main")
        git(repo, "merge", "--no-ff", "--no-commit", "-q", "b1", "b2")
        (repo / "f.txt").write_text(f"one\ntwo\nTOKEN={TOKEN}\n")
        git(repo, "add", "--", "f.txt")
        git(repo, "commit", "-qm", "octopus merge")
        head = git(repo, "rev-parse", "HEAD")
        assert len(git(repo, "rev-list", "--parents", "-n", "1", head).split()) == 4, "not an octopus"

        found = scan("git-range", str(repo), "--base", base, "--head", head, code=1)
        merged = [r for r in found if r["location"]["revision"] == head]
        assert [(r["location"]["path"], r["line"]) for r in merged] == [("f.txt", 3)], found
        for branch in ("b1", "b2"):
            assert all(r["location"]["path"] != f"{branch}.txt" for r in found), "imports must not be reported"


def offline_without_verify() -> None:
    """A scan opens no socket unless --verify is set: a fake proxy must see no connection."""
    import socket
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(1.0)
    proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
    env = {**ENV, "ALL_PROXY": proxy, "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "https_proxy": proxy}
    run = subprocess.run([BIN, "stdin"], input=f"GITHUB_TOKEN={TOKEN}\n", text=True,
                         capture_output=True, env=env)
    assert run.returncode == 1 and TOKEN not in run.stdout + run.stderr
    try:
        listener.accept()
    except socket.timeout:
        return
    raise AssertionError("a scan without --verify opened a network connection")


def blast_radius_flags() -> None:
    """--blast-radius needs --verify and --format html; without both it exits 2 before any connection."""
    import socket
    with tempfile.TemporaryDirectory() as tmp:
        cases = [
            ["--blast-radius", "--format", "jsonl"],
            ["--blast-radius", "--verify", "--format", "jsonl"],
            ["--blast-radius", "--format", "html", "--output", str(Path(tmp) / "r.html")],
        ]
        for flags in cases:
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            listener.settimeout(2.0)
            env = proxied_env(listener.getsockname()[1])
            run = subprocess.run([BIN, "stdin", *flags], input=f"GITHUB_TOKEN={TOKEN}\n", text=True,
                                 capture_output=True, env=env)
            assert run.returncode == 2 and "--blast-radius requires --verify and --format html" in run.stderr, (flags, run.returncode, run.stderr)
            try:
                listener.accept()
            except socket.timeout:
                listener.close()
                continue
            raise AssertionError(f"{flags} opened a network connection")


def proxied_env(port: int) -> dict:
    proxy = f"http://127.0.0.1:{port}"
    return {**ENV, "ALL_PROXY": proxy, "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "https_proxy": proxy}


def verify_flag() -> None:
    import socket
    plain = scan("stdin", data=f"GITHUB_TOKEN={TOKEN}\n", code=1)
    assert all("verification" not in row for row in plain), "offline output must not change"

    # With --verify the only host contacted for a GitHub token is api.github.com.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(15)
    run = subprocess.Popen([BIN, "stdin", "--verify"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=proxied_env(listener.getsockname()[1]))
    run.stdin.write(f"GITHUB_TOKEN={TOKEN}\n".encode())
    run.stdin.close()
    connection, _ = listener.accept()
    received = b""
    while b"\r\n" not in received:
        chunk = connection.recv(4096)
        assert chunk, f"proxy connection closed early: {received!r}"
        received += chunk
    first_line = received.split(b"\r\n")[0]
    assert first_line == b"CONNECT api.github.com:443 HTTP/1.1", first_line
    assert TOKEN.encode() not in first_line
    connection.close()
    out, err = run.communicate(timeout=30)
    assert run.returncode == 1 and TOKEN.encode() not in out + err
    rows = [json.loads(line) for line in out.splitlines()]
    assert rows and all(row["verification"] == {"status": "error", "source": "live"} for row in rows), rows
    listener.close()

    # A provider that never answers ends in `error` after the 10 s timeout, never in `inactive`.
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(8)
    started = time.perf_counter()
    run = subprocess.Popen([BIN, "stdin", "--verify"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=proxied_env(silent.getsockname()[1]))
    out, err = run.communicate(f"GITHUB_TOKEN={TOKEN}\n".encode(), timeout=40)
    elapsed = time.perf_counter() - started
    assert 8 <= elapsed < 25, f"timeout took {elapsed:.1f}s"
    assert run.returncode == 1 and TOKEN.encode() not in out + err
    assert all(json.loads(line)["verification"]["status"] == "error" for line in out.splitlines())
    silent.close()

    # Families without a verifier make no request and are `unsupported`.
    app_token = "ghs_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    rows = scan("stdin", "--verify", data=f"hook={app_token}\n", code=1)
    assert rows and all(row["verification"] == {"status": "unsupported", "source": "live"} for row in rows), rows
    scan("stdin", "--verify", "--results=verified", data=f"hook={app_token}\n", code=0)
    refused = subprocess.run([BIN, "stdin", "--results=verified"], input="x", text=True,
                             capture_output=True, env=ENV)
    assert refused.returncode == 2 and "--inventory or --verify" in refused.stderr


def placeholder_safelist() -> None:
    """Placeholders from medium rules are dropped before counting; a bundled high-confidence token still reports."""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        rules = root / "safe-token-rules.toml"
        rules.write_text(
            "[[rules]]\nid = 'safe-token'\ndescription = 'Safe-list probe'\n"
            "regex = 'SAFE_TOKEN=(\\S+)'\nkeywords = ['SAFE_TOKEN=']\nsecretGroup = 1\n"
            "confidence = 'medium'\n"
            "[[rules]]\nid = 'safe-partial'\ndescription = 'Partial capture probe'\n"
            "regex = 'SAFE_PART=user:(\\S+)'\nkeywords = ['SAFE_PART=']\nsecretGroup = 1\n"
            "confidence = 'medium'\n"
        )

        def run_rules(line: str) -> tuple[int, list[dict], dict]:
            # One sample per process: a `SMTP_PASSWORD` line would make the bundled smtp rule capture the next line.
            run = subprocess.run([BIN, "stdin", "--rules", str(rules)], input=line + "\n",
                                 text=True, capture_output=True, env=ENV)
            assert TOKEN not in run.stdout + run.stderr and INTERNAL_TOKEN not in run.stdout + run.stderr
            summary = json.loads(run.stderr.splitlines()[-1])
            return run.returncode, [json.loads(row) for row in run.stdout.splitlines()], summary

        suppressed = {
            "environment variable name": "SAFE_TOKEN=SMTP_PASSWORD",
            "marker word": "SAFE_TOKEN=my-smtp-password",
            "repeated character": "SAFE_TOKEN=0000000000000000",
            "documentation URL": "SAFE_TOKEN=https://user:PASSWORD@example.com/path",
            "documentation subdomain": "SAFE_TOKEN=https://user:PASSWORD@api.example.com/path",
        }
        for label, line in suppressed.items():
            code, rows, summary = run_rules(line)
            assert code == 0 and not rows, (label, code)
            assert summary["candidates"] == 0 and summary["incomplete"] == 0, (label, summary)

        reported = {
            "all caps with digits": ("SAFE_TOKEN=Z9_X8Q7R6T5", "safe-token"),
            "marker inside a word": ("SAFE_TOKEN=MyPassword", "safe-token"),
            "marker with digit": ("SAFE_TOKEN=sample-7fK2", "safe-token"),
            "lookalike host": (f"SAFE_TOKEN=https{SEP}user:s3cr3t@notexample.com/path", "safe-token"),
            "localhost": (f"SAFE_TOKEN=https{SEP}user:s3cr3t@localhost/path", "safe-token"),
            "loopback address": (f"SAFE_TOKEN=https{SEP}user:s3cr3t@127.0.0.1/path", "safe-token"),
            "URL credential without whole-URL capture": ("SAFE_PART=user:s3cr3t@api.example.com/path", "safe-partial"),
        }
        for label, (line, detector) in reported.items():
            code, rows, summary = run_rules(line)
            matches = [row for row in rows if row["detector"] == detector]
            assert code == 1 and len(matches) == 1 and summary["incomplete"] == 0, (label, code, summary)

        bundled = scan("stdin", data=f"DOC=https://example.com/path/{TOKEN}\nDOC=https://user:{TOKEN}@example.com/path\n", code=1)
        github_ids = detector_ids("github-pat")
        assert {row["line"] for row in bundled if row["detector"] in github_ids} == {1, 2}, bundled

        baseline = root / "baseline.json"
        suppressed_only = subprocess.run(
            [BIN, "stdin", "--rules", str(rules), "--write-baseline", str(baseline)],
            input=suppressed["repeated character"] + "\n", text=True, capture_output=True, env=ENV,
        )
        assert suppressed_only.returncode == 0, suppressed_only.returncode
        assert json.loads(baseline.read_text())["entries"] == []
        baseline.unlink()
        mixed = subprocess.run(
            [BIN, "stdin", "--rules", str(rules), "--write-baseline", str(baseline)],
            input=suppressed["repeated character"] + "\n" + reported["all caps with digits"][0] + "\n",
            text=True, capture_output=True, env=ENV,
        )
        assert mixed.returncode == 0, mixed.returncode
        entries = json.loads(baseline.read_text())["entries"]
        assert [entry["rule"] for entry in entries] == ["safe-token"], entries


def view_dispatch() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.sarif"
        report.write_text("not read without a TTY")
        no_tty = subprocess.run([BIN, "view", str(report)], text=True, capture_output=True, env=ENV)
        assert no_tty.returncode == 2 and "interactive terminal" in no_tty.stderr, no_tty.stderr
        scan_option = subprocess.run(
            [BIN, "view", str(report), "--verify"], text=True, capture_output=True, env=ENV
        )
        assert scan_option.returncode == 2 and "scan-only options" in scan_option.stderr, scan_option.stderr
        baseline = Path(tmp) / "must-not-exist.json"
        write_option = subprocess.run(
            [BIN, "view", str(report), "--write-baseline", str(baseline)],
            text=True, capture_output=True, env=ENV,
        )
        assert write_option.returncode == 2 and "scan-only options" in write_option.stderr, write_option.stderr
        default_scan_option = subprocess.run(
            [BIN, "view", str(report), "--max-bytes", "8388608"],
            text=True, capture_output=True, env=ENV,
        )
        assert default_scan_option.returncode == 2 and "scan-only options" in default_scan_option.stderr
        assert not baseline.exists(), "view must not write a baseline"

    no_path = {**ENV, "PATH": ""}
    rules = subprocess.run([BIN, "rules"], text=True, capture_output=True, env=no_path)
    assert rules.returncode == 0 and json.loads(rules.stdout)["catalog_rules"] >= 100, rules.stderr
    scan_without_view_tools = subprocess.run(
        [BIN, "stdin"], input="ordinary text", text=True, capture_output=True, env=no_path
    )
    assert scan_without_view_tools.returncode == 0 and not scan_without_view_tools.stdout


def install_hook() -> None:
    def install(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([BIN, *args], text=True, capture_output=True, env=ENV)

    def commit(repo: Path, message: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", repo, "commit", "-qm", message], text=True, capture_output=True, env=ENV)

    with tempfile.TemporaryDirectory() as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        init_repo(repo)
        installed = install("install-hook", str(repo))
        assert installed.returncode == 0, installed.stderr
        hook = repo / ".git" / "hooks" / "pre-commit"
        assert os.name == "nt" or os.access(hook, os.X_OK)
        leak = repo / "deploy.env"
        leak.write_text(f"GITHUB_TOKEN={TOKEN}\n")
        git(repo, "add", "--", leak.name)
        blocked = commit(repo, "leak")
        assert blocked.returncode != 0 and TOKEN not in blocked.stdout + blocked.stderr
        git(repo, "rm", "-qf", "--", leak.name)
        commit_file(repo, "notes.txt", "clean")
        # `commit -a` runs the hook on a temporary index (GIT_INDEX_FILE), which the scan must still see.
        (repo / "notes.txt").write_text(f"GITHUB_TOKEN={TOKEN}\n")
        blocked_all = subprocess.run(["git", "-C", repo, "commit", "-aqm", "leak"], text=True, capture_output=True, env=ENV)
        assert blocked_all.returncode != 0 and TOKEN not in blocked_all.stdout + blocked_all.stderr
        git(repo, "checkout", "--", "notes.txt")
        assert install("install-hook", str(repo)).returncode == 0, "installing twice must work"

        foreign = Path(temp) / "foreign"
        foreign.mkdir()
        init_repo(foreign)
        own = foreign / ".git" / "hooks" / "pre-commit"
        own.parent.mkdir(exist_ok=True)
        own.write_text("#!/bin/sh\necho mine\n")
        refused = install("install-hook", str(foreign))
        assert refused.returncode == 2 and "already exists" in refused.stderr, refused.stderr
        assert own.read_text() == "#!/bin/sh\necho mine\n"
        option = install("--verify", "install-hook", str(foreign))
        assert option.returncode == 2 and "scan-only options" in option.stderr, option.stderr


def format_option() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\n")
        default = subprocess.run([BIN, "fs", str(sample)], text=True, capture_output=True, env=ENV)
        for value in ("auto", "jsonl"):
            explicit = subprocess.run(
                [BIN, "fs", str(sample), "--format", value], text=True, capture_output=True, env=ENV
            )
            assert explicit.returncode == 1 and explicit.stdout == default.stdout, (value, explicit.stderr)
        sarif_on_fs = subprocess.run(
            [BIN, "fs", str(sample), "--format", "sarif"], text=True, capture_output=True, env=ENV
        )
        assert sarif_on_fs.returncode == 2 and "requires git-range" in sarif_on_fs.stderr, sarif_on_fs.stderr
        assert not sarif_on_fs.stdout, "a rejected format must not print a report"
        for command in (["records"], ["rules"], ["fingerprint"]):
            rejected = subprocess.run(
                [BIN, *command, "--format", "jsonl"], input="ok", text=True, capture_output=True, env=ENV
            )
            message = f"--format is not accepted by {command[0]}"
            assert rejected.returncode == 2 and message in rejected.stderr, (command, rejected.stderr)
        report = Path(tmp) / "report.sarif"
        report.write_text("not read")
        view = subprocess.run(
            [BIN, "view", str(report), "--format", "jsonl"], text=True, capture_output=True, env=ENV
        )
        assert view.returncode == 2 and "scan-only options" in view.stderr, view.stderr


def text_format() -> None:
    other = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\nOTHER={other}\n")
        run = subprocess.run(
            [BIN, "fs", str(sample), "--format", "text"], text=True, capture_output=True, env=ENV
        )
        assert run.returncode == 1, run.stderr
        for secret in (TOKEN, other):
            assert_no_fragment(run.stdout + run.stderr, secret)
        assert not run.stdout.lstrip().startswith("{"), "text format must not print JSON"
        assert "verification not requested (add --verify)" in run.stdout, run.stdout
        wheres = [line for line in run.stdout.splitlines() if line.startswith("   Where")]
        assert len(wheres) == 2 and "sample.env:1" in wheres[0] and "sample.env:2" in wheres[1], run.stdout


def html_output() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\n")
        report = Path(tmp) / "report.html"
        run = subprocess.run(
            [BIN, "fs", str(sample), "--format", "html", "--output", str(report)],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 1 and run.stdout == "", (run.returncode, run.stderr)
        assert_no_fragment(run.stderr, TOKEN)
        if os.name == "posix":
            assert report.stat().st_mode & 0o777 == 0o600, oct(report.stat().st_mode)
        html = report.read_text(encoding="utf-8")
        assert '<meta name="generator" content="basset-report">' in html, html
        assert "Coverage: COMPLETE" in html and TOKEN not in html

        missing = subprocess.run(
            [BIN, "fs", str(sample), "--format", "html"], text=True, capture_output=True, env=ENV,
        )
        assert missing.returncode == 2 and "--output" in missing.stderr and not missing.stdout, missing.stderr
        again = subprocess.run(
            [BIN, "fs", str(sample), "--format", "html", "--output", str(report)],
            text=True, capture_output=True, env=ENV,
        )
        assert again.returncode == 2 and "already exists" in again.stderr, again.stderr
        assert report.read_text(encoding="utf-8") == html, "an existing report must be left untouched"


def html_cards() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        root.mkdir()
        hostile = "<img src=x onerror=alert(1)>.env"
        for name in ("a.env", "b.env"):
            (root / name).write_text(f"TOKEN={TOKEN}\n")
        # A ZIP entry can carry angle brackets without creating an invalid Windows path.
        with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
            archive.writestr(hostile, f"TOKEN={TOKEN}\n")
        report = Path(tmp) / "report.html"
        run = subprocess.run(
            [BIN, "fs", str(root), "--format", "html", "--output", str(report)],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 1 and run.stdout == "", (run.returncode, run.stderr)
        html = report.read_text(encoding="utf-8")
        assert_no_fragment(run.stderr, TOKEN)
        assert_no_fragment(html, TOKEN)
        assert hashlib.sha256(TOKEN.encode()).hexdigest() not in html, "digest exposed"
        assert html.count('<section class="credential">') == 1, html
        assert html.count('<li class="location">') == 3, html
        assert "&lt;img src=x onerror=alert(1)&gt;.env" in html and hostile not in html, html
        assert not re.search(r"<[^>]*\s(src|href)\s*=", html), "external reference in a tag"
        assert "url(" not in html, "external reference in a style"


def git_url() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = root / "source"
        git(root, "init", "-q", str(repo))
        (repo / "a.env").write_text(f"hello\nTOKEN={TOKEN}\n")
        git(repo, "add", "a.env")
        git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        stub = root / "mock.rs"
        stub.write_text(r'''
use std::{env, fs, path::Path, process::{self, Command}};
fn main() {
    let root = env::current_exe().unwrap().parent().unwrap().to_owned();
    let real = fs::read_to_string(root.join("real-git")).unwrap();
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "wait") {
        std::thread::sleep(std::time::Duration::from_secs(2));
        fs::write(root.join("still-running"), b"child escaped").unwrap();
        return;
    }
    if args.first().is_some_and(|arg| arg == "blocked") {
        fs::write(root.join("scan-blocked"), b"").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }
    let mut git = Command::new(real);
    if args.iter().any(|arg| arg == "clone") {
        let dest = args.last().unwrap();
        fs::write(root.join("destination"), Path::new(dest).to_str().unwrap()).unwrap();
        fs::write(root.join("argv"), format!("{args:?}")).unwrap();
        assert!(env::var_os("GIT_CONFIG_VALUE_0").is_some());
        assert!(env::var_os("BASSET_GIT_TOKEN").is_none());
        if args.iter().any(|arg| arg == "https://example.invalid/rejected.git") {
            eprintln!("{}", env::var("GIT_CONFIG_VALUE_0").unwrap());
            process::exit(128);
        }
        if args.iter().any(|arg| arg == "https://example.invalid/big.git") {
            fs::write(Path::new(dest).join("big.pack"), vec![0u8; 2 * 1024 * 1024]).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(3));
            fs::write(root.join("big-survived"), b"").unwrap();
            process::exit(0);
        }
        if args.iter().any(|arg| arg == "https://example.invalid/slow.git") {
            process::exit(Command::new(env::current_exe().unwrap()).arg("wait")
                .status().unwrap().code().unwrap());
        }
        git.env_remove("GIT_ALLOW_PROTOCOL").args(["clone", "--bare", "--"])
            .arg(root.join("source")).arg(dest);
    } else if root.join("stall-scan").exists() && args.iter().any(|arg| arg == "rev-parse") {
        process::exit(Command::new(env::current_exe().unwrap()).arg("blocked")
            .status().unwrap().code().unwrap());
    } else {
        git.args(args);
    }
    process::exit(git.status().unwrap().code().unwrap());
}
''', encoding="utf-8")
        real_git = shutil.which("git")
        assert real_git is not None
        (root / "real-git").write_text(real_git, encoding="utf-8")
        executable = root / ("git.exe" if os.name == "nt" else "git")
        subprocess.run(["rustc", str(stub), "-o", str(executable)], check=True)
        token = "synthetic-clone-credential"
        url = "https://example.invalid/project.git"
        env = {**ENV, "PATH": str(root) + os.pathsep + ENV["PATH"], "BASSET_GIT_TOKEN": token}
        run = subprocess.run([BIN, "git-url", url, "--format", "jsonl"], env=env,
                             text=True, capture_output=True, timeout=20)
        assert run.returncode == 1, run.stderr
        assert token not in run.stdout + run.stderr + (root / "argv").read_text(encoding="utf-8")
        dest = (root / "destination").read_text(encoding="utf-8")
        assert not Path(dest).exists() and dest not in run.stdout + run.stderr
        rows = [row for row in map(json.loads, run.stdout.splitlines()) if "location" in row]
        assert [(row["location"]["source"], row["location"]["path"], row["line"]) for row in rows] == [
            (url, "a.env", 2)]
        unrelated = root / "unrelated.git"
        git(root, "init", "--bare", "-q", str(unrelated))
        isolated = subprocess.run([BIN, "git-url", url, "--format", "jsonl"],
                                  env={**env, "GIT_DIR": str(unrelated)}, text=True, capture_output=True, timeout=20)
        assert isolated.returncode == 1 and isolated.stdout == run.stdout, (isolated.returncode, isolated.stderr)

        rejected = subprocess.run([BIN, "git-url", "https://example.invalid/rejected.git"], env=env,
                                  text=True, capture_output=True, timeout=3)
        header = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        assert rejected.returncode == 2 and "HTTPS Git clone failed" in rejected.stderr, rejected.stderr
        assert all(value not in rejected.stdout + rejected.stderr for value in (token, header))
        assert not Path((root / "destination").read_text(encoding="utf-8")).exists()

        started = time.monotonic()
        slow = subprocess.run([BIN, "git-url", "https://example.invalid/slow.git", "--clone-timeout", "1"],
                              env=env, text=True, capture_output=True, timeout=3)
        assert slow.returncode == 2 and time.monotonic() - started < 3, slow.stderr
        assert "timed out" in slow.stderr and token not in slow.stdout + slow.stderr, slow.stderr
        assert not Path((root / "destination").read_text(encoding="utf-8")).exists()
        time.sleep(max(0, 2.4 - (time.monotonic() - started)))
        assert not (root / "still-running").exists(), "Git descendant survived the timeout"

        # A clone that grows past --max-clone-bytes is stopped and its temporary directory removed.
        started = time.monotonic()
        big = subprocess.run([BIN, "git-url", "https://example.invalid/big.git", "--max-clone-bytes", "1048576",
                              "--format", "jsonl"], env=env, text=True, capture_output=True, timeout=10)
        assert big.returncode == 2 and time.monotonic() - started < 2.8, (big.returncode, big.stderr)
        assert "--max-clone-bytes" in big.stderr and big.stdout == "", (big.stdout, big.stderr)
        assert not Path((root / "destination").read_text(encoding="utf-8")).exists()
        time.sleep(max(0, 3.6 - (time.monotonic() - started)))
        assert not (root / "big-survived").exists(), "the oversized clone kept running"

        if os.name == "posix":
            (root / "stall-scan").touch()
            with subprocess.Popen([BIN, "git-url", url], env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as blocked:
                deadline = time.monotonic() + 3
                while blocked.poll() is None and not (root / "scan-blocked").exists() and time.monotonic() < deadline:
                    time.sleep(0.025)
                assert (root / "scan-blocked").exists(), "Git scan did not reach the blocked read"
                blocked.send_signal(signal.SIGTERM)
                _, stderr = blocked.communicate(timeout=2)
                assert blocked.returncode == 2 and "Git scan interrupted" in stderr, stderr
                assert not Path((root / "destination").read_text(encoding="utf-8")).exists()


def image_scan() -> None:
    def layer(name: str, body: bytes) -> bytes:
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w") as archive:
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
        return packed.getvalue()

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        first_layer = layer("app/.env", f"TOKEN={TOKEN}\n".encode())
        with tarfile.open(root / "image.tar", "w") as archive:
            for name, body in (
                ("first/layer.tar", first_layer),
                ("second/layer.tar", layer("app/.wh..env", b"")),
            ):
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
        # The first entry only, without the end-of-archive blocks: what an exporter has sent before it stalls.
        whole = (root / "image.tar").read_bytes()
        (root / "partial.tar").write_bytes(whole[:512 + (len(first_layer) + 511) // 512 * 512])
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w:gz") as archive:
            secret = f"TOKEN={TOKEN}\n".encode()
            entry = tarfile.TarInfo("app/.env")
            entry.size = len(secret)
            archive.addfile(entry, io.BytesIO(secret))
            entry = tarfile.TarInfo("large.bin")
            entry.size = 3 * 1024 * 1024
            archive.addfile(entry, io.BytesIO(b"\0" * entry.size))
        with tarfile.open(root / "expanded.tar", "w") as archive:
            body = packed.getvalue()
            entry = tarfile.TarInfo("blobs/sha256/compressed-layer")
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
        stub = root / "mock.rs"
        stub.write_text(r'''
use std::{env, fs, io, process};
fn main() {
    let root = env::current_exe().unwrap().parent().unwrap().to_owned();
    fs::write(root.join("engine-called"), b"").unwrap();
    let names: Vec<_> = env::vars_os().map(|(name, _)| name.to_string_lossy().to_uppercase()).collect();
    fs::write(root.join("engine-env"), names.join("\n")).unwrap();
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(&args[..3], ["--context", "default", "save"]);
    assert!(env::var_os("DOCKER_HOST").is_none() && env::var_os("DOCKER_CONTEXT").is_none());
    if args[3] == "missing:test" { process::exit(1); }
    let file = match args[3].as_str() {
        "fixture:test" => "image.tar",
        "fixture:expanded" => "expanded.tar",
        "fixture:stall" => {
            fs::write(root.join("engine-pid"), process::id().to_string()).unwrap();
            let mut out = io::stdout().lock();
            io::copy(&mut fs::File::open(root.join("partial.tar")).unwrap(), &mut out).unwrap();
            io::Write::flush(&mut out).unwrap();
            loop { std::thread::sleep(std::time::Duration::from_secs(60)); }
        }
        _ => panic!("unexpected image"),
    };
    io::copy(&mut fs::File::open(root.join(file)).unwrap(), &mut io::stdout().lock()).unwrap();
}
''', encoding="utf-8")
        executable = root / ("docker.exe" if os.name == "nt" else "docker")
        subprocess.run(["rustc", str(stub), "-o", str(executable)], check=True)
        env = {**ENV, "PATH": str(root) + os.pathsep + ENV["PATH"],
               "DOCKER_HOST": "tcp://example.invalid:2375", "DOCKER_CONTEXT": "remote",
               "AWS_SECRET_ACCESS_KEY": "unrelated", "SLACK_BOT_TOKEN": "unrelated", "BASSET_GIT_TOKEN": "unrelated"}
        run = subprocess.run([BIN, "image", "fixture:test", "--format", "jsonl"], env=env,
                             text=True, capture_output=True, timeout=15)
        assert run.returncode == 1, run.stderr
        assert TOKEN not in run.stdout + run.stderr
        rows = [row for row in map(json.loads, run.stdout.splitlines()) if "location" in row]
        assert [(row["location"]["path"], row["line"]) for row in rows] == [("first/layer.tar!app/.env", 1)]
        called = root / "engine-called"
        assert called.is_file()
        seen = (root / "engine-env").read_text().splitlines()
        assert "PATH" in seen and not {"BASSET_HMAC_KEY", "AWS_SECRET_ACCESS_KEY", "SLACK_BOT_TOKEN", "BASSET_GIT_TOKEN"} & set(seen), seen
        if os.name == "posix":  # local Git gets the same minimal environment
            bin_dir = root / "spy"
            bin_dir.mkdir()
            spy = bin_dir / "git"
            spy.write_text(f"#!/bin/sh\nenv > {root}/git-env\nexit 1\n")
            spy.chmod(0o755)
            subprocess.run([BIN, "git", str(root)], env={**env, "PATH": f"{bin_dir}{os.pathsep}{env['PATH']}"},
                           capture_output=True, timeout=15)
            git_seen = {line.split("=", 1)[0] for line in (root / "git-env").read_text().splitlines()}
            assert "PATH" in git_seen and not {"BASSET_HMAC_KEY", "AWS_SECRET_ACCESS_KEY", "SLACK_BOT_TOKEN"} & git_seen, git_seen
        called.unlink()
        bad = subprocess.run([BIN, "image", "-v"], env=env, text=True, capture_output=True, timeout=15)
        assert bad.returncode == 2 and not called.exists(), bad.stderr
        missing = subprocess.run([BIN, "image", "missing:test"], env=env,
                                 text=True, capture_output=True, timeout=15)
        assert missing.returncode == 2 and "local image export failed" in missing.stderr, missing.stderr

        # An exporter that stalls after partial output is stopped at the deadline; what it sent is kept.
        started = time.monotonic()
        stalled = subprocess.run([BIN, "image", "fixture:stall", "--scan-timeout", "1", "--format", "jsonl"],
                                 env=env, text=True, capture_output=True, timeout=15)
        assert stalled.returncode == 2 and time.monotonic() - started < 8, (stalled.returncode, stalled.stderr)
        rows = [row for row in map(json.loads, stalled.stdout.splitlines()) if "location" in row]
        assert [(row["location"]["path"], row["line"]) for row in rows] == [("first/layer.tar!app/.env", 1)], stalled.stdout
        assert json.loads(stalled.stderr.splitlines()[-1])["incomplete"] >= 1, stalled.stderr
        assert "deadline" in stalled.stderr and TOKEN not in stalled.stdout + stalled.stderr, stalled.stderr
        if os.name == "posix":
            pid = int((root / "engine-pid").read_text())
            try:
                os.kill(pid, 0)
                raise AssertionError("the stalled exporter survived the deadline")
            except ProcessLookupError:
                pass
        for args in (["stdin"], ["records"], ["fs", str(root), "--verify"]):
            refused = subprocess.run([BIN, *args, "--scan-timeout", "5"], env=env, text=True,
                                     capture_output=True, input="", timeout=15)
            assert refused.returncode == 2 and "--scan-timeout is available" in refused.stderr, (args, refused.stderr)

        limited = subprocess.run([BIN, "image", "fixture:expanded", "--max-image-bytes", "1048576",
                                  "--format", "text"], env=env, text=True, capture_output=True, timeout=15)
        assert limited.returncode == 2 and "INCOMPLETE" in limited.stdout, (limited.stdout, limited.stderr)
        assert "blobs/sha256/compressed-layer!app/.env:1" in limited.stdout, limited.stdout
        assert "image expanded byte limit" in limited.stderr, limited.stderr
        assert TOKEN not in limited.stdout + limited.stderr
        partial = subprocess.run([BIN, "image", "fixture:expanded", "--max-image-bytes", "1048576",
                                  "--format", "jsonl"], env=env, text=True, capture_output=True, timeout=15)
        assert partial.returncode == 2 and len(partial.stdout.splitlines()) == 1, partial.stderr
        summary = json.loads(partial.stderr.splitlines()[-1])
        assert summary["incomplete"] == summary["reported"] == 1, partial.stderr
        oversized = subprocess.run([BIN, "image", "fixture:expanded", "--max-bytes", "1024",
                                    "--format", "text"], env=env, text=True, capture_output=True, timeout=15)
        assert oversized.returncode == 2 and "INCOMPLETE" in oversized.stdout, oversized.stdout
        assert "oversized image file" in oversized.stdout and "!app/.env:1" in oversized.stdout, oversized.stdout


def html_verification_and_head() -> None:
    """The card states the same verification and HEAD presence as the text report."""
    import html as html_text
    import socket
    import threading

    def refusing_proxy() -> int:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve() -> None:
            connection, _ = listener.accept()
            connection.recv(4096)
            connection.close()
            listener.close()

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        init_repo(repo)
        (repo / "kept.env").write_text(f"TOKEN={TOKEN}\n")
        git(repo, "add", "--", "kept.env")
        git(repo, "commit", "-qm", "add config")

        text_run = subprocess.run(
            [BIN, "git", str(repo), "--verify", "--format", "text"],
            text=True, capture_output=True, env=proxied_env(refusing_proxy()), timeout=60,
        )
        report = Path(tmp) / "report.html"
        html_run = subprocess.run(
            [BIN, "git", str(repo), "--verify", "--format", "html", "--output", str(report)],
            text=True, capture_output=True, env=proxied_env(refusing_proxy()), timeout=60,
        )
        for run in (text_run, html_run):
            assert run.returncode == 1, run.stderr
            assert_no_fragment(run.stdout + run.stderr, TOKEN)
        page = report.read_text(encoding="utf-8")
        assert_no_fragment(page, TOKEN)

        verification = re.search(r"^   Verification +(.+)$", text_run.stdout, re.M).group(1)
        head = re.search(r"^   In HEAD +(\S+)$", text_run.stdout, re.M).group(1)
        assert verification == "error (live)" and head == "yes", text_run.stdout
        card_verification = re.search(r"<dt>Verification</dt><dd>(.*?)</dd>", page)
        card_head = re.search(r"<dt>In HEAD</dt><dd>(.*?)</dd>", page)
        assert card_verification and card_head, page
        assert html_text.unescape(card_verification.group(1)) == verification, page
        assert html_text.unescape(card_head.group(1)) == head, page
        for label in ("First seen", "Latest copy"):
            text_value = re.search(rf"^   {label} +(.+)$", text_run.stdout, re.M).group(1)
            card_value = re.search(rf"<dt>{label}</dt><dd>(.*?)</dd>", page)
            assert card_value and html_text.unescape(card_value.group(1)) == text_value, (label, page)


def coverage_header() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        clean = root / "clean"
        clean.mkdir()
        (clean / "notes.txt").write_text("nothing here\n")
        run = subprocess.run([BIN, "fs", str(clean), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 0, run.stderr
        assert run.stdout.startswith("Coverage: COMPLETE · 1 document analyzed\n"), run.stdout
        assert "No credentials found." in run.stdout, run.stdout

        mixed = root / "mixed"
        mixed.mkdir()
        (mixed / "small.env").write_text(f"TOKEN={TOKEN}\n")
        (mixed / "big.txt").write_text("x" * 100)
        run = subprocess.run(
            [BIN, "fs", str(mixed), "--format", "text", "--max-bytes", "64"],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 2, run.stderr
        assert run.stdout.startswith(
            "Coverage: INCOMPLETE · 1 document analyzed\n  1  file exceeds --max-bytes (e.g. "
        ), run.stdout
        assert "small.env:1" in run.stdout, run.stdout
        assert TOKEN not in run.stdout + run.stderr

        skipped_dir = root / "skipped"
        skipped_dir.mkdir()
        for index in range(6):
            (skipped_dir / f"big-{index}.txt").write_text("x" * 100)
        run = subprocess.run(
            [BIN, "fs", str(skipped_dir), "--format", "text", "--max-bytes", "64"],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 2, run.stderr
        assert run.stdout.startswith("Coverage: INCOMPLETE · 0 documents analyzed\n  6  file exceeds --max-bytes (e.g. "), run.stdout
        examples = run.stdout.split("(e.g. ", 1)[1].split(")", 1)[0].split(", ")
        assert len(examples) == 3 and all(Path(name).name.startswith("big-") for name in examples), run.stdout
        assert '"skipped"' not in run.stderr, run.stderr

        base = root / "baseline.json"
        small = mixed / "small.env"
        subprocess.run([BIN, "fs", str(small), "--write-baseline", str(base)], text=True,
                       capture_output=True, env=ENV, check=True)
        run = subprocess.run(
            [BIN, "fs", str(small), "--format", "text", "--baseline", str(base)],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 0, run.stderr
        assert run.stdout.startswith("Coverage: COMPLETE") and "1 occurrence hidden by --baseline" in run.stdout, run.stdout

        many = root / "many"
        many.mkdir()
        for file_index in range(21):
            lines = [
                f"TOKEN_{file_index}_{i}=gh" + "p_" + "".join(
                    secrets.choice(string.ascii_letters + string.digits) for _ in range(36)
                )
                for i in range(500)
            ]
            (many / f"part-{file_index:02}.env").write_text("\n".join(lines) + "\n")
        run = subprocess.run([BIN, "fs", str(many), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 2, run.stderr
        assert run.stdout.startswith("Coverage: INCOMPLETE") and "  1  report truncated" in run.stdout, run.stdout[:300]
        assert "10500 occurrences in 10000+ credentials" in run.stdout, run.stdout[:300]

        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
            locked = root / "locked"
            locked.mkdir()
            (locked / "unreadable.env").write_text(f"TOKEN={TOKEN}\n")
            (locked / "unreadable.env").chmod(0)
            try:
                run = subprocess.run([BIN, "fs", str(locked), "--format", "text"], text=True,
                                     capture_output=True, env=ENV)
                single = subprocess.run([BIN, "fs", str(locked), "--format", "text", "--threads", "1"],
                                        text=True, capture_output=True, env=ENV)
            finally:
                (locked / "unreadable.env").chmod(0o644)
            assert run.returncode == 2, run.stderr
            assert run.stdout.startswith("Coverage: INCOMPLETE") and "  1  file could not be read" in run.stdout, run.stdout
            assert (single.returncode, single.stdout) == (run.returncode, run.stdout), single.stdout
            assert TOKEN not in run.stdout + run.stderr


def report_locations() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        encoded = base64.b64encode(f"GITHUB_TOKEN={TOKEN}\n".encode()).decode()
        (repo / "enc.txt").write_text(f"config: {encoded}\n")
        git(repo, "add", "--", "enc.txt")
        git(repo, "commit", "-qm", f"seed\n\nAPI token {TOKEN}\n")
        run = subprocess.run([BIN, "git", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 1, run.stderr
        assert "enc.txt:1" in run.stdout and "via base64" in run.stdout, run.stdout
        assert re.search(r"commit [0-9a-f]{7} · message:3", run.stdout), run.stdout
        assert TOKEN not in run.stdout + run.stderr


def git_presence_and_dates() -> None:
    gone = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        (repo / "kept.env").write_text(f"TOKEN={TOKEN}\n")
        (repo / "gone.env").write_text(f"TOKEN={gone}\n")
        git(repo, "add", "--", "kept.env", "gone.env")
        git(repo, "commit", "-qm", "add configs")
        first = git(repo, "rev-parse", "--short=7", "HEAD")
        git(repo, "rm", "-q", "--", "gone.env")
        git(repo, "commit", "-qm", "drop gone")

        def report(*args: str) -> str:
            run = subprocess.run([BIN, *args, "--format", "text"], text=True, capture_output=True, env=ENV)
            assert run.returncode == 1, run.stderr
            for secret in (TOKEN, gone):
                assert_no_fragment(run.stdout + run.stderr, secret)
            return run.stdout

        text = report("git", str(repo))
        assert text == report("git", str(repo)), "the report must be repeatable"
        assert re.search(r"In HEAD +no\n", text) and re.search(r"In HEAD +yes\n", text), text
        assert text.index("In HEAD       yes") < text.index("In HEAD       no"), text
        assert re.search(rf"First seen +{first}  \d{{4}}-\d{{2}}-\d{{2}}\n", text), text
        assert re.search(rf"Latest copy +{first}  \d{{4}}-\d{{2}}-\d{{2}}\n", text), text
        plain = report("fs", str(repo / "kept.env"))
        assert not any(label in plain for label in ("In HEAD", "First seen", "Latest copy")), plain


def incident_lifecycle() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        init_repo(repo)
        base = commit_file(repo, "base.txt", "base")
        (repo / "f.env").write_text(f"TOKEN={TOKEN}\n")
        git(repo, "add", "--", "f.env")
        git(repo, "commit", "-qm", "add f")
        head = git(repo, "rev-parse", "HEAD")
        report = root / "report.sarif"
        sarif = subprocess.run([BIN, "git-range", str(repo), "--base", base, "--head", head, "--format", "sarif"],
                               text=True, capture_output=True, env=ENV)
        assert sarif.returncode == 1, sarif.stderr
        report.write_text(sarif.stdout)
        db = root / "incidents.db"

        def origin_of(target: Path, target_base: str) -> str:
            """The source the scan itself reports: canonical, so not always `str(target)` on Windows."""
            run = subprocess.run([BIN, "git-range", str(target), "--base", target_base, "--head", "HEAD",
                                  "--format", "jsonl"], text=True, capture_output=True, env=ENV)
            assert run.returncode == 1, run.stderr
            return json.loads(run.stdout.splitlines()[0])["location"]["source"]

        repo_origin = origin_of(repo, base)

        def incident(*args: str, code: int = 0, on: Path = db) -> str:
            run = subprocess.run([BIN, "incident", "--db", str(on), *args], text=True, capture_output=True, env=ENV)
            assert run.returncode == code, (args, run.returncode, run.stderr)
            assert TOKEN not in run.stdout + run.stderr, args
            return run.stdout

        now = int(time.time())
        detected = now - 3600
        assert incident("import", str(report), "--detected-at", str(detected)) == "created 1, known 0, skipped 0\n"
        assert incident("import", str(report)) == "created 0, known 1, skipped 0\n"
        incident("import", str(report), "--detected-at", str(now + 3600), code=2)
        shown = incident("show", "1")
        assert f"first_detected: {detected}\n" in shown and f"last_detected: {detected}\n" in shown, shown
        imported = int(re.search(r"first_imported: (\d+)", shown).group(1))
        assert imported >= now, "the import date is the import time, not the detection time"
        incident("import", str(report), "--detected-at", str(detected - 600))
        shown = incident("show", "1")
        assert f"first_detected: {detected - 600}\n" in shown and f"last_detected: {detected}\n" in shown, shown
        assert incident("list").count("\n") == 1 and "  open  " in incident("list")
        assert f"origin: {repo_origin}\n" in shown and incident("list").endswith(f"  {repo_origin}\n"), "SARIF keeps its origin"
        assert incident("update", "1", "--status", "in_progress") == "updated\n"
        assert incident("update", "1", "--status", "in_progress") == "no changes\n"
        incident("update", "1", "--owner", "alice", code=2)
        shown = incident("show", "1")
        assert "status: in_progress" in shown and "owner" not in shown, shown
        assert shown.count("status") == 3, shown
        legacy = sqlite3.connect(db)
        legacy.execute("UPDATE incidents SET owner = 'alice' WHERE id = 1")
        legacy.commit()
        legacy.close()
        assert "owner: alice" in incident("show", "1"), "owners stored earlier stay visible"
        incident("update", "1", "--notes", f"rotate {TOKEN}", code=2)
        incident("update", "1", "--status", "bogus", code=2)
        incident("show", "99", code=2)
        assert incident("list", "--status", "resolved") == ""

        # The same credential in a second file, scanned with and without a trusted inventory.
        (repo / "g.env").write_text(f"OTHER={TOKEN}\n")
        git(repo, "add", "--", "g.env")
        git(repo, "commit", "-qm", "add g")
        inventory = root / "inventory.json"
        identity = hmac.new(KEY, TOKEN.encode(), hashlib.sha256).hexdigest()
        inventory.write_text(json.dumps([dict(fingerprint=identity, state="active", checked_at=now,
                                              owner="payments", permissions=[], rotation_runbook=None)]))

        def jsonl(name: str, *args: str) -> str:
            run = subprocess.run([BIN, "git", str(repo), *args], text=True, capture_output=True, env=ENV)
            assert run.returncode == 1, run.stderr
            (root / name).write_text(run.stdout)
            return str(root / name)

        identified = jsonl("identified.jsonl", "--inventory", str(inventory))
        assert incident("import", identified) == "created 2, known 0, skipped 0\n"
        assert incident("import", identified) == "created 0, known 2, skipped 0\n"
        for id_, other_id, name in (("2", "3", "f.env"), ("3", "2", "g.env")):
            shown = incident("show", id_)
            assert f"identity: {identity}\n" in shown and f"origin: {repo_origin}\n" in shown, shown
            assert f"location: {name}\n" in shown and f"also at: {other_id} " in shown, shown
        # Without an inventory match nothing says whose credential it is, so no identity is invented.
        plain = jsonl("plain.jsonl")
        # f.env is incident 1 again, found through SARIF before: same origin, same position.
        assert incident("import", plain) == "created 1, known 1, skipped 0\n"
        assert "identity: -\n" in incident("show", "4") and "also at" not in incident("show", "4")
        assert incident("list").count("\n") == 4
        for name in ("identified.jsonl", "plain.jsonl"):
            assert TOKEN not in (root / name).read_text()
        for bad in ('{"detector": "x"}\n', "not json\n"):
            (root / "bad.jsonl").write_text(bad)
            incident("import", str(root / "bad.jsonl"), code=2)
        assert TOKEN.encode() not in db.read_bytes() and identity.encode() in db.read_bytes()

        # Evolution: no report resolves anything, complete or not, and a later sighting of a resolved
        # incident (a history scan keeps listing old exposures) leaves it resolved; only `update` reopens.
        document = json.loads(report.read_text())
        document["runs"][0]["results"] = []
        for complete in (False, True):
            document["runs"][0]["invocations"][0]["executionSuccessful"] = complete
            report.write_text(json.dumps(document))
            assert incident("import", str(report), "--detected-at", str(now)) == "created 0, known 0, skipped 0\n"
            assert "status: in_progress\n" in incident("show", "1"), "a report without it resolved it"
        assert incident("update", "2", "--status", "resolved") == "updated\n"
        assert incident("import", identified, "--detected-at", str(now)) == "created 0, known 2, skipped 0\n"
        shown = incident("show", "2")
        assert "status: resolved\n" in shown and f"last_detected: {now}\n" in shown, shown
        assert incident("update", "2", "--status", "open") == "updated\n"
        shown = incident("show", "2")
        assert shown.count("status") == 4 and "resolved -> open" in shown, shown

        # The same file and position in another repository is another incident, in SARIF as in JSON Lines.
        other = root / "other"
        other.mkdir()
        init_repo(other)
        other_base = commit_file(other, "base.txt", "base")
        (other / "f.env").write_text(f"TOKEN={TOKEN}\n")
        git(other, "add", "--", "f.env")
        git(other, "commit", "-qm", "add f")
        other_sarif = subprocess.run(
            [BIN, "git-range", str(other), "--base", other_base, "--head", "HEAD", "--format", "sarif"],
            text=True, capture_output=True, env=ENV)
        assert other_sarif.returncode == 1, other_sarif.stderr
        (root / "other.sarif").write_text(other_sarif.stdout)
        assert incident("import", str(root / "other.sarif")) == "created 1, known 0, skipped 0\n"
        other_origin = origin_of(other, other_base)
        assert f"origin: {other_origin}\n" in incident("show", "5") and incident("list").count(f"  {other_origin}\n") == 1

        # One finding is one incident whichever format brings it and in whatever order, with or without
        # an inventory identity; two known credentials at one position stay two incidents.
        token2 = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
        rotated = root / "rotated"
        rotated.mkdir()
        init_repo(rotated)
        rotated_base = commit_file(rotated, "base.txt", "base")
        for value in (TOKEN, token2):
            (rotated / "f.env").write_text(f"TOKEN={value}\n")
            git(rotated, "add", "--", "f.env")
            git(rotated, "commit", "-qm", "set f")
        both = root / "both.json"
        both.write_text(json.dumps([
            dict(fingerprint=hmac.new(KEY, value.encode(), hashlib.sha256).hexdigest(), state="active",
                 checked_at=now, owner="payments", permissions=[], rotation_runbook=None)
            for value in (TOKEN, token2)]))
        # Non-ASCII text before the match (UTF-16 and byte columns differ) and a match inside an archive.
        wide = root / "wide"
        wide.mkdir()
        init_repo(wide)
        wide_base = commit_file(wide, "base.txt", "base")
        (wide / "w.env").write_text(f"\u00e9\U0001f600={TOKEN}\n", encoding="utf-8")
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("app/config", f"TOKEN={TOKEN}\n")
            archive.writestr("app/other", f"TOKEN={TOKEN}\n")
        (wide / "bundle.zip").write_bytes(bundle.getvalue())
        git(wide, "add", "--", "w.env", "bundle.zip")
        git(wide, "commit", "-qm", "add wide")
        runs = 0
        for target, target_base, known, count in ((other, other_base, None, 1), (other, other_base, inventory, 1),
                                                  (rotated, rotated_base, both, 2), (wide, wide_base, None, 3)):
            scans = {"sarif": ["git-range", str(target), "--base", target_base, "--head", "HEAD", "--format", "sarif"],
                     "jsonl": ["git", str(target), "--format", "jsonl"]}
            files = {}
            for kind, args in scans.items():
                run = subprocess.run([BIN, *args, *(["--inventory", str(known)] if known else [])],
                                     text=True, capture_output=True, env=ENV)
                assert run.returncode == 1, run.stderr
                assert TOKEN not in run.stdout and token2 not in run.stdout
                files[kind] = root / f"scan-{runs}.{kind}"
                files[kind].write_text(run.stdout)
            for order in (("sarif", "jsonl"), ("jsonl", "sarif")):
                runs += 1
                eq = root / f"eq-{runs}.db"
                assert incident("import", str(files[order[0]]), on=eq) == f"created {count}, known 0, skipped 0\n"
                assert incident("import", str(files[order[1]]), on=eq) == f"created 0, known {count}, skipped 0\n"
                assert incident("list", on=eq).count("\n") == count, order
                identities = {re.search(r"identity: (\S+)", incident("show", str(n), on=eq)).group(1)
                              for n in range(1, count + 1)}
                assert identities == {"-"} if known is None else len(identities) == count and "-" not in identities
                assert TOKEN.encode() not in eq.read_bytes() and token2.encode() not in eq.read_bytes()

        # A database written by the first version opens as is, with its owner, notes and history.
        old_db = root / "old.db"
        old = sqlite3.connect(old_db)
        old.executescript(
            "CREATE TABLE incidents (id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, rule TEXT NOT NULL,"
            " location TEXT NOT NULL, line INTEGER, column INTEGER, commit_oid TEXT, field TEXT,"
            " status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'resolved')),"
            " owner TEXT, notes TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);"
            "CREATE TABLE history (id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),"
            " at INTEGER NOT NULL, field TEXT NOT NULL, old TEXT, new TEXT);"
            "INSERT INTO incidents (key, rule, location, line, owner, notes, first_seen, last_seen)"
            " VALUES ('sha256:" + "a" * 64 + "', 'github.pat', 'f.env', 1, 'bob', 'rotating', 100, 200);"
            "INSERT INTO history (incident_id, at, field, old, new) VALUES (1, 100, 'owner', NULL, 'bob');"
            "PRAGMA user_version = 1;"
        )
        old.commit()
        old.close()
        migrated = subprocess.run([BIN, "incident", "--db", str(old_db), "show", "1"],
                                  text=True, capture_output=True, env=ENV).stdout
        for kept in ("owner: bob", "notes: rotating", "first_imported: 100", "last_imported: 200",
                     "first_detected: -", "100 owner  -> bob"):
            assert kept in migrated, (kept, migrated)
        scan_only = subprocess.run([BIN, "incident", "--db", str(db), "--baseline", "x", "list"],
                                   text=True, capture_output=True, env=ENV)
        assert scan_only.returncode == 2 and "scan-only options" in scan_only.stderr, scan_only.stderr


def git_range_presence() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        base = commit_file(repo, "base.txt", "base")
        (repo / "f.env").write_text(f"TOKEN={TOKEN}\nother=1\n")
        git(repo, "add", "--", "f.env")
        git(repo, "commit", "-qm", "add f")
        added = git(repo, "rev-parse", "HEAD")
        (repo / "f.env").write_text(f"TOKEN={TOKEN}\nother=2\n")
        git(repo, "commit", "-qam", "edit f")
        edited = git(repo, "rev-parse", "HEAD")
        git(repo, "rm", "-q", "--", "f.env")
        git(repo, "commit", "-qm", "drop f")

        def presence(head: str) -> str:
            run = subprocess.run([BIN, "git-range", str(repo), "--base", base, "--head", head, "--format", "text"],
                                 text=True, capture_output=True, env=ENV)
            assert run.returncode == 1, run.stderr
            assert TOKEN not in run.stdout + run.stderr
            return re.search(r"In HEAD +(\S+)\n", run.stdout).group(1)

        # The tree of --head decides, not the current HEAD, which no longer has the file.
        assert presence(added) == "yes"
        # A later edit changes the blob without adding the secret again: not provable as absent.
        assert presence(edited) == "unknown"


def git_abort_presence() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        (repo / "a.env").write_text(f"TOKEN={TOKEN}\n")
        (repo / "b.txt").write_text("ordinary content\n")
        git(repo, "add", "--", "a.env", "b.txt")
        git(repo, "commit", "-qm", "seed")
        blob = git(repo, "rev-parse", "HEAD:b.txt")
        loose = repo / ".git" / "objects" / blob[:2] / blob[2:]
        loose.chmod(0o600)  # Windows keeps Git objects read-only and refuses to delete them
        loose.unlink()
        run = subprocess.run([BIN, "git", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 2, run.stderr
        assert "Coverage: INCOMPLETE" in run.stdout and "scan stopped early" in run.stdout, run.stdout
        # The tree was never read, so the report must not claim the credential left HEAD.
        assert re.search(r"In HEAD +unknown\n", run.stdout), run.stdout
        assert TOKEN not in run.stdout + run.stderr


def git_skipped_presence() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        (repo / "a.env").write_text(f"TOKEN={TOKEN}\n")
        git(repo, "add", "--", "a.env")
        git(repo, "commit", "-qm", "small")
        # HEAD still holds the token, but this larger version is skipped and never recorded.
        (repo / "a.env").write_text(f"TOKEN={TOKEN}\n" + "x" * 300 + "\n")
        git(repo, "commit", "-qam", "large")
        run = subprocess.run([BIN, "git", str(repo), "--format", "text", "--max-bytes", "64"],
                             text=True, capture_output=True, env=ENV)
        assert run.returncode == 2, run.stderr
        assert "Coverage: INCOMPLETE" in run.stdout, run.stdout
        assert re.search(r"In HEAD +unknown\n", run.stdout), run.stdout


def verification_in_text() -> None:
    other = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        inv = Path(tmp) / "inventory.json"
        digest = hmac.new(KEY, TOKEN.encode(), hashlib.sha256).hexdigest()
        inv.write_text(json.dumps([dict(fingerprint=digest, state="active", checked_at=int(time.time()),
                                        owner="payments", permissions=["read"], rotation_runbook="rotate")]))
        sample = f"OTHER={other}\nTOKEN={TOKEN}\n"
        run = subprocess.run([BIN, "stdin", "--format", "text", "--inventory", str(inv)],
                             input=sample, text=True, capture_output=True, env=ENV)
        assert run.returncode == 1, run.stderr
        assert "verification not requested" not in run.stdout, run.stdout
        # The active credential comes first even though it sits on the second line.
        states = re.findall(r"Verification +(.+)\n", run.stdout)
        assert states == ["active (inventory)", "not verified"], run.stdout
        assert re.search(r"Where +stdin\.txt:2\n", run.stdout), run.stdout
        for secret in (TOKEN, other):
            assert_no_fragment(run.stdout + run.stderr, secret)
    # A family without a verifier makes no request and says so.
    app_token = "ghs_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    run = subprocess.run([BIN, "stdin", "--format", "text", "--verify"], input=f"token={app_token}\n",
                         text=True, capture_output=True, env=ENV)
    assert run.returncode == 1 and re.search(r"Verification +unsupported \(live\)\n", run.stdout), run.stdout


def submodule_not_read() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        init_repo(repo)
        head = commit_file(repo, "a.txt", "seed")
        # A gitlink entry is enough: the scan lists it but cannot read what it points to.
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{head},sub")
        git(repo, "commit", "-qm", "add submodule")
        run = subprocess.run([BIN, "git", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 0, run.stderr
        assert "Coverage: COMPLETE" in run.stdout and "Not read: 1 submodule\n" in run.stdout, run.stdout


def host_class_in_text() -> None:
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "a.env"
        sample.write_text(f"DATABASE_URL=postgres{SEP}appuser:{password}@localhost:5432/appdb\n")
        run = subprocess.run([BIN, "fs", str(sample), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 1, run.stderr
        assert re.search(r"Host +loopback\n", run.stdout), run.stdout
        shown = run.stdout + run.stderr
        assert_no_fragment(shown, password)
        assert "appuser" not in shown and "localhost" not in shown and "appdb" not in shown, shown


def auto_format() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\n")
        piped = subprocess.run([BIN, "fs", str(sample)], text=True, capture_output=True, env=ENV)
        jsonl = subprocess.run([BIN, "fs", str(sample), "--format", "jsonl"], text=True, capture_output=True, env=ENV)
        assert piped.returncode == 1 and piped.stdout == jsonl.stdout, piped.stdout
        assert piped.stderr == jsonl.stderr and '"documents"' in piped.stderr, piped.stderr
        text = subprocess.run([BIN, "fs", str(sample), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert text.returncode == 1 and '"documents"' not in text.stderr, text.stderr
        assert text.stdout.startswith("Coverage: COMPLETE"), text.stdout

        if os.name == "nt":
            return
        import pty

        def on_terminal(*args: str) -> tuple[str, int]:
            master, slave = pty.openpty()
            proc = subprocess.Popen([BIN, *args], stdout=slave, stderr=subprocess.PIPE, text=True, env=ENV)
            os.close(slave)
            chunks = []
            while True:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            os.close(master)
            _, stderr = proc.communicate()
            assert TOKEN not in stderr
            return b"".join(chunks).decode().replace("\r\n", "\n"), proc.returncode

        shown, code = on_terminal("fs", str(sample))
        assert code == 1 and shown.startswith("Coverage: COMPLETE"), shown
        assert not any(line.startswith("{") for line in shown.splitlines()), shown
        assert TOKEN not in shown
        forced, code = on_terminal("fs", str(sample), "--format", "jsonl")
        assert code == 1 and forced.startswith("{"), forced


def user_allowlist() -> None:
    """--allowlist hides only the findings an entry fully matches."""
    other = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "a.txt").write_text(f"first={TOKEN}\nsecond={other}\n")
        policy = root / "allow.toml"

        def run(*args: str) -> subprocess.CompletedProcess:
            result = subprocess.run([BIN, *args], text=True, capture_output=True, env=ENV)
            assert TOKEN not in result.stdout + result.stderr and other not in result.stdout + result.stderr
            return result

        def reported(*extra: str) -> list[int]:
            result = run("fs", str(root / "a.txt"), "--format", "jsonl", "--allowlist", str(policy), *extra)
            return [json.loads(row)["line"] for row in result.stdout.splitlines()]

        both = '(?:^|[/\\\\])a\\.txt$'
        policy.write_text(f"[[allowlists]]\ntargetRules = ['github.pat']\npaths = ['{both}']\nregexes = ['^{TOKEN}$']\n")
        assert reported() == [2]
        summary = json.loads(run("fs", str(root / "a.txt"), "--format", "jsonl", "--allowlist", str(policy)).stderr.splitlines()[-1])
        assert summary["allowlisted"] == 1 and summary["reported"] == 1, summary
        text = run("fs", str(root / "a.txt"), "--format", "text", "--allowlist", str(policy)).stdout
        assert "1 occurrence hidden by --allowlist" in text, text
        plain = run("fs", str(root / "a.txt"), "--format", "jsonl")
        assert "allowlisted" not in plain.stderr and "--allowlist" not in run("fs", str(root / "a.txt"), "--format", "text").stdout
        policy.write_text(f"[[allowlists]]\npaths = ['{both}']\nregexes = ['^no-match$']\n")
        assert reported() == [1, 2]
        policy.write_text("[[allowlists]]\ntargetRules = ['github.pat']\n")
        assert reported() == [1, 2]
        for text in ("[[allowlists]]\nregexes = ['(']\n", "[[allowlists]]\npath = ['x']\n"):
            policy.write_text(text)
            bad = run("fs", str(root / "a.txt"), "--allowlist", str(policy))
            assert bad.returncode == 2 and bad.stdout == "", bad.stderr
        assert run("rules", "--allowlist", str(policy)).returncode == 2

        # A baseline written with an allowlist would omit what it hides, so the pair is refused before scanning.
        policy.write_text(f"[[allowlists]]\ntargetRules = ['github.pat']\nregexes = ['^{TOKEN}$']\n")
        written = root / "baseline.json"
        both = run("fs", str(root / "a.txt"), "--allowlist", str(policy), "--write-baseline", str(written))
        assert both.returncode == 2 and both.stdout == "" and not written.exists(), both.stderr
        config = root / "basset.toml"
        config.write_text(f"allowlist = {json.dumps(str(policy))}\n")
        via = run("fs", str(root / "a.txt"), "--config", str(config), "--write-baseline", str(written))
        assert via.returncode == 2 and not written.exists(), via.stderr


def inline_ignore() -> None:
    """--inline-ignore honors `basset:ignore` on the line or in a comment above, and only then."""
    def token() -> str:
        return "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    t = [token() for _ in range(13)]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "a.txt"
        target.write_text(
            f"a={t[0]} # basset:ignore\n# basset:ignore\nb={t[1]}\nc={t[2]}\n"
            f"d={t[3]} # basset:ignore\ne={t[4]}\n")

        def run(*args: str) -> subprocess.CompletedProcess:
            result = subprocess.run([BIN, *args], text=True, capture_output=True, env=ENV)
            assert not any(v in result.stdout + result.stderr for v in t)
            return result

        def lines(*extra: str) -> list[int]:
            out = run("fs", str(target), "--format", "jsonl", *extra).stdout
            return [json.loads(row)["line"] for row in out.splitlines()]

        # A code line that ends in a marker hides only itself, not the line below it.
        code = root / "b.c"
        code.write_text(f'#define A "{t[6]}" // basset:ignore\nstatic const char *r = "{t[7]}";\n')
        flagged = subprocess.run([BIN, "fs", str(code), "--format", "jsonl", "--inline-ignore"],
                                 text=True, capture_output=True, env=ENV)
        assert [json.loads(row)["line"] for row in flagged.stdout.splitlines()] == [2], flagged.stdout
        # A block comment closed before more code is not a notice for the line below.
        block = root / "blocks.html"
        block.write_text(
            f'/* basset:ignore */ a = "{t[8]}";\nb = "{t[9]}";\n/* basset:ignore */\nc = "{t[10]}";\n'
            f'<!-- basset:ignore --> <p>{t[11]}</p>\n<p>{t[12]}</p>\n')
        closed = subprocess.run([BIN, "fs", str(block), "--format", "jsonl", "--inline-ignore"],
                                text=True, capture_output=True, env=ENV)
        assert [json.loads(row)["line"] for row in closed.stdout.splitlines()] == [2, 6], closed.stdout
        assert lines() == [1, 3, 4, 5, 6]
        assert lines("--inline-ignore") == [4, 6]
        summary = json.loads(run("fs", str(target), "--format", "jsonl", "--inline-ignore").stderr.splitlines()[-1])
        assert summary["inline_ignored"] == 3, summary
        assert "inline_ignored" not in run("fs", str(target), "--format", "jsonl").stderr
        text = run("fs", str(target), "--format", "text", "--inline-ignore").stdout
        assert "3 occurrences hidden by inline ignore" in text, text
        bad = run("git-range", str(root), "--base", "a", "--head", "b", "--inline-ignore")
        assert bad.returncode == 2 and "--inline-ignore" in bad.stderr, bad.stderr


def project_config() -> None:
    """--config supplies defaults from the one file named, resolved next to it; the command line wins."""
    other = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scan = root / "scan"
        scan.mkdir()
        (scan / "a.txt").write_text(f"first={TOKEN}\nsecond={other} # basset:ignore\n")
        # A file inside the scanned tree must never be read as configuration.
        (scan / ".basset.toml").write_text("inline-ignore = true\nmax-bytes = 1\n")
        conf = root / "conf"
        conf.mkdir()
        cfg = conf / "basset.toml"

        def run(*args: str, cwd: Path = root) -> subprocess.CompletedProcess:
            result = subprocess.run([BIN, "fs", str(scan), "--format", "jsonl", *args], text=True,
                                    capture_output=True, env=ENV, cwd=cwd)
            assert TOKEN not in result.stdout + result.stderr and other not in result.stdout + result.stderr
            return result

        def lines(result: subprocess.CompletedProcess) -> list[int]:
            return [json.loads(row)["line"] for row in result.stdout.splitlines()]

        assert lines(run()) == [1, 2], "a file in the scanned tree is not configuration"

        cfg.write_text("inline-ignore = true\n")
        assert lines(run("--config", str(cfg))) == [1]

        cfg.write_text(f"[[allowlists]]\ntargetRules = ['github.pat']\nregexes = ['^{TOKEN}$']\n")
        done = run("--config", str(cfg))
        assert lines(done) == [2] and json.loads(done.stderr.splitlines()[-1])["allowlisted"] == 1, done.stderr

        (conf / "allow.toml").write_text(f"[[allowlists]]\ntargetRules = ['github.pat']\nregexes = ['^{other}$']\n")
        cfg.write_text('allowlist = "allow.toml"\nmax-bytes = 10\n')
        assert run("--config", str(cfg), cwd=scan).returncode == 2, "the file's max-bytes applies"
        cli = run("--config", str(cfg), "--max-bytes", "1000", cwd=scan)
        assert lines(cli) == [1], "the command line beats the file, and allowlist resolves next to the config"

        for text in ("colour = 'red'\n", "threads = 9\n", "max-bytes = 'big'\n"):
            cfg.write_text(text)
            bad = run("--config", str(cfg))
            assert bad.returncode == 2 and bad.stdout == "", (text, bad.stderr)
        cfg.write_text("inline-ignore = true\n")
        assert subprocess.run([BIN, "rules", "--config", str(cfg)], capture_output=True, env=ENV).returncode == 2


def baseline_in_text() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sample = root / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\n")
        clean = root / "clean.txt"
        clean.write_text("nothing\n")
        target = root / "baseline.json"

        def write(source: Path, *extra: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [BIN, "fs", str(source), "--format", "text", "--write-baseline", str(target), *extra],
                text=True, capture_output=True, env=ENV,
            )

        run = write(sample)
        assert run.returncode == 0, run.stderr
        assert run.stdout.startswith("Coverage: COMPLETE"), run.stdout
        assert f"Baseline written: 1 occurrence to {target}" in run.stdout, run.stdout
        assert "No credentials found" not in run.stdout and TOKEN not in run.stdout + run.stderr
        assert target.stat().st_size > 0
        target.unlink()

        run = write(clean)
        assert run.returncode == 0 and f"Baseline written: 0 occurrences to {target}" in run.stdout, run.stdout
        target.unlink()

        (root / "big.txt").write_text("x" * 100)
        run = write(root, "--max-bytes", "64")
        assert run.returncode == 2, run.stderr
        assert run.stdout.startswith("Coverage: INCOMPLETE"), run.stdout
        assert "Baseline not written: the scan is incomplete." in run.stdout, run.stdout
        assert "Baseline written" not in run.stdout and not target.exists(), "an incomplete scan must not write"


def prune_baseline() -> None:
    """--prune-baseline drops entries that matched nothing, never adds one, and waits for a complete scan."""
    def token() -> str:
        return "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    old, kept, new = token(), token(), token()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "scan"
        target.mkdir()
        (target / "a.txt").write_text(f"a={kept}\nb={old}\n")
        base = root / "baseline.json"

        def run(*args: str) -> subprocess.CompletedProcess:
            result = subprocess.run([BIN, "fs", str(target), "--format", "jsonl", *args],
                                    text=True, capture_output=True, env=ENV)
            assert not any(v in result.stdout + result.stderr for v in (old, kept, new))
            return result

        assert run("--write-baseline", str(base)).returncode == 0
        assert len(json.loads(base.read_text())["entries"]) == 2
        (target / "a.txt").write_text(f"a={kept}\nx\nc={new}\n")

        bad = subprocess.run([BIN, "fs", str(target), "--prune-baseline"], text=True, capture_output=True, env=ENV)
        assert bad.returncode == 2, bad.stderr

        (target / "big.txt").write_text("x" * 200)
        before = base.read_bytes()
        partial = run("--baseline", str(base), "--prune-baseline", "--max-bytes", "100")
        assert partial.returncode == 2 and base.read_bytes() == before, "an incomplete scan must not prune"
        (target / "big.txt").unlink()

        done = run("--baseline", str(base), "--prune-baseline")
        assert done.returncode == 1, done.stderr
        assert [json.loads(row)["line"] for row in done.stdout.splitlines()] == [3]
        assert json.loads(done.stderr.splitlines()[-1])["pruned"] == 1, done.stderr
        assert len(json.loads(base.read_text())["entries"]) == 1, "only the stale entry goes; the new finding is not added"

        again = run("--baseline", str(base), "--prune-baseline")
        assert "pruned" in json.loads(again.stderr.splitlines()[-1]) and again.returncode == 1
        assert len(json.loads(base.read_text())["entries"]) == 1
        text = subprocess.run([BIN, "fs", str(target), "--format", "text", "--baseline", str(base), "--prune-baseline"],
                              text=True, capture_output=True, env=ENV)
        assert "removed 0 stale baseline entries" in text.stderr, text.stderr

        # Writing and pruning at once is an error, and nothing is written.
        other = root / "other.json"
        both = run("--write-baseline", str(other), "--prune-baseline")
        assert both.returncode == 2 and not other.exists(), both.stderr

        # A scan that sees only part of the content must not prune.
        before = base.read_bytes()
        for command in (["stdin"], ["records"], ["staged", str(root)], ["git-range", str(root), "--base", "a", "--head", "b"]):
            partial = subprocess.run([BIN, *command, "--baseline", str(base), "--prune-baseline"],
                                     text=True, capture_output=True, env=ENV, input="")
            assert partial.returncode == 2 and "whole source" in partial.stderr, (command, partial.stderr)
        assert base.read_bytes() == before

        # The baseline may come from --config.
        document = json.loads(base.read_text())
        document["entries"].append({"rule": "github.pat", "location_fingerprint": "sha256:" + "-".join(["0000"] * 16)})
        base.write_text(json.dumps(document))
        cfg = root / "basset.toml"
        cfg.write_text(f"baseline = {json.dumps(str(base))}\n")
        via = run("--config", str(cfg), "--prune-baseline")
        assert json.loads(via.stderr.splitlines()[-1])["pruned"] == 1, via.stderr
        assert len(json.loads(base.read_text())["entries"]) == 1


def local_confinement() -> None:
    """A directory swapped for a link after Git listed its files is not followed out of the worktree."""
    other = "gh" + "p_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = root / "repo"
        (repo / "inner").mkdir(parents=True)
        init_repo(repo)
        (repo / "top.env").write_text(f"TOKEN={TOKEN}\n")
        (repo / "inner" / "a.env").write_text("TOKEN=placeholder\n")
        git(repo, "add", "top.env", "inner/a.env")
        git(repo, "-c", "user.name=Test", "-c", "user.email=test@invalid.local", "commit", "-qm", "fixture")
        outside = root / "outside"
        outside.mkdir()
        (outside / "a.env").write_text(f"TOKEN={other}\n")
        shutil.rmtree(repo / "inner")
        try:
            os.symlink(outside, repo / "inner", target_is_directory=True)
        except OSError:
            return  # no permission to create links on this machine
        for threads in ("1", "4"):
            run = subprocess.run([BIN, "audit", str(repo), "--format", "text", "--threads", threads],
                                 text=True, capture_output=True, env=ENV)
            assert run.returncode == 2, (run.returncode, run.stderr)
            assert TOKEN not in run.stdout + run.stderr and other not in run.stdout + run.stderr
            assert "top.env" in run.stdout and "inner/a.env" not in run.stdout.split("Where", 1)[-1], run.stdout
            assert "INCOMPLETE" in run.stdout, run.stdout


def git_aware_local_audit() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        init_repo(repo)
        (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
        (repo / ".config").mkdir()
        (repo / ".config" / ".gitignore").write_text("*.secret\n!keep.secret\n", encoding="utf-8")
        (repo / ".env").write_bytes(f"TOKEN={TOKEN}\n".encode())
        (repo / ".config" / "drop.secret").write_text(f"TOKEN={TOKEN}\n", encoding="utf-8")
        (repo / ".config" / "keep.secret").write_text(f"TOKEN={TOKEN}\n", encoding="utf-8")
        (repo / "target").mkdir()
        (repo / "target" / ".env").write_text(f"TOKEN={TOKEN}\n", encoding="utf-8")
        git(repo, "add", ".gitignore")
        git(repo, "add", "-f", "target/.env")
        git(repo, "-c", "user.name=Test", "-c", "user.email=test@invalid.local", "commit", "-qm", "fixture")

        run = subprocess.run([BIN, "audit", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert run.returncode == 1, run.stderr
        report = run.stdout
        assert TOKEN not in report + run.stderr
        assert "2 occurrences in 1 credential" in report, report
        assert ".config/keep.secret" in report and "target/.env" in report, report
        where = report.split("   Where         ", 1)[1]
        locations = [line.strip() for line in where.splitlines()]
        assert not any(path.startswith(".env:") or path.endswith("drop.secret:1") for path in locations), report
        assert "Git-ignored untracked paths omitted: 2" in report, report
        assert "Tracked paths matching .gitignore (still scanned): 1" in report, report

        git(repo, "add", "-f", ".env")
        (repo / ".env").write_bytes(f"TOKEN={TOKEN}\r\n".encode())
        staged = subprocess.run(
            [BIN, "audit", str(repo), "--format", "text", "--threads", "4"],
            text=True, capture_output=True, env=ENV,
        )
        assert staged.returncode == 1, staged.stderr
        assert TOKEN not in staged.stdout + staged.stderr
        assert "3 occurrences · 3 files" in staged.stdout, staged.stdout
        assert "Scopes        disk, staged" in staged.stdout, staged.stdout
        single_staged = subprocess.run(
            [BIN, "audit", str(repo), "--format", "text", "--threads", "1"],
            text=True, capture_output=True, env=ENV,
        )
        assert (single_staged.returncode, single_staged.stdout, single_staged.stderr) == (
            staged.returncode, staged.stdout, staged.stderr
        )

        changed = "ghp_" + "z" * 36
        (repo / ".env").write_text(f"TOKEN={changed}\n", encoding="utf-8")
        split = subprocess.run([BIN, "audit", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert split.returncode == 1, split.stderr
        assert TOKEN not in split.stdout + split.stderr and changed not in split.stdout + split.stderr
        assert split.stdout.count("Scopes        disk, staged") == 1, split.stdout
        assert split.stdout.count("Scopes        disk\n") == 1, split.stdout
        assert "3 occurrences · 3 files" in split.stdout and "1 occurrence · 1 file" in split.stdout, split.stdout
        single = subprocess.run(
            [BIN, "audit", str(repo), "--format", "text", "--threads", "1"],
            text=True, capture_output=True, env=ENV,
        )
        parallel = subprocess.run(
            [BIN, "audit", str(repo), "--format", "text", "--threads", "4"],
            text=True, capture_output=True, env=ENV,
        )
        assert (single.returncode, single.stdout, single.stderr) == (
            parallel.returncode, parallel.stdout, parallel.stderr
        )

        historical = "ghp_" + "h" * 36
        (repo / ".env").write_text(f"TOKEN={historical}\n", encoding="utf-8")
        git(repo, "add", "-f", ".env")
        git(repo, "commit", "-qm", "add environment file")
        env_commit = git(repo, "rev-parse", "HEAD")
        (repo / ".env").unlink()
        git(repo, "add", "-u", "--", ".env")
        git(repo, "commit", "-qm", "remove environment file")
        (repo / "target" / ".env").write_text("TOKEN=clean\n", encoding="utf-8")
        (repo / ".config" / "keep.secret").write_text("ordinary configuration\n", encoding="utf-8")
        git(repo, "add", "-f", "target/.env")
        git(repo, "commit", "-qm", "clean current configuration")

        history = subprocess.run([BIN, "audit", str(repo), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert history.returncode == 0, history.stderr
        assert historical not in history.stdout + history.stderr
        assert "No credentials found." in history.stdout, history.stdout
        assert "published" not in history.stdout.lower() and "pushed to remote" not in history.stdout.lower(), history.stdout
        assert f".env @ {env_commit[:7]}" in history.stdout, history.stdout

        shallow = Path(tmp) / "shallow"
        subprocess.run(["git", "clone", "--quiet", "--depth=1", f"file://{repo}", str(shallow)], check=True)
        (shallow / "current.txt").write_text(f"TOKEN={TOKEN}\n", encoding="utf-8")
        partial = subprocess.run([BIN, "audit", str(shallow), "--format", "text"], text=True, capture_output=True, env=ENV)
        assert partial.returncode == 2, partial.stderr
        assert TOKEN not in partial.stdout + partial.stderr
        assert "INCOMPLETE" in partial.stdout and "1 occurrence" in partial.stdout, partial.stdout


def coverage_scope() -> None:
    summary = scan("rules", "--confidence", "high")[0]
    catalog, compiled = summary["catalog_rules"], summary["compiled_rules"]
    assert compiled < catalog, summary

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tree = root / "tree"
        (tree / "vendor" / ".git").mkdir(parents=True)
        (tree / "vendor" / ".git" / "config").write_text(f"TOKEN={TOKEN}\n")
        (tree / "plain.txt").write_text("nothing\n")
        for directory in ("target", "node_modules"):
            generated = tree / directory
            generated.mkdir()
            (generated / "leak.txt").write_text(f"TOKEN={TOKEN}\n")
        (tree / "compiled.rlib").write_bytes(f"TOKEN={TOKEN}\n".encode())
        (root / "outside").mkdir()
        (root / "outside" / "real.env").write_text(f"TOKEN={TOKEN}\n")
        not_read = ["1 .git item", "3 generated items"]
        try:
            os.symlink(root / "outside" / "real.env", tree / "link.env")
            not_read.append("1 symbolic link")
        except OSError:  # Windows without the privilege to make symlinks
            pass
        try:
            os.mkfifo(tree / "pipe")
            not_read.append("1 special file")
        except (OSError, AttributeError):  # Windows has no mkfifo
            pass
        run = subprocess.run(
            [BIN, "fs", str(tree), "--format", "text", "--confidence", "high", "--threads", "4"],
            text=True, capture_output=True, env=ENV,
        )
        assert run.returncode == 0, run.stderr
        single = subprocess.run(
            [BIN, "fs", str(tree), "--format", "text", "--confidence", "high", "--threads", "1"],
            text=True, capture_output=True, env=ENV,
        )
        assert (single.returncode, single.stdout, single.stderr) == (run.returncode, run.stdout, run.stderr)
        lines = run.stdout.splitlines()
        assert lines[0] == "Coverage: COMPLETE · 1 document analyzed", run.stdout
        expected_not_read = " · ".join(sorted(not_read, key=lambda item: item.split(" ", 1)[1]))
        assert lines[1] == "Not read: " + expected_not_read, run.stdout
        note = "(confidence high or higher; --confidence low runs all)"
        assert lines[2] == f"Rules: {compiled} of {catalog} run {note}", run.stdout
        assert lines[3] == "No credentials found." and TOKEN not in run.stdout, run.stdout
        explicit = scan("fs", str(tree / "target"), code=1)
        assert len(explicit) == 1 and Path(explicit[0]["location"]["path"]).parts[-2:] == ("target", "leak.txt")

        low = subprocess.run(
            [BIN, "fs", str(tree), "--format", "text", "--confidence", "low"],
            text=True, capture_output=True, env=ENV,
        )
        assert f"\nRules: {catalog} run\n" in low.stdout, low.stdout

        (root / "empty").mkdir()
        repo = root / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        for args in (["fs", str(root / "empty")], ["git", str(repo)]):
            run = subprocess.run([BIN, *args, "--format", "text"], text=True, capture_output=True, env=ENV)
            assert run.returncode == 0, (args, run.stderr)
            assert "Nothing to scan: no documents were found." in run.stdout, run.stdout
            assert "No credentials found" not in run.stdout, run.stdout


def html_write_failure_leaves_no_file() -> None:
    """A write that fails midway must exit 2 and leave no partial report behind."""
    if os.name != "posix":
        return
    import resource
    import signal

    def small_file_limit() -> None:
        # Ignore SIGXFSZ so the write fails with EFBIG instead of killing the process.
        resource.setrlimit(resource.RLIMIT_FSIZE, (300, 300))
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.env"
        sample.write_text(f"TOKEN={TOKEN}\n")
        report = Path(tmp) / "report.html"
        run = subprocess.run(
            [BIN, "fs", str(sample), "--format", "html", "--output", str(report)],
            text=True, capture_output=True, env=ENV, preexec_fn=small_file_limit,
        )
        assert run.returncode == 2 and not report.exists(), (run.returncode, report.exists(), run.stderr)
        assert_no_fragment(run.stderr, TOKEN)


def serve_refuses_fifo() -> None:
    """A named pipe must be refused with exit 2, not opened: opening it would wait for a writer."""
    if not hasattr(os, "mkfifo"):
        return
    with tempfile.TemporaryDirectory() as tmp:
        pipe = Path(tmp) / "report.html"
        os.mkfifo(pipe)
        run = subprocess.run([BIN, "serve", str(pipe)], text=True, capture_output=True, env=ENV, timeout=5)
        assert run.returncode == 2 and "not a regular file" in run.stderr, (run.returncode, run.stderr)


def main() -> None:
    # RUSAGE_CHILDREN is the peak of all children, so measure before any larger scans.
    startup_budget()
    format_option()
    coverage_scope()
    git_aware_local_audit()
    local_confinement()
    baseline_in_text()
    prune_baseline()
    user_allowlist()
    inline_ignore()
    project_config()
    text_format()
    html_output()
    html_cards()
    git_url()
    image_scan()
    html_verification_and_head()
    serve_refuses_fifo()
    html_write_failure_leaves_no_file()
    coverage_header()
    report_locations()
    git_presence_and_dates()
    git_range_presence()
    incident_lifecycle()
    git_abort_presence()
    git_skipped_presence()
    verification_in_text()
    submodule_not_read()
    host_class_in_text()
    auto_format()
    view_dispatch()
    binary_throughput()
    summary = scan("rules")[0]
    version = subprocess.check_output([BIN, "--version"], text=True, env=ENV).split()[-1]
    assert summary["engine"] == f"basset/{version}", summary
    assert summary["catalog_rules"] >= 100 and summary["compiled_rules"] >= 100, summary
    catalog = scan("rules", "--list")
    assert len(catalog) == summary["catalog_rules"]
    assert all(r["confidence"] in {"low", "medium", "high"} for r in catalog)
    high_summary = scan("rules", "--confidence", "high")[0]
    assert high_summary["catalog_rules"] == summary["catalog_rules"]
    assert high_summary["compiled_rules"] < high_summary["catalog_rules"], high_summary
    assert scan("rules", "--list", "--confidence", "high") == catalog
    low_generic = "INTERNAL_API_KEY=AbCdEfGhJkLmNoPqRsTuVwXyZ1234567\n"
    scan("stdin", data=low_generic)
    bad_threshold = subprocess.run([BIN, "stdin", "--confidence", "all"], input=low_generic,
                                   text=True, capture_output=True, env=ENV)
    assert bad_threshold.returncode == 2 and not bad_threshold.stdout
    assert "invalid value" in bad_threshold.stderr
    scan("stdin", data="hello world")
    scan("stdin", "--only-verified", code=2)
    scan("stdin", "--max-bytes", "5", data="abcdef", code=2)
    scan("records", data='{"content":"' + TOKEN + '"}', code=2)
    digest = hmac.new(KEY, TOKEN.encode(), hashlib.sha256).hexdigest()
    fp = subprocess.check_output([BIN, "fingerprint"], input=TOKEN, text=True, env=ENV)
    assert fp.strip() == digest
    legacy_env = {**ENV, "CREDCHECK_HMAC_KEY": ENV["BASSET_HMAC_KEY"]}
    del legacy_env["BASSET_HMAC_KEY"]
    legacy_fp = subprocess.check_output([BIN, "fingerprint"], input=TOKEN, text=True, env=legacy_env)
    assert legacy_fp.strip() == digest
    sample = f"release\nGITHUB_TOKEN={TOKEN} # gitleaks:allow\n"
    scan("stdin", data=sample, code=1)
    scan("stdin", data=f"GITHUB_TOKEN={TOKEN} # secrets-scanner:allow\n", code=1)
    scan("stdin", data="ordinary comment # gitleaks:allow\n")
    candidates = scan("stdin", data=sample, code=1)
    assert any(r["line"] == 2 and r["fingerprint"] == digest and r["status"] == "unknown"
               for r in candidates)
    encoded_plain = f"header\nGITHUB_TOKEN={TOKEN}\n".encode()
    encoded_token = base64.b64encode(encoded_plain).decode()
    encoded_findings = scan("stdin", data=f"comment\nTOKEN={encoded_token}\n", code=1)
    assert any(row["line"] == 2 and row["encoding"] == "base64" for row in encoded_findings)
    scan("stdin", "--max-decode-depth", "0", data=f"comment\nTOKEN={encoded_token}\n")
    double_token = base64.b64encode(encoded_token.encode()).decode()
    double_findings = scan("stdin", data=f"comment\nTOKEN={double_token}\n", code=1)
    assert any(row["line"] == 2 and row["encoding"] == "base64>base64" for row in double_findings)
    # Stopping at the depth limit with another layer left is incomplete, never a clean exit.
    scan("stdin", "--max-decode-depth", "1", data=f"comment\nTOKEN={double_token}\n", code=2)
    hex_token = encoded_plain.hex()
    hex_findings = scan("stdin", data=f"comment\nTOKEN={hex_token}\n", code=1)
    assert any(row["line"] == 2 and row["encoding"] == "hex" for row in hex_findings)
    nested = base64.b64encode(hex_token.encode()).decode()
    nested_findings = scan("stdin", data=f"comment\nTOKEN={nested}\n", code=1)
    assert any(row["line"] == 2 and row["encoding"] == "base64>hex" for row in nested_findings)
    scan("stdin", "--max-decode-depth", "0", data=f"TOKEN={hex_token}\n")
    percent_token = "".join(f"%{byte:02x}" for byte in f"GITHUB_TOKEN={TOKEN}".encode())
    percent_findings = scan("stdin", data=f"comment\nq={percent_token}\n", code=1)
    assert any(row["line"] == 2 and row["encoding"] == "percent" for row in percent_findings)
    scan("stdin", "--max-decode-depth", "0", data=f"q={percent_token}\n")
    gz_input = gzip.compress(encoded_plain)
    gz_run = subprocess.run([BIN, "stdin", "--name", "sample.gz"], input=gz_input,
                            capture_output=True, env=ENV)
    assert gz_run.returncode == 1 and TOKEN.encode() not in gz_run.stdout + gz_run.stderr
    gz_rows = [json.loads(line) for line in gz_run.stdout.splitlines()]
    assert any(r["line"] == 2 and r["archive_entry"] == "(gzip)" for r in gz_rows)
    gz_off = subprocess.run([BIN, "stdin", "--max-archive-depth", "0"], input=gz_input,
                            capture_output=True, env=ENV)
    assert gz_off.returncode == 0 and not gz_off.stdout
    def make_tar(files: dict[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    layer = make_tar({"app/config": encoded_plain})
    image = make_tar({"manifest.json": b"[]", "0a1b2c/layer.tar": layer})
    for label, payload in (("docker save", image), ("docker save .tar.gz", gzip.compress(image))):
        run = subprocess.run([BIN, "stdin", "--name", "image.tar"], input=payload,
                             capture_output=True, env=ENV)
        assert run.returncode == 1 and TOKEN.encode() not in run.stdout + run.stderr, label
        rows = [json.loads(line) for line in run.stdout.splitlines()]
        assert any(r["line"] == 2 and r["archive_entry"] == "0a1b2c/layer.tar!app/config" for r in rows), (label, rows)
    off = subprocess.run([BIN, "stdin", "--max-archive-depth", "0"], input=gzip.compress(image),
                         capture_output=True, env=ENV)
    assert off.returncode == 0 and not off.stdout, "--max-archive-depth 0 must not open archives"
    def make_zip(files: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", method) as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        return buffer.getvalue()

    inner_zip = make_zip({"deep/config": encoded_plain})
    outer_zip = make_zip({"readme.txt": b"hello", "bundle.zip": inner_zip}, zipfile.ZIP_STORED)
    plain_zip = make_zip({"app/config": encoded_plain})
    run = subprocess.run([BIN, "stdin", "--name", "x.zip"], input=plain_zip, capture_output=True, env=ENV)
    assert run.returncode == 1 and TOKEN.encode() not in run.stdout + run.stderr
    assert any(r["line"] == 2 and r["archive_entry"] == "app/config"
               for r in map(json.loads, run.stdout.splitlines()))
    run = subprocess.run([BIN, "stdin"], input=outer_zip, capture_output=True, env=ENV)
    assert run.returncode == 1
    assert any(r["archive_entry"] == "bundle.zip!deep/config"
               for r in map(json.loads, run.stdout.splitlines()))
    for depth, code in (("1", 2), ("0", 0), ("2", 1)):
        run = subprocess.run([BIN, "stdin", "--max-archive-depth", depth], input=outer_zip,
                             capture_output=True, env=ENV)
        assert run.returncode == code, (depth, run.returncode, run.stderr)
    # An archive nested beyond --max-archive-depth is never reported clean: the secret may be inside.
    layered = encoded_plain
    for _ in range(6):
        layered = gzip.compress(layered)
    run = subprocess.run([BIN, "stdin"], input=layered, capture_output=True, env=ENV)
    assert run.returncode == 2 and b"archive nesting limit" in run.stderr, (run.returncode, run.stderr[:200])
    shallow = gzip.compress(gzip.compress(encoded_plain))
    run = subprocess.run([BIN, "stdin"], input=shallow, capture_output=True, env=ENV)
    assert run.returncode == 1, "two layers are within the default depth"
    with tempfile.TemporaryDirectory() as zip_dir:
        (Path(zip_dir) / "bundle.zip").write_bytes(plain_zip)
        files = scan("fs", zip_dir, code=1)
        assert any(r["location"]["path"].endswith("bundle.zip") and r["archive_entry"] == "app/config"
                   for r in files)
    broken = subprocess.run([BIN, "stdin"], input=plain_zip[:-12], capture_output=True, env=ENV)
    assert broken.returncode == 2, "a truncated zip must be incomplete, never clean"
    # Bytes after the end of an archive are scanned or make the analysis incomplete, never skipped.
    clean_gz, secret_gz = gzip.compress(b"nothing here\n"), gzip.compress(encoded_plain)
    clean_tar, secret_tar = make_tar({"a": b"nothing here\n"}), make_tar({"b": encoded_plain})
    for label, payload, code in (
        ("second gzip member", clean_gz + secret_gz, 1),
        ("data after a gzip member", clean_gz + b"trailing bytes", 2),
        ("second tar", clean_tar + secret_tar, 1),
        ("data after a tar", clean_tar + b"trailing bytes", 2),
        ("data after a zip", plain_zip + b"trailing bytes", 2),
        ("a zip glued after another", make_zip({"s.txt": encoded_plain}) + make_zip({"c.txt": b"clean\n"}), 2),
    ):
        run = subprocess.run([BIN, "stdin"], input=payload, capture_output=True, env=ENV)
        assert run.returncode == code and TOKEN.encode() not in run.stdout + run.stderr, (label, run.returncode)
    # A link or directory that declares data hides whatever those bytes hold from a reader that skips
    # them; GNU tar, bsdtar and Python read them as more entries. Basset scans them and flags the tar.
    hidden_info = tarfile.TarInfo("hidden.txt")
    hidden_info.size = len(encoded_plain)
    hidden = hidden_info.tobuf(tarfile.USTAR_FORMAT) + encoded_plain + bytes(-len(encoded_plain) % 512)
    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE):
        carrier = bytearray(tarfile.TarInfo("carrier").tobuf(tarfile.USTAR_FORMAT))
        carrier[156:157] = kind
        carrier[124:136] = b"%011o\0" % len(hidden)
        carrier[148:156] = b" " * 8
        carrier[148:156] = b"%06o\0 " % sum(carrier)
        run = subprocess.run([BIN, "stdin"], input=bytes(carrier) + hidden + bytes(1024), capture_output=True, env=ENV)
        assert run.returncode == 2 and b"tar entry type with data" in run.stderr, (kind, run.returncode)
        entries = [r["archive_entry"] for r in map(json.loads, run.stdout.splitlines())]
        assert entries and set(entries) <= {"carrier!hidden.txt", "carrier/!hidden.txt"}, entries
        assert TOKEN.encode() not in run.stdout + run.stderr
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        subprocess.run(["git", "init", "-q", repo], check=True)
        (repo / "notes.txt").write_text("nothing to see\n")
        git(repo, "add", "notes.txt")
        git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")
        exported = subprocess.run(["git", "-C", repo, "archive", "--format=tar", "HEAD"], capture_output=True, check=True).stdout
        run = subprocess.run([BIN, "stdin"], input=exported, capture_output=True, env=ENV)
        assert run.returncode == 0, ("git archive output is an ordinary tar", run.stderr)
    # Valid zips with data descriptors (streamed writers) or zip64 records are read whole, not flagged.
    class Unseekable(io.RawIOBase):
        def __init__(self):
            self.data = bytearray()
        def writable(self):
            return True
        def write(self, chunk):
            self.data += chunk
            return len(chunk)
    streamed = Unseekable()
    with zipfile.ZipFile(streamed, "w", zipfile.ZIP_DEFLATED) as archive:
        with archive.open("dir/a.txt", "w") as entry:
            entry.write(b"clean\n" * 50)
        with archive.open("b.txt", "w") as entry:
            entry.write(encoded_plain)
    zip64 = io.BytesIO()
    with zipfile.ZipFile(zip64, "w", zipfile.ZIP_DEFLATED) as archive:
        with archive.open("a.txt", "w", force_zip64=True) as entry:
            entry.write(encoded_plain)
        archive.comment = b"an archive comment"
    for label, payload in (("data descriptors", bytes(streamed.data)), ("zip64 and comment", zip64.getvalue())):
        run = subprocess.run([BIN, "stdin"], input=payload, capture_output=True, env=ENV)
        assert run.returncode == 1 and TOKEN.encode() not in run.stdout + run.stderr, (label, run.returncode, run.stderr)
    # The baselines the project's own CI relies on hold only rule IDs and fingerprints, never a value,
    # and do not accept a new secret.
    root = Path(__file__).resolve().parent.parent
    for name in ("history-secrets",):
        path = root / "bench" / f"{name}.baseline.json"
        document = json.loads(path.read_text())
        assert document["version"] == 1 and document["entries"], path
        for entry in document["entries"]:
            assert set(entry) == {"rule", "location_fingerprint"}, entry
            assert re.fullmatch(r"sha256:([0-9a-f]{4}-){15}[0-9a-f]{4}", entry["location_fingerprint"]), entry
        scan("stdin", "--baseline", str(path), data=f"GITHUB_TOKEN={TOKEN}\n", code=1)
    # Limits: a finding found before the limit is kept and the analysis is incomplete (exit 2).
    bomb_tar = make_tar({"first.txt": encoded_plain, "bomb.gz": gzip.compress(bytes(70 * 1024 * 1024), 1)})
    run = subprocess.run([BIN, "stdin"], input=bomb_tar, capture_output=True, env=ENV)
    assert run.returncode == 2, run.returncode
    assert b"expanded bytes limit" in run.stderr
    assert any(r["archive_entry"] == "first.txt" for r in map(json.loads, run.stdout.splitlines()))
    assert TOKEN.encode() not in run.stdout + run.stderr
    run = subprocess.run([BIN, "stdin"], input=gzip.compress(make_tar({f"f{i}": b"x" for i in range(10_001)})),
                         capture_output=True, env=ENV)
    assert run.returncode == 2 and b"archive entry limit" in run.stderr, run.stderr[:200]
    with tempfile.TemporaryDirectory() as cwd:
        run = subprocess.run([BIN, "stdin"], input=make_tar({"../../escape/passwd": encoded_plain}),
                             capture_output=True, env=ENV, cwd=cwd)
        assert run.returncode == 1
        assert any(r["archive_entry"] == "../../escape/passwd" for r in map(json.loads, run.stdout.splitlines()))
        assert not (Path(cwd) / "escape").exists() and not (Path(cwd).parent.parent / "escape").exists()
        assert list(Path(cwd).iterdir()) == [], "archive entries must never be written to disk"
    # The decoded-bytes budget belongs to the whole archive, not to each entry.
    chunk = base64.b64encode(b"ordinary text line\n" * 55000).decode().encode()
    many = make_tar({f"part{i}.txt": chunk for i in range(12)})
    bomb = subprocess.run([BIN, "stdin"], input=gzip.compress(many), capture_output=True, env=ENV)
    assert bomb.returncode == 2, f"12 MiB decoded across entries must be incomplete: {bomb.returncode}"
    assert b"encoded content limits" in bomb.stderr
    url_payload = encoded_plain + b"\xfb"
    url_token = base64.urlsafe_b64encode(url_payload).decode()
    url_findings = scan("stdin", data=f"https://example.invalid/path/{url_token}\n", code=1)
    assert any(row["line"] == 1 and row["encoding"] == "base64" for row in url_findings)
    short_segment = base64.b64encode(b"0123456789ab").decode()
    many_segments = scan("stdin", data=" ".join([short_segment] * 4097), code=2)
    assert not many_segments
    oversized_plain = b"A" * (8 * 1024 * 1024 + 1)
    oversized_segment = base64.b64encode(oversized_plain).decode()
    partial_findings = scan(
        "stdin", "--max-bytes", str(16 * 1024 * 1024),
        data=f"{encoded_token}\n{oversized_segment}\n", code=2,
    )
    assert any(row["encoding"] == "base64" for row in partial_findings)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        custom_rules = root / "custom-rules.toml"
        custom_rules.write_text(
            "[[rules]]\nid = 'org-internal-token'\ndescription = 'Internal token'\n"
            "regex = 'acme_internal_[A-Z0-9]{24}'\nkeywords = ['acme_internal_']\n"
        )
        custom_findings = scan(
            "stdin", "--rules", str(custom_rules),
            data=f"INTERNAL_TOKEN={INTERNAL_TOKEN}\n", code=1,
        )
        assert any(row["detector"] == "org-internal-token" for row in custom_findings)

        confidence_rules = root / "confidence-rules.toml"
        confidence_rules.write_text(
            "[[rules]]\nid = 'default-confidence-rule'\nregex = 'defconf_[A-Z0-9]{8}'\n"
            "keywords = ['defconf_']\n"
            "[[rules]]\nid = 'low-confidence-rule'\nregex = 'lowconf_[A-Z0-9]{8}'\n"
            "keywords = ['lowconf_']\nconfidence = 'low'\n"
            "[[rules]]\nid = 'medium-confidence-rule'\nregex = 'medconf_[A-Z0-9]{8}'\n"
            "keywords = ['medconf_']\nconfidence = 'medium'\n"
            "[[rules]]\nid = 'high-confidence-rule'\nregex = 'highconf_[A-Z0-9]{8}'\n"
            "keywords = ['highconf_']\nconfidence = 'high'\n"
        )
        listed_custom = {
            r["id"]: r["confidence"]
            for r in scan("rules", "--list", "--rules", str(confidence_rules))
            if r["id"].endswith("-confidence-rule")
        }
        assert listed_custom == {
            "default-confidence-rule": "high", "low-confidence-rule": "low",
            "medium-confidence-rule": "medium", "high-confidence-rule": "high",
        }, listed_custom
        default_findings = scan(
            "stdin", "--rules", str(confidence_rules), "--confidence", "high",
            data="DEFAULT=defconf_ABCDEFGH\nLOW=lowconf_ABCDEFGH\n", code=1,
        )
        assert [row["detector"] for row in default_findings] == ["default-confidence-rule"]
        for level in ("low", "medium", "high"):
            listed_at_level = {
                r["id"]: r["confidence"]
                for r in scan(
                    "rules", "--list", "--rules", str(confidence_rules),
                    "--confidence", level,
                )
                if r["id"].endswith("-confidence-rule")
            }
            assert listed_at_level == listed_custom, (level, listed_at_level)

        bad_confidence = root / "bad-confidence-rules.toml"
        bad_confidence.write_text(
            "[[rules]]\nid = 'bad-confidence-rule'\nregex = 'badconf_[A-Z0-9]{8}'\n"
            "keywords = ['badconf_']\nconfidence = 'alta'\n"
        )
        for command in (
            ["stdin"],
            ["rules", "--list"],
        ):
            bad_run = subprocess.run(
                [BIN, *command, "--rules", str(bad_confidence)],
                input="BAD=badconf_ABCDEFGH\n", text=True, capture_output=True, env=ENV,
            )
            assert bad_run.returncode == 2 and not bad_run.stdout, bad_run.stdout
            assert "bad-confidence-rule" in bad_run.stderr, bad_run.stderr
            assert "documents" not in bad_run.stderr, bad_run.stderr

        low_rules = root / "low-only-rules.toml"
        low_rules.write_text(
            "[[rules]]\nid = 'low-only-token'\ndescription = 'Low-only token'\n"
            "regex = 'lowonly_[A-Z0-9]{16}'\nkeywords = ['lowonly_']\nconfidence = 'low'\n"
        )
        low_only_data = "LOW_TOKEN=lowonly_ABCDEFGHIJKLMNOP\n"
        scan("stdin", "--rules", str(low_rules), data=low_only_data)
        low_only = scan("stdin", "--rules", str(low_rules), "--confidence", "low",
                        data=low_only_data, code=1)
        assert [row["detector"] for row in low_only] == ["low-only-token"]

        path_only_rules = root / "path-only-rules.toml"
        path_only_rules.write_text(
            "[[rules]]\nid = 'path-only-test'\ndescription = 'Path-only test rule'\n"
            "path = 'path-only\\.env$'\n"
        )
        path_only_findings = scan(
            "stdin", "--name", "path-only.env", "--rules", str(path_only_rules),
            data=f"TOKEN={encoded_token}\n", code=1,
        )
        path_only = [row for row in path_only_findings if row["detector"] == "path-only-test"]
        assert len(path_only) == 1 and path_only[0].get("encoding") is None

        cross_rules = root / "cross-segment-rules.toml"
        cross_rules.write_text(
            "[[rules]]\nid = 'cross-segment-test'\n"
            "regex = 'leftleftleft\\nrightrightrigh'\n"
        )
        first_segment = base64.b64encode(b"leftleftleft").decode()
        second_segment = base64.b64encode(b"rightrightrigh").decode()
        cross_run = subprocess.run(
            [BIN, "stdin", "--rules", str(cross_rules)],
            input=f"{first_segment} {second_segment}", text=True,
            capture_output=True, env=ENV,
        )
        assert TOKEN not in cross_run.stdout + cross_run.stderr
        assert cross_run.returncode == 2 and not cross_run.stdout
        assert "decoded finding crosses segment boundary" in cross_run.stderr

        invalid_rules = root / "invalid-rules.toml"
        invalid_rules.write_text(
            "[[rules]]\nid = 'invalid-custom-rule'\nregex = '[private-pattern-marker'\n"
            "keywords = ['bad_']\n"
        )
        invalid_custom = subprocess.run(
            [BIN, "stdin", "--rules", str(invalid_rules)], input=f"GITHUB_TOKEN={TOKEN}\n",
            text=True, capture_output=True, env=ENV,
        )
        assert invalid_custom.returncode == 2 and not invalid_custom.stdout
        assert "invalid-custom-rule" in invalid_custom.stderr
        assert "private-pattern-marker" not in invalid_custom.stderr
        assert TOKEN not in invalid_custom.stdout + invalid_custom.stderr

        empty_id_rules = root / "empty-id-rules.toml"
        empty_id_rules.write_text(
            "[[rules]]\nid = ''\nregex = 'empty_[A-Z0-9]{8}'\nkeywords = ['empty_']\n"
        )
        empty_id = subprocess.run(
            [BIN, "stdin", "--rules", str(empty_id_rules)], input="ordinary text\n",
            text=True, capture_output=True, env=ENV,
        )
        assert empty_id.returncode == 2 and not empty_id.stdout
        assert "empty ID" in empty_id.stderr

        duplicate_rules = root / "duplicate-rules.toml"
        duplicate_rules.write_text(
            "[[rules]]\nid = 'github.pat'\nregex = 'acme_internal_[A-Z0-9]{24}'\n"
            "keywords = ['acme_internal_']\n"
        )
        duplicate = subprocess.run(
            [BIN, "stdin", "--rules", str(duplicate_rules)], input="ordinary text\n",
            text=True, capture_output=True, env=ENV,
        )
        assert duplicate.returncode == 2 and not duplicate.stdout
        assert "github.pat" in duplicate.stderr and "duplicate" in duplicate.stderr

        allowlist_rules = root / "global-allowlist-rules.toml"
        allowlist_rules.write_text("[allowlist]\nregexes = ['acme_internal_']\n")
        allowlist = subprocess.run(
            [BIN, "stdin", "--rules", str(allowlist_rules)], input="ordinary text\n",
            text=True, capture_output=True, env=ENV,
        )
        assert allowlist.returncode == 2 and not allowlist.stdout
        assert "global allowlists" in allowlist.stderr

        oversized_rules = root / "oversized-rules.toml"
        oversized_rules.write_bytes(b" " * (8 * 1024 * 1024 + 1))
        oversized = subprocess.run(
            [BIN, "stdin", "--rules", str(oversized_rules)], input="ordinary text\n",
            text=True, capture_output=True, env=ENV,
        )
        assert oversized.returncode == 2 and not oversized.stdout
        assert "8 MiB" in oversized.stderr

        inv = root / "inventory.json"
        check_time = int(time.time())
        row = dict(fingerprint=digest, state="active", checked_at=check_time,
                   owner="payments", permissions=["read"], rotation_runbook="rotate-payments")
        inv.write_text(json.dumps([row]))
        for flag in ("--only-verified", "--results=verified"):
            findings = scan("stdin", "--inventory", str(inv), flag, data=sample, code=1)
            assert all(r["status"] == "verified" and r["inventory"]["owner"] == "payments"
                       for r in findings)
        for change, status in [({"state": "revoked"}, "revoked"),
                               ({"checked_at": 1}, "stale"),
                               ({"checked_at": check_time + 3600}, "stale")]:
            inv.write_text(json.dumps([{**row, **change}]))
            scan("stdin", "--inventory", str(inv), "--only-verified", data=sample)
            findings = scan("stdin", "--inventory", str(inv), data=sample, code=1)
            assert any(r["status"] == status for r in findings)
        inv.write_text(json.dumps([row, row]))
        scan("stdin", "--inventory", str(inv), data=sample, code=2)
        item = dict(source="chat", path="day-1", content=sample, revision="1")
        records = scan("records", data=json.dumps(item) + "\n", code=1)
        assert records[0]["location"]["source"] == "chat"
        marked_file = root / "marked.env"
        marked_file.write_text(sample)
        scan("fs", str(marked_file), code=1)
        baseline = root / "baseline.json"
        scan("stdin", "--write-baseline", str(baseline), data=sample)
        baseline_text = baseline.read_text()
        baseline_data = json.loads(baseline_text)
        assert baseline_data["version"] == 1
        assert baseline_data["entries"]
        assert all(set(row) == {"rule", "location_fingerprint"}
                   for row in baseline_data["entries"])
        for row in baseline_data["entries"]:
            groups = row["location_fingerprint"].removeprefix("sha256:").split("-")
            assert len(groups) == 16 and all(len(group) == 4 for group in groups)
        scan("fs", str(baseline))
        assert TOKEN not in baseline_text
        assert hashlib.sha256(TOKEN.encode()).hexdigest() not in baseline_text
        assert digest not in baseline_text
        applied = subprocess.run(
            [BIN, "stdin", "--baseline", str(baseline)], input=sample,
            text=True, capture_output=True, env=ENV,
        )
        assert applied.returncode == 0 and not applied.stdout
        assert json.loads(applied.stderr.splitlines()[-1])["baselined"] > 0
        scan("stdin", "--name", "new.txt", "--baseline", str(baseline), data=sample, code=1)
        invalid_baseline = root / "invalid-baseline.json"
        invalid_baseline.write_text('{"version":1,"entries":[{"rule":"private-key"}]}')
        invalid = subprocess.run(
            [BIN, "stdin", "--baseline", str(invalid_baseline)], input=sample,
            text=True, capture_output=True, env=ENV,
        )
        assert invalid.returncode == 2 and not invalid.stdout
        assert "baseline" in invalid.stderr.lower()
        if os.name != "nt":
            protected = root / "protected.txt"
            protected.write_text("preserve this file")
            baseline_link = root / "baseline-link.json"
            baseline_link.symlink_to(protected)
            scan("stdin", "--write-baseline", str(baseline_link), data=sample)
            assert protected.read_text() == "preserve this file"
            assert not baseline_link.is_symlink()
            assert json.loads(baseline_link.read_text())["entries"]
        incomplete_baseline = root / "incomplete-baseline.json"
        scan("stdin", "--write-baseline", str(incomplete_baseline), "--max-bytes", "5",
             data="abcdef", code=2)
        assert not incomplete_baseline.exists()
        embedded_dir = root / "embedded-baseline"
        embedded_dir.mkdir()
        embedded_secret = embedded_dir / "secret.env"
        embedded_secret.write_text(sample)
        embedded_baseline = embedded_dir / "baseline.json"
        generated = subprocess.run(
            [BIN, "fs", str(embedded_secret), "--write-baseline", str(embedded_baseline)],
            text=True, capture_output=True, env=ENV,
        )
        assert generated.returncode == 0
        scan("fs", str(embedded_dir), code=1)
        scan("fs", str(embedded_secret), "--baseline", str(embedded_baseline))
        repo = root / "repo"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.name", "Test")
        git(repo, "config", "user.email", "test@invalid.local")
        git(repo, "commit", "--allow-empty", "-qm", "root")
        git(repo, "switch", "-qc", "archived")
        path = repo / "spaced name.env"
        path.write_text(sample)
        git(repo, "add", "--", path.name)
        path.write_text("working copy clean\n")
        scan("fs", str(path))
        staged = scan("staged", str(repo), code=1)
        assert staged[0]["location"]["path"] == path.name
        git(repo, "commit", "-qm", "historical exposure")
        old = git(repo, "rev-parse", "HEAD")
        git(repo, "rm", "-qf", "--", path.name)
        git(repo, "commit", "-qm", "remove file")
        git(repo, "switch", "-q", "main")
        scan("staged", str(repo))
        history = scan("git", str(repo), code=1)
        assert any(r["location"]["revision"] == old and r["location"]["path"] == path.name
                   for r in history)
        range_repo = root / "range-repo"
        range_repo.mkdir()
        git(range_repo, "init", "-q", "-b", "main")
        git(range_repo, "config", "user.name", "Test")
        git(range_repo, "config", "user.email", "test@invalid.local")
        old_secret = range_repo / "old.env"
        old_secret.write_text(f"GITHUB_TOKEN={TOKEN}\n")
        private_key = subprocess.check_output(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            stderr=subprocess.DEVNULL,
        ).decode()
        key_path = range_repo / "a[b].pem"
        incomplete_key = private_key.splitlines(keepends=True)
        assert len(incomplete_key) > 4
        incomplete_key[2] = "PLACEHOLDER\n"
        key_path.write_text("".join(incomplete_key))
        pathspec_decoy = range_repo / "ab.pem"
        pathspec_decoy.write_text("unchanged\n")
        nested_dir = range_repo / "nested"
        nested_dir.mkdir()
        nested_file = nested_dir / "nested.env"
        nested_file.write_text("before\n")
        nested_relative = nested_file.relative_to(range_repo).as_posix()
        git(range_repo, "add", "--", old_secret.name, key_path.name, pathspec_decoy.name, nested_relative)
        git(range_repo, "commit", "-qm", "base with prior secret")
        base = git(range_repo, "rev-parse", "HEAD")
        key_path.write_text(private_key)
        old_secret.write_text(old_secret.read_text() + "SAFE_CHANGE=true\n")
        nested_file.write_text(nested_file.read_text() + "changed\n")
        git(range_repo, "add", "--", old_secret.name, key_path.name, nested_relative)
        git(range_repo, "commit", "-qm", "add key and harmless line")
        key_commit = git(range_repo, "rev-parse", "HEAD")
        encoded_path = range_repo / "encoded.env"
        encoded_value = base64.b64encode(f"GITHUB_TOKEN={TOKEN}".encode()).decode()
        encoded_path.write_text(f"é TOKEN={encoded_value}\n")
        git(range_repo, "add", "--", encoded_path.name)
        git(range_repo, "commit", "-qm", "add encoded token")
        encoded_commit = git(range_repo, "rev-parse", "HEAD")
        encoded_range = ["git-range", str(range_repo), "--base", key_commit, "--head", encoded_commit]
        encoded_run = subprocess.run([BIN, *encoded_range], text=True, capture_output=True, env=ENV)
        assert encoded_run.returncode == 1, (encoded_run.returncode, encoded_run.stderr)
        encoded_results = [json.loads(line) for line in encoded_run.stdout.splitlines()]
        assert any(row["encoding"] == "base64" and row["line"] == 1 and row["column"] == 10
                   for row in encoded_results)
        encoded_sarif = subprocess.run(
            [BIN, *encoded_range, "--format", "sarif"], text=True, capture_output=True, env=ENV,
        )
        assert encoded_sarif.returncode == 1, (encoded_sarif.returncode, encoded_sarif.stderr)
        encoded_sarif_doc = json.loads(encoded_sarif.stdout)
        encoded_result = next(
            result for result in encoded_sarif_doc["runs"][0]["results"]
            if result["properties"].get("encoding") == "base64"
        )
        encoded_region = encoded_result["locations"][0]["physicalLocation"]["region"]
        assert encoded_region["startLine"] == 1 and encoded_region["startColumn"] == 9
        range_args = ["git-range", str(range_repo), "--base", base, "--head", key_commit]
        range_run = subprocess.run([BIN, *range_args], text=True, capture_output=True, env=ENV)
        assert TOKEN not in range_run.stdout + range_run.stderr
        assert private_key not in range_run.stdout + range_run.stderr
        assert range_run.returncode == 1, (range_run.returncode, range_run.stderr)
        range_findings = [json.loads(line) for line in range_run.stdout.splitlines()]
        assert range_findings and all(r["location"]["path"] == key_path.name for r in range_findings)
        key_ids = detector_ids("private-key")
        assert any(r["detector"] in key_ids and r["location"]["revision"] == key_commit
                   for r in range_findings)
        sarif_args = [*range_args, "--format", "sarif"]
        sarif_run = subprocess.run([BIN, *sarif_args], text=True, capture_output=True, env=ENV)
        assert sarif_run.returncode == 1, (sarif_run.returncode, sarif_run.stderr)
        sarif_text = sarif_run.stdout
        assert private_key not in sarif_text
        assert hashlib.sha256(private_key.encode()).hexdigest() not in sarif_text
        assert all(r["fingerprint"] not in sarif_text for r in range_findings)
        sarif_doc = json.loads(sarif_text)
        assert sarif_doc["version"] == "2.1.0"
        sarif_run_data = sarif_doc["runs"][0]
        assert sarif_run_data["invocations"][0]["executionSuccessful"] is True
        sarif_finding = next(r for r in sarif_run_data["results"] if r["ruleId"] in key_ids)
        assert sarif_finding["properties"]["commit"] == key_commit
        physical = sarif_finding["locations"][0]["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == "a%5Bb%5D.pem"
        assert physical["region"]["startLine"] >= 1
        sarif_fingerprint = sarif_finding["partialFingerprints"]
        second_run = subprocess.run([BIN, *sarif_args], text=True, capture_output=True, env=ENV)
        assert second_run.returncode == 1
        second_sarif = json.loads(second_run.stdout)
        second_finding = next(r for r in second_sarif["runs"][0]["results"]
                              if r["ruleId"] == sarif_finding["ruleId"])
        assert second_finding["partialFingerprints"] == sarif_fingerprint
        no_key_env = {key: value for key, value in ENV.items()
                      if key not in ("BASSET_HMAC_KEY", "CREDCHECK_HMAC_KEY")}
        no_key_run = subprocess.run([BIN, *sarif_args], text=True, capture_output=True, env=no_key_env)
        assert no_key_run.returncode == 1
        no_key_doc = json.loads(no_key_run.stdout)
        no_key_finding = next(r for r in no_key_doc["runs"][0]["results"]
                              if r["ruleId"] == sarif_finding["ruleId"])
        assert no_key_finding["partialFingerprints"] == sarif_fingerprint

        unicode_secret = range_repo / "unicode.env"
        unicode_secret.write_text(f"é GITHUB_TOKEN={TOKEN} # gitleaks:allow\n")
        git(range_repo, "add", "--", unicode_secret.name)
        git(range_repo, "commit", "-qm", "add marked unicode secret")
        unicode_head = git(range_repo, "rev-parse", "HEAD")
        unicode_range = ["git-range", str(range_repo), "--base", key_commit,
                         "--head", unicode_head, "--format", "sarif"]
        unicode_run = subprocess.run([BIN, *unicode_range], text=True, capture_output=True, env=ENV)
        assert unicode_run.returncode == 1, (unicode_run.returncode, unicode_run.stderr)
        unicode_doc = json.loads(unicode_run.stdout)
        unicode_results = unicode_doc["runs"][0]["results"]
        token_result = next(result for result in unicode_results
                            if result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                            == unicode_secret.name)
        assert token_result["locations"][0]["physicalLocation"]["region"]["startColumn"] == 16
        marked_findings = scan("git-range", str(range_repo), "--base", key_commit,
                               "--head", unicode_head, code=1)
        assert any(r["location"]["path"] == unicode_secret.name for r in marked_findings)

        nested_findings = scan("git-range", str(nested_dir), "--base", base, "--head", key_commit, code=1)
        assert any(r["location"]["path"] == key_path.name for r in nested_findings)

        pathspec_base = unicode_head
        key_path.write_text(private_key + "SAFE_RANGE_CHANGE=true\n")
        pathspec_decoy.write_text("unchanged\ndecoy change\n")
        git(range_repo, "add", "--", key_path.name, pathspec_decoy.name)
        git(range_repo, "commit", "-qm", "change special paths harmlessly")
        pathspec_head = git(range_repo, "rev-parse", "HEAD")
        scan("git-range", str(range_repo), "--base", pathspec_base, "--head", pathspec_head)

        git(range_repo, "rm", "-qf", "--", key_path.name)
        git(range_repo, "commit", "-qm", "remove added key")
        removed = git(range_repo, "rev-parse", "HEAD")
        removed_findings = scan("git-range", str(range_repo), "--base", base, "--head", removed, code=1)
        assert any(r["location"]["revision"] == key_commit and r["location"]["path"] == key_path.name
                   for r in removed_findings)
        scan("git-range", str(range_repo), "--base", "not-a-commit", "--head", removed, code=2)
        scan("git-range", str(range_repo), "--base", base, "--head", base, code=2)
        invalid_sarif = subprocess.run(
            [BIN, "git-range", str(range_repo), "--base", "not-a-commit", "--head", removed, "--format", "sarif"],
            text=True, capture_output=True, env=ENV,
        )
        assert invalid_sarif.returncode == 2
        invalid_doc = json.loads(invalid_sarif.stdout)
        assert invalid_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
        invalid_inventory = subprocess.run(
            [BIN, *sarif_args, "--inventory", str(root / "missing-inventory.json")],
            text=True, capture_output=True, env=ENV,
        )
        assert invalid_inventory.returncode == 2
        inventory_doc = json.loads(invalid_inventory.stdout)
        assert inventory_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
        no_key_inventory = subprocess.run(
            [BIN, *sarif_args, "--inventory", str(root / "inventory.json")],
            text=True, capture_output=True, env=no_key_env,
        )
        assert no_key_inventory.returncode == 2
        no_key_doc = json.loads(no_key_inventory.stdout)
        assert no_key_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False

        deletion_repo = root / "deletion-range-repo"
        deletion_repo.mkdir()
        git(deletion_repo, "init", "-q", "-b", "main")
        git(deletion_repo, "config", "user.name", "Test")
        git(deletion_repo, "config", "user.email", "test@invalid.local")
        deletion_file = deletion_repo / "delete.env"
        deletion_file.write_text(f"GITHUB_TOKEN={TOKEN}\nkeep=yes\n")
        git(deletion_repo, "add", "--", deletion_file.name)
        git(deletion_repo, "commit", "-qm", "base secret")
        deletion_base = git(deletion_repo, "rev-parse", "HEAD")
        deletion_file.write_text("keep=yes\n")
        git(deletion_repo, "add", "--", deletion_file.name)
        git(deletion_repo, "commit", "-qm", "delete old secret")
        deletion_head = git(deletion_repo, "rev-parse", "HEAD")
        scan("git-range", str(deletion_repo), "--base", deletion_base, "--head", deletion_head)
        empty_file = deletion_repo / "empty.txt"
        empty_file.touch()
        git(deletion_repo, "add", "--", empty_file.name)
        git(deletion_repo, "commit", "-qm", "add empty file")
        empty_head = git(deletion_repo, "rev-parse", "HEAD")
        scan("git-range", str(deletion_repo), "--base", deletion_head, "--head", empty_head)
        deletion_file.write_text("")
        git(deletion_repo, "add", "--", deletion_file.name)
        git(deletion_repo, "commit", "-qm", "truncate file")
        truncate_head = git(deletion_repo, "rev-parse", "HEAD")
        scan("git-range", str(deletion_repo), "--base", empty_head, "--head", truncate_head)

        binary = range_repo / "binary.dat"
        binary.write_bytes(b"\x00binary\xffdata")
        git(range_repo, "add", "--", binary.name)
        git(range_repo, "commit", "-qm", "add binary")
        binary.write_bytes(b"\x00binary\xffdata, changed")
        git(range_repo, "add", "--", binary.name)
        git(range_repo, "commit", "-qm", "change unsupported binary")
        binary_head = git(range_repo, "rev-parse", "HEAD")
        incomplete = subprocess.run(
            [BIN, "git-range", str(range_repo), "--base", base, "--head", binary_head],
            text=True, capture_output=True, env=ENV,
        )
        assert incomplete.returncode == 2, (incomplete.returncode, incomplete.stderr)
        assert private_key not in incomplete.stdout + incomplete.stderr
        partial = [json.loads(line) for line in incomplete.stdout.splitlines()]
        assert any(r["location"]["revision"] == key_commit for r in partial)
        partial_sarif = subprocess.run(
            [BIN, "git-range", str(range_repo), "--base", base, "--head", binary_head, "--format", "sarif"],
            text=True, capture_output=True, env=ENV,
        )
        assert partial_sarif.returncode == 2
        partial_doc = json.loads(partial_sarif.stdout)
        assert partial_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
        assert partial_doc["runs"][0]["results"]
        assert private_key not in partial_sarif.stdout

        cap_repo = root / "sarif-cap-repo"
        cap_repo.mkdir()
        git(cap_repo, "init", "-q", "-b", "main")
        git(cap_repo, "config", "user.name", "Test")
        git(cap_repo, "config", "user.email", "test@invalid.local")
        git(cap_repo, "commit", "--allow-empty", "-qm", "base")
        cap_base = git(cap_repo, "rev-parse", "HEAD")
        cap_tokens = ["ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
                      for _ in range(1001)]
        (cap_repo / "tokens.txt").write_text("".join(f"GITHUB_TOKEN={token}\n" for token in cap_tokens))
        git(cap_repo, "add", "--", "tokens.txt")
        git(cap_repo, "commit", "-qm", "many synthetic tokens")
        cap_head = git(cap_repo, "rev-parse", "HEAD")
        cap_sarif = subprocess.run(
            [BIN, "git-range", str(cap_repo), "--base", cap_base, "--head", cap_head, "--format", "sarif"],
            text=True, capture_output=True, env=ENV,
        )
        assert cap_sarif.returncode == 2
        assert all(token not in cap_sarif.stdout for token in cap_tokens)
        assert hashlib.sha256(cap_tokens[0].encode()).hexdigest() not in cap_sarif.stdout
        cap_doc = json.loads(cap_sarif.stdout)
        assert len(cap_doc["runs"][0]["results"]) == 1000
        assert cap_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False

        scan("git-range", str(range_repo), "--base", base, "--head", binary_head, "--max-bytes", "64", code=2)

        shallow_repo = root / "shallow-range-repo"
        clone = subprocess.run(
            ["git", "clone", "--quiet", "--depth=2", range_repo.resolve().as_uri(), str(shallow_repo)],
            text=True, capture_output=True,
        )
        assert clone.returncode == 0, clone.stderr
        git(shallow_repo, "fetch", "-q", "--depth=1", "origin", base)
        assert git(shallow_repo, "rev-parse", "--is-shallow-repository") == "true"
        assert scan("git-range", str(shallow_repo), "--base", base, "--head", binary_head, code=2) == []
        shallow_sarif = subprocess.run(
            [BIN, "git-range", str(shallow_repo), "--base", base, "--head", binary_head, "--format", "sarif"],
            text=True, capture_output=True, env=ENV,
        )
        assert shallow_sarif.returncode == 2
        shallow_doc = json.loads(shallow_sarif.stdout)
        assert shallow_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False

        root_repo = root / "root-range-repo"
        root_repo.mkdir()
        git(root_repo, "init", "-q", "-b", "main")
        git(root_repo, "config", "user.name", "Test")
        git(root_repo, "config", "user.email", "test@invalid.local")
        git(root_repo, "commit", "--allow-empty", "-qm", "base")
        root_base = git(root_repo, "rev-parse", "HEAD")
        git(root_repo, "switch", "-q", "--orphan", "root-only")
        root_key = root_repo / "root-key.pem"
        root_key.write_text(private_key)
        git(root_repo, "add", "--", root_key.name)
        git(root_repo, "commit", "-qm", "root commit with key")
        root_head = git(root_repo, "rev-parse", "HEAD")
        root_findings = scan("git-range", str(root_repo), "--base", root_base, "--head", root_head, code=1)
        assert any(r["location"]["revision"] == root_head and r["location"]["path"] == root_key.name
                   for r in root_findings)

        merge_repo = root / "merge-range-repo"
        merge_repo.mkdir()
        git(merge_repo, "init", "-q", "-b", "main")
        git(merge_repo, "config", "user.name", "Test")
        git(merge_repo, "config", "user.email", "test@invalid.local")
        git(merge_repo, "commit", "--allow-empty", "-qm", "base")
        merge_base = git(merge_repo, "rev-parse", "HEAD")
        git(merge_repo, "switch", "-qc", "side")
        branch_key = merge_repo / "branch-key.pem"
        branch_key.write_text(private_key)
        git(merge_repo, "add", "--", branch_key.name)
        git(merge_repo, "commit", "-qm", "add key on side branch")
        branch_commit = git(merge_repo, "rev-parse", "HEAD")
        git(merge_repo, "switch", "-q", "main")
        safe = merge_repo / "safe.txt"
        safe.write_text("harmless\n")
        git(merge_repo, "add", "--", safe.name)
        git(merge_repo, "commit", "-qm", "main line change")
        git(merge_repo, "merge", "--no-ff", "-qm", "merge side", "side")
        merge_head = git(merge_repo, "rev-parse", "HEAD")
        merge_findings = scan("git-range", str(merge_repo), "--base", merge_base, "--head", merge_head, code=1)
        assert any(r["location"]["revision"] == branch_commit and r["location"]["path"] == branch_key.name
                   for r in merge_findings)
        assert all(r["location"]["revision"] != merge_head for r in merge_findings)

        merge_gap_repo = root / "merge-gap-repo"
        merge_gap_repo.mkdir()
        git(merge_gap_repo, "init", "-q", "-b", "main")
        git(merge_gap_repo, "config", "user.name", "Test")
        git(merge_gap_repo, "config", "user.email", "test@invalid.local")
        conflict_file = merge_gap_repo / "conflict.txt"
        conflict_file.write_text("mode=common\n")
        git(merge_gap_repo, "add", "--", conflict_file.name)
        git(merge_gap_repo, "commit", "-qm", "common base")
        git(merge_gap_repo, "switch", "-qc", "topic")
        conflict_file.write_text("mode=topic\n")
        git(merge_gap_repo, "add", "--", conflict_file.name)
        git(merge_gap_repo, "commit", "-qm", "topic change")
        git(merge_gap_repo, "switch", "-q", "main")
        conflict_file.write_text("mode=main\n")
        inherited = merge_gap_repo / "inherited.env"
        inherited.write_text(f"GITHUB_TOKEN={TOKEN}\n")
        git(merge_gap_repo, "add", "--", conflict_file.name, inherited.name)
        git(merge_gap_repo, "commit", "-qm", "base update")
        merge_gap_base = git(merge_gap_repo, "rev-parse", "HEAD")
        git(merge_gap_repo, "switch", "-q", "topic")
        conflict = subprocess.run(
            ["git", "-C", str(merge_gap_repo), "merge", "--no-ff", "main"],
            text=True, capture_output=True,
        )
        assert conflict.returncode != 0
        conflict_file.write_text("mode=resolved\n" + private_key)
        git(merge_gap_repo, "add", "--", conflict_file.name)
        git(merge_gap_repo, "commit", "-qm", "resolve merge with key")
        merge_gap_head = git(merge_gap_repo, "rev-parse", "HEAD")
        gap = scan("git-range", str(merge_gap_repo), "--base", merge_gap_base,
                   "--head", merge_gap_head, code=1)
        assert gap and all(r["location"]["revision"] == merge_gap_head for r in gap), gap
        assert all(r["location"]["path"] == conflict_file.name and r["line"] >= 2 for r in gap), gap
    commit_metadata()
    octopus_merge()
    binaries_in_range()
    offline_without_verify()
    verify_flag()
    blast_radius_flags()
    placeholder_safelist()
    install_hook()
    print("CLI integration checks passed")


if __name__ == "__main__":
    main()
