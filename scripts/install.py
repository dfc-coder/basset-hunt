#!/usr/bin/env python3
"""Download a Basset release, verify its SHA-256 and unpack it. Nothing is executed here.

Exit 0 and print the directory holding the binary only when the checksum matches;
any problem exits non-zero before the archive is unpacked.
"""
import argparse
import hashlib
import hmac
import io
import re
import shutil
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

VERSION_PATTERN = re.compile(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?")
TARGETS = {
    ("Linux", "X64"): ("x86_64-unknown-linux-gnu", "tar.gz"),
    ("Linux", "ARM64"): ("aarch64-unknown-linux-gnu", "tar.gz"),
    ("macOS", "X64"): ("x86_64-apple-darwin", "tar.gz"),
    ("macOS", "ARM64"): ("aarch64-apple-darwin", "tar.gz"),
    ("Windows", "X64"): ("x86_64-pc-windows-msvc", "zip"),
}
MAX_BYTES = 128 * 1024 * 1024


class HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """A release asset may redirect to a CDN, but never to a weaker scheme."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise urllib.error.URLError(f"refusing redirect to {newurl.split('://')[0]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HttpsOnlyRedirects)


def fetch(url: str, allow_file: bool) -> bytes:
    allowed = ("https://", "file://") if allow_file else ("https://",)
    if not url.startswith(allowed):
        sys.exit(f"refusing non-HTTPS download: {url.split('://')[0]}")
    try:
        with OPENER.open(url, timeout=60) as response:  # nosemgrep: dynamic-urllib-use-detected  # noqa: S310 (scheme allowlisted above)
            data = response.read(MAX_BYTES + 1)
    except (OSError, ValueError) as error:
        sys.exit(f"could not download {url.rsplit('/', 1)[-1]}: {error}")
    if len(data) > MAX_BYTES:
        sys.exit("download exceeds the size limit")
    return data


def expected_digest(sha_file: bytes, archive_name: str) -> str:
    fields = sha_file.decode("ascii", "replace").split()
    if len(fields) != 2 or fields[1] != archive_name or len(fields[0]) != 64:
        sys.exit("checksum file does not describe this archive")
    return fields[0].lower()


def unpack(data: bytes, ext: str, dest: Path) -> None:
    """Regular files only, and only inside `dest`."""
    root = dest.resolve()
    if ext == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            for member in bundle.infolist():
                target = (root / member.filename).resolve()
                if not target.is_relative_to(root):
                    sys.exit("archive member escapes the destination")
            bundle.extractall(root)
        return
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        for member in bundle.getmembers():
            target = (root / member.name).resolve()
            if not target.is_relative_to(root) or not (member.isfile() or member.isdir()):
                sys.exit("archive member is not a plain file inside the destination")
        bundle.extractall(root, filter="data")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--os", dest="runner_os", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--base-url", help="release download base, for tests")
    parser.add_argument("--allow-file-urls", action="store_true", help="accept file:// bases; tests only")
    args = parser.parse_args()

    if not VERSION_PATTERN.fullmatch(args.version):
        sys.exit("version must be a release tag such as v1.0.0; set the `version` input when the Action is pinned by SHA or branch")
    if (args.runner_os, args.arch) not in TARGETS:
        sys.exit(f"unsupported platform: {args.runner_os} {args.arch}")
    target, ext = TARGETS[(args.runner_os, args.arch)]
    name = f"basset-{args.version.removeprefix('v')}-{target}"
    base = args.base_url or f"https://github.com/{args.repo}/releases/download/{args.version}"
    archive = fetch(f"{base}/{name}.{ext}", args.allow_file_urls)
    wanted = expected_digest(fetch(f"{base}/{name}.{ext}.sha256", args.allow_file_urls), f"{name}.{ext}")
    if not hmac.compare_digest(hashlib.sha256(archive).hexdigest(), wanted):
        sys.exit("SHA-256 mismatch: the download is not the published release")
    if args.dest.exists():
        shutil.rmtree(args.dest)
    args.dest.mkdir(parents=True)
    unpack(archive, ext, args.dest)
    print(args.dest / name)


if __name__ == "__main__":
    main()
