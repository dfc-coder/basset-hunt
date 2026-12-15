#!/usr/bin/env python3
"""Load and validate the manifest of independent evaluation sources.

Every source records where it comes from (a repository at a pinned commit, or a binary or document at a
pinned SHA-256), its origin class, its license and the day it was retrieved. A manifest that leaves any of
that out does not load, so nothing is scored from material without provenance.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

import noise

MANIFEST = Path(__file__).resolve().parent / "eval" / "sources.json"
SCHEMA = 1
KINDS = ("repository", "binary", "document")
ORIGINS = ("provider-documented", "third-party-repository", "manual-label", "internal-regression")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*", re.I)
MAX_BYTES = 512 << 20


class ManifestError(ValueError):
    pass


def text(source, name, field):
    value = source.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ManifestError(f"{name}: {field} is missing or empty")
    return value


def pinned(source, name, field, pattern):
    if not pattern.fullmatch(text(source, name, field)):
        raise ManifestError(f"{name}: {field} is not a full lowercase hexadecimal pin")


def validate(source, noise_repositories):
    """Return the source with its pin resolved, or raise ManifestError naming the source and the field."""
    if not isinstance(source, dict):
        raise ManifestError("a source is not an object")
    name = source["id"] if isinstance(source.get("id"), str) and source["id"].strip() else "?"
    if not SOURCE_ID.fullmatch(text(source, name, "id")):
        raise ManifestError("source id: expected path components without traversal")
    for field, allowed in (("kind", KINDS), ("origin", ORIGINS)):
        if text(source, name, field) not in allowed:
            raise ManifestError(f"{name}: {field} must be one of {', '.join(allowed)}")
    text(source, name, "license")
    try:
        datetime.date.fromisoformat(text(source, name, "retrieved"))
    except ValueError:
        raise ManifestError(f"{name}: retrieved is not a YYYY-MM-DD date") from None
    resolved = dict(source)
    if source["kind"] == "repository" and "noise" in source:
        if source["noise"] not in noise_repositories:
            raise ManifestError(f"{name}: noise names no repository of the noise corpus")
        for field in ("url", "commit"):
            if field in source:
                raise ManifestError(f"{name}: {field} is duplicated, the noise corpus already pins it")
        cited = noise_repositories[source["noise"]]
        resolved.update(url=cited["url"], commit=cited["commit"], mode=cited["mode"])
    else:
        pinned(source, name, "commit" if source["kind"] == "repository" else "sha256",
               COMMIT if source["kind"] == "repository" else DIGEST)
        if not is_https(text(source, name, "url")):
            raise ManifestError(f"{name}: manifest URLs must be HTTPS without credentials")
    return resolved


def load(path=MANIFEST, noise_repositories=None):
    """Read and validate the manifest; the noise corpus supplies the pins its sources cite by name."""
    if noise_repositories is None:
        noise_repositories = noise.REPOSITORIES
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ManifestError(f"{path}: cannot read manifest: {error}") from None
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise ManifestError(f"{path}: schema must be {SCHEMA}")
    sources, seen = [], set()
    for source in document.get("sources", []):
        resolved = validate(source, noise_repositories)
        if resolved["id"] in seen:
            raise ManifestError(f"{resolved['id']}: duplicate source id")
        seen.add(resolved["id"])
        sources.append(resolved)
    return sources


def fetch_repository(source, root):
    """Check the repository out at its pinned commit; noise.materialize stops the run on any mismatch."""
    return noise.materialize(source["id"], {"mode": "fs", **source}, root)


def is_https(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        return parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None
    except ValueError:
        return False


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_https(newurl) or urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            raise ManifestError("evaluation source redirect left its HTTPS origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_source(url):
    if is_https(url):
        return urllib.request.build_opener(HttpsRedirect()).open(url, timeout=60)
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme == "file" and not parsed.netloc:
        # Only direct, trusted callers use local fixtures; manifests accept HTTPS only.
        return Path(urllib.request.url2pathname(parsed.path)).open("rb")
    sys.exit("evaluation sources require HTTPS or an explicit local fixture")


def fetch_file(source, root):
    """Download a binary or document and keep it only when its SHA-256 equals the pin."""
    destination = root / source["id"].replace("/", "__")
    partial = None
    digest, size = hashlib.sha256(), 0
    try:
        with open_source(source["url"]) as response, tempfile.NamedTemporaryFile(dir=root, delete=False) as out:
            partial = Path(out.name)
            for chunk in iter(lambda: response.read(1 << 20), b""):
                size += len(chunk)
                if size > MAX_BYTES:
                    sys.exit(f"{source['id']}: larger than {MAX_BYTES} bytes")
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != source["sha256"]:
            sys.exit(f"{source['id']}: sha256 {digest.hexdigest()} is not the pinned {source['sha256']}")
        os.replace(partial, destination)
    finally:
        if partial is not None:
            partial.unlink(missing_ok=True)
    return destination


def fetch(source, root):
    """Fetch one source at its pin and return its path; any failure exits non-zero."""
    return (fetch_repository if source["kind"] == "repository" else fetch_file)(source, root)


def fetch_all(sources, root):
    """Fetch every source; the first failure stops the run, so no partial set is ever reported."""
    return {source["id"]: fetch(source, root) for source in sources}


def counts_for_acceptance(source):
    """Cases this project wrote itself are regression checks and never count toward acceptance."""
    return source["origin"] != "internal-regression"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="?", default=MANIFEST, type=Path)
    parser.add_argument("--fetch", type=Path, metavar="DIR",
                        help="also fetch every source into DIR (created when missing) and verify its pin")
    args = parser.parse_args()
    try:
        sources = load(args.manifest)
    except ManifestError as error:
        sys.exit(str(error))
    if args.fetch:
        args.fetch.mkdir(parents=True, exist_ok=True)
        fetch_all(sources, args.fetch.resolve())
    print(f"{len(sources)} evaluation sources, {sum(map(counts_for_acceptance, sources))} count for acceptance")


if __name__ == "__main__":
    main()
