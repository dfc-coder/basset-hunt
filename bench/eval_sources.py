#!/usr/bin/env python3
"""Load and validate the manifest of independent evaluation sources.

Every source records where it comes from (a repository at a pinned commit, or a binary or document at a
pinned SHA-256), its origin class, its license and the day it was retrieved. A manifest that leaves any of
that out does not load, so nothing is scored from material without provenance.
"""
import datetime
import json
import re
import sys
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent / "eval" / "sources.json"
SCHEMA = 1
KINDS = ("repository", "binary", "document")
ORIGINS = ("provider-documented", "third-party-repository", "manual-label", "internal-regression")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")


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
    text(source, name, "id")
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
        resolved.update(url=noise_repositories[source["noise"]]["url"],
                        commit=noise_repositories[source["noise"]]["commit"])
    else:
        pinned(source, name, "commit" if source["kind"] == "repository" else "sha256",
               COMMIT if source["kind"] == "repository" else DIGEST)
        text(source, name, "url")
    return resolved


def load(path=MANIFEST, noise_repositories=None):
    """Read and validate the manifest; the noise corpus supplies the pins its sources cite by name."""
    if noise_repositories is None:
        import noise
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


def counts_for_acceptance(source):
    """Cases this project wrote itself are regression checks and never count toward acceptance."""
    return source["origin"] != "internal-regression"


def main():
    try:
        sources = load(sys.argv[1] if len(sys.argv) > 1 else MANIFEST)
    except ManifestError as error:
        sys.exit(str(error))
    print(f"{len(sources)} evaluation sources, {sum(map(counts_for_acceptance, sources))} count for acceptance")


if __name__ == "__main__":
    main()
