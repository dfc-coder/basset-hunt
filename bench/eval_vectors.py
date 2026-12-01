#!/usr/bin/env python3
"""Load and validate the provider-documented evaluation vectors in bench/eval/vectors/<family>.json.

A vector is an example credential, or a documented configuration snippet, that a provider published, with
the URL of that documentation. The secret is stored as fragments so no committed file holds it in one piece,
and its position follows from construction: it starts where `before` ends.
"""
import datetime
import json
import sys
import urllib.parse
from pathlib import Path

import families as family_manifest

DIRECTORY = Path(__file__).resolve().parent / "eval" / "vectors"
SCHEMA = 1
ORIGINS = ("provider-documented", "internal-regression")


class VectorError(ValueError):
    pass


def text_field(where, vector, field, allow_empty=False):
    value = vector.get(field)
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise VectorError(f"{where}: {field} is missing or not text")
    return value


def validate(file, vector):
    if not isinstance(vector, dict):
        raise VectorError(f"{file}: a vector is not an object")
    where = f"{file}: {vector['id']}" if isinstance(vector.get("id"), str) and vector["id"].strip() else f"{file}: ?"
    text_field(where, vector, "id")
    if vector.get("origin") not in ORIGINS:
        raise VectorError(f"{where}: origin must be one of {', '.join(ORIGINS)}")
    text_field(where, vector, "before", allow_empty=True)
    text_field(where, vector, "after", allow_empty=True)
    fragments = vector.get("secret")
    if not isinstance(fragments, list) or len(fragments) < 2 or not all(
            isinstance(piece, str) and piece for piece in fragments):
        raise VectorError(f"{where}: secret must be a list of at least two non-empty fragments")
    source = text_field(where, vector, "source")
    if vector["origin"] == "provider-documented":
        url = urllib.parse.urlparse(source)
        if url.scheme != "https" or not url.netloc:
            raise VectorError(f"{where}: source must be the https URL of the provider documentation")
    text_field(where, vector, "license")
    try:
        datetime.date.fromisoformat(text_field(where, vector, "retrieved"))
    except ValueError:
        raise VectorError(f"{where}: retrieved is not a YYYY-MM-DD date") from None
    return vector


def load_file(path, known):
    """Validate one vector file against the family list and return its vectors."""
    path = Path(path)
    raw = path.read_text(encoding="utf-8")
    try:
        document = json.loads(raw)
    except ValueError as error:
        raise VectorError(f"{path.name}: cannot read vectors: {error}") from None
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise VectorError(f"{path.name}: schema must be {SCHEMA}")
    family = document.get("family")
    if family != path.stem:
        raise VectorError(f"{path.name}: family {family!r} does not match the file name")
    if family not in known:
        raise VectorError(f"{path.name}: family {family!r} is not in the family manifest")
    if known[family]["status"] == "omitted":
        raise VectorError(f"{path.name}: family {family!r} is omitted and takes no vectors")
    vectors, seen = [], set()
    for vector in document.get("vectors", []):
        validate(path.name, vector)
        if vector["id"] in seen:
            raise VectorError(f"{path.name}: {vector['id']}: duplicate vector id")
        seen.add(vector["id"])
        if "".join(vector["secret"]) in raw:
            raise VectorError(f"{path.name}: {vector['id']}: the secret appears contiguous in the file")
        vectors.append(vector)
    return vectors


def load_all(directory=DIRECTORY, family_list=None):
    """Return {family: [vectors]} for every vector file; the first invalid file raises VectorError."""
    if family_list is None:
        family_list = family_manifest.load()
    known = {family["id"]: family for family in family_list}
    directory = Path(directory)
    files = sorted(directory.glob("*.json")) if directory.is_dir() else []
    return {path.stem: load_file(path, known) for path in files}


def assemble(vector):
    """Return (text, start, end): the scanned text and the secret's byte offsets inside it."""
    secret = "".join(vector["secret"])
    text = vector["before"] + secret + vector["after"]
    start = len(vector["before"].encode("utf-8"))
    return text, start, start + len(secret.encode("utf-8"))


def main():
    try:
        loaded = load_all(Path(sys.argv[1]) if len(sys.argv) > 1 else DIRECTORY)
    except (VectorError, family_manifest.FamilyError) as error:
        sys.exit(str(error))
    print(f"{sum(map(len, loaded.values()))} vectors in {len(loaded)} families")


if __name__ == "__main__":
    main()
