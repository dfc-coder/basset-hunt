#!/usr/bin/env python3
"""Check that Basset's own rules were written, not copied, from the reference catalogs.

Every rule must name in `informed_by` the IDs of the reference rules it read. A rule fails when its
normalized regex, its structure (literal prefix, character classes and repetition bounds) or its
normalized description equals a reference rule, unless the rule carries a `waiver` that names the
documented fact it encodes.

The reference catalogs are third-party text and are not kept in this repository. The check reads
`bench/provenance-fingerprints.json`, which holds only SHA-256 digests of each reference rule. Those
digests catch exact copies of a regex, a structure or a description. They do not catch a paraphrase.
"""
import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FINGERPRINTS = ROOT / "bench" / "provenance-fingerprints.json"
REFERENCES = [
    "kingfisher-rules.toml",
    "gitleaks.toml",
    "secrets-scanner-rules.toml",
    "secrets-scanner.toml",
    "secrets-patterns-db.toml",
]
SKIP = {"allowlist.toml", "families.toml", "released-ids.toml"}


class ProvenanceError(ValueError):
    pass


def normalize(regex):
    text = re.sub(r"\(\?i\)|\(\?-u\)", "", regex)
    text = re.sub(r"\(\?P?<[^>]+>", "(", text)
    text = re.sub(r"\(\?:", "(", text)
    return re.sub(r"\s+", "", text)


def structure(regex):
    prefix = re.match(r"[A-Za-z0-9_\-]*", regex).group(0)
    classes = sorted(set(re.findall(r"\[[^\]]*\]|\\[dwsDWS]", regex)))
    bounds = re.findall(r"\{\d*,?\d*\}", regex)
    return {"prefix": prefix, "classes": classes, "bounds": bounds}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def describe(text):
    return digest(" ".join(text.lower().split()))


def fingerprint(rule):
    return {
        "regex_sha256": digest(normalize(rule["regex"])),
        "structure_sha256": digest(structure(rule["regex"])),
        "description_sha256": describe(rule.get("description", "")),
    }


def reference_fingerprints(directory):
    """Digests of every reference rule in `directory`, keyed by rule ID. No text is kept."""
    rules = {}
    for name in REFERENCES:
        path = directory / name
        if not path.is_file():
            continue
        for rule in tomllib.loads(path.read_text(encoding="utf-8")).get("rules", []):
            if "regex" in rule and rule.get("id"):
                rules.setdefault(rule["id"], fingerprint(rule))
    return rules


def own_rules(directory):
    for path in sorted(directory.glob("*.toml")):
        if path.name in SKIP:
            continue
        for rule in tomllib.loads(path.read_text(encoding="utf-8")).get("rules", []):
            yield path.name, rule


def check(own_directory, references):
    """Return a record for every own rule, or raise ProvenanceError naming the first failure.

    `references` maps reference rule IDs to the digests from `fingerprint`.
    """
    by_field = {}
    for ident, digests in references.items():
        for field in ("regex_sha256", "structure_sha256", "description_sha256"):
            by_field.setdefault((field, digests[field]), ident)
    record = []
    for filename, rule in own_rules(own_directory):
        ident = rule.get("id", "?")
        informed = rule.get("informed_by", [])
        if not isinstance(informed, list) or not informed:
            raise ProvenanceError(f"{ident}: informed_by must name the reference rules read")
        unknown = [name for name in informed if name not in references]
        if unknown:
            raise ProvenanceError(f"{ident}: informed_by names unknown reference rule {unknown[0]!r}")
        waiver = rule.get("waiver")
        own = fingerprint(rule)
        matches = sorted({
            kind for kind, field in (
                ("regex", "regex_sha256"),
                ("structure", "structure_sha256"),
                ("description", "description_sha256"),
            )
            if (field, own[field]) in by_field and own[field] != describe("")
        })
        if matches and not (isinstance(waiver, str) and waiver.strip()):
            raise ProvenanceError(f"{ident}: matches a reference rule by {', '.join(matches)} without a waiver")
        record.append({
            "rule": ident,
            "file": filename,
            "regex_sha256": own["regex_sha256"],
            "structure_sha256": own["structure_sha256"],
            "matches": matches,
            "waiver": waiver if matches else None,
        })
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--fingerprints", type=Path, default=DEFAULT_FINGERPRINTS)
    parser.add_argument(
        "--write-fingerprints", type=Path, metavar="REFERENCE_DIR",
        help="read the reference catalogs in REFERENCE_DIR and write their digests to --fingerprints",
    )
    parser.add_argument("--record", type=Path, help="write the hashes-and-waivers record here")
    args = parser.parse_args()
    try:
        if args.write_fingerprints:
            digests = reference_fingerprints(args.write_fingerprints)
            args.fingerprints.write_text(json.dumps({"rules": digests}, indent=2, sort_keys=True) + "\n")
            print(f"{len(digests)} reference rules fingerprinted")
            return
        references = json.loads(args.fingerprints.read_text(encoding="utf-8"))["rules"]
        record = check(args.rules, references)
    except (OSError, KeyError, ValueError, tomllib.TOMLDecodeError) as error:
        sys.exit(f"provenance: {error}")
    if args.record:
        args.record.write_text(json.dumps({"rules": record}, indent=2, sort_keys=True) + "\n")
    print(f"{len(record)} own rules checked")


if __name__ == "__main__":
    main()
