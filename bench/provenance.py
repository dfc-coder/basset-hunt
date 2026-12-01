#!/usr/bin/env python3
"""Check that Basset's own rules were written, not copied, from the reference catalogs.

Every rule must name in `informed_by` the IDs of the reference rules it read. A rule fails when its
normalized regex, its structure (literal prefix, character classes and repetition bounds) or its
description equals or nearly equals a reference rule, unless the rule carries a `waiver` that names
the documented fact it encodes. The result holds hashes and waivers only, never reference text.
"""
import argparse
import difflib
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCES = [
    "kingfisher-rules.toml",
    "gitleaks.toml",
    "secrets-scanner-rules.toml",
    "secrets-scanner.toml",
    "secrets-patterns-db.toml",
]
SKIP = {"allowlist.toml", "families.toml", "released-ids.toml"}
DESCRIPTION_SIMILARITY = 0.9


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


def reference_rules(directory):
    rules = {}
    for name in REFERENCES:
        path = directory / name
        if not path.is_file():
            continue
        for rule in tomllib.loads(path.read_text(encoding="utf-8")).get("rules", []):
            if "regex" in rule and rule.get("id"):
                rules.setdefault(rule["id"], {"file": name, **rule})
    return rules


def own_rules(directory):
    for path in sorted(directory.glob("*.toml")):
        if path.name in SKIP:
            continue
        for rule in tomllib.loads(path.read_text(encoding="utf-8")).get("rules", []):
            yield path.name, rule


def check(own_directory, reference_directory):
    """Return a record for every own rule, or raise ProvenanceError naming the first failure."""
    references = reference_rules(reference_directory)
    by_regex = {}
    by_structure = {}
    for ident, rule in references.items():
        by_regex.setdefault(normalize(rule["regex"]), ident)
        by_structure.setdefault(digest(structure(rule["regex"])), ident)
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
        findings = []
        regex = rule.get("regex", "")
        if normalize(regex) in by_regex:
            findings.append(("regex", by_regex[normalize(regex)]))
        if digest(structure(regex)) in by_structure:
            findings.append(("structure", by_structure[digest(structure(regex))]))
        for ref_id, ref in references.items():
            score = difflib.SequenceMatcher(None, rule.get("description", ""), ref.get("description", "")).ratio()
            if rule.get("description") and score >= DESCRIPTION_SIMILARITY:
                findings.append(("description", ref_id))
                break
        if findings and not (isinstance(waiver, str) and waiver.strip()):
            kinds = ", ".join(sorted({kind for kind, _ in findings}))
            raise ProvenanceError(f"{ident}: matches a reference rule by {kinds} without a waiver")
        record.append({
            "rule": ident,
            "file": filename,
            "regex_sha256": digest(normalize(regex)),
            "structure_sha256": digest(structure(regex)),
            "matches": sorted({kind for kind, _ in findings}),
            "waiver": waiver if findings else None,
        })
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--references", type=Path, default=ROOT / "vendor" / "secrets_scanner" / "assets")
    parser.add_argument("--record", type=Path, help="write the hashes-and-waivers record here")
    args = parser.parse_args()
    try:
        record = check(args.rules, args.references)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        sys.exit(f"provenance: {error}")
    if args.record:
        args.record.write_text(json.dumps({"rules": record}, indent=2, sort_keys=True) + "\n")
    print(f"{len(record)} own rules checked")


if __name__ == "__main__":
    main()
