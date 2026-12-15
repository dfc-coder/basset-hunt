#!/usr/bin/env python3
"""Load and validate rules/families.toml, the list of credential families the detection catalog covers.

A family is `pending` until its rules land, then `covered` (provider-documented format),
`context-only` (anchored on documented context names), `format-only` (a rule whose format is known
from existing rules, with no provider-published example) or `omitted` with the reason it ships no rule.
"""
import argparse
import re
import sys
import tomllib
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[1] / "rules" / "families.toml"
SCHEMA = 1
GROUPS = ("generic", "cloud", "code-ci-packages", "ai", "payments", "messaging", "data", "observability-saas")
STATUSES = ("pending", "covered", "context-only", "format-only", "omitted")
ID = re.compile(r"[a-z][a-z0-9-]*")


class FamilyError(ValueError):
    pass


def validate(entry):
    if not isinstance(entry, dict):
        raise FamilyError("a family is not a table")
    name = entry["id"] if isinstance(entry.get("id"), str) else "?"
    for field in ("id", "name"):
        if not isinstance(entry.get(field), str) or not entry[field].strip():
            raise FamilyError(f"{name}: {field} is missing or empty")
    if not ID.fullmatch(entry["id"]):
        raise FamilyError(f"{name}: id must be lowercase letters, digits and dashes")
    for field, allowed in (("group", GROUPS), ("status", STATUSES)):
        if entry.get(field) not in allowed:
            raise FamilyError(f"{name}: {field} must be one of {', '.join(allowed)}")
    if "shared_rule" in entry and (entry["status"] != "context-only"
                                   or not isinstance(entry["shared_rule"], str)
                                   or not entry["shared_rule"]):
        raise FamilyError(f"{name}: shared_rule needs a rule ID and context-only status")
    reason = entry.get("reason")
    if entry["status"] == "omitted":
        if not isinstance(reason, str) or not reason.strip():
            raise FamilyError(f"{name}: an omitted family needs a reason")
    elif reason is not None:
        raise FamilyError(f"{name}: reason is only allowed on an omitted family")
    return entry


def load(path=MANIFEST):
    """Return the families in file order, or raise FamilyError naming the family and the field."""
    try:
        document = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise FamilyError(f"{path}: cannot read manifest: {error}") from None
    if document.get("schema") != SCHEMA:
        raise FamilyError(f"{path}: schema must be {SCHEMA}")
    loaded, seen = [], set()
    for entry in document.get("families", []):
        validate(entry)
        if entry["id"] in seen:
            raise FamilyError(f"{entry['id']}: duplicate family id")
        seen.add(entry["id"])
        loaded.append(entry)
    return loaded


def validate_coverage(manifest, rules):
    known = {f["id"] for f in manifest}
    covered, ids = set(), set()
    for rule in rules:
        provider = rule.get("provider")
        if not isinstance(provider, str) or provider not in known:
            raise FamilyError(f"{rule.get('id', '?')}: unknown provider {provider!r}")
        covered.add(provider)
        ids.add(rule.get("id"))
    for family in manifest:
        if family["status"] == "context-only" and "shared_rule" in family:
            if family["shared_rule"] not in ids:
                raise FamilyError(f"{family['id']}: shared rule {family['shared_rule']} not found")
            covered.add(family["id"])
    missing = [f["id"] for f in manifest if f["status"] in {"covered", "context-only", "format-only"}
               and f["id"] not in covered]
    if missing:
        raise FamilyError(f"{', '.join(missing)}: no rule in the Basset catalog")


def catalog_rules(directory):
    if not directory.is_dir():
        raise FamilyError(f"{directory}: no catalog directory")
    skip = {"allowlist.toml", "families.toml", "released-ids.toml"}
    for path in sorted(directory.glob("*.toml")):
        if path.name not in skip:
            try:
                rules = tomllib.loads(path.read_text(encoding="utf-8")).get("rules", [])
            except (OSError, ValueError):
                raise FamilyError(f"{path}: cannot read catalog TOML") from None
            if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
                raise FamilyError(f"{path}: invalid rules array")
            yield from rules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, nargs="?", default=MANIFEST)
    parser.add_argument("--catalog", type=Path, help="also check coverage against this rule directory")
    args = parser.parse_args()
    try:
        loaded = load(args.manifest)
        if args.catalog is not None:
            validate_coverage(loaded, catalog_rules(args.catalog))
    except FamilyError as error:
        sys.exit(str(error))
    counts = {status: sum(f["status"] == status for f in loaded) for status in STATUSES}
    print(f"{len(loaded)} families: " + ", ".join(f"{n} {status}" for status, n in counts.items()))


if __name__ == "__main__":
    main()
