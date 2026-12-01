#!/usr/bin/env python3
"""Load and validate rules/families.toml, the list of credential families the detection catalog covers.

A family is `pending` until its rules land, then `covered` (provider-documented format),
`context-only` (anchored on documented context names), `format-only` (a rule whose format is known
from existing rules, with no provider-published example) or `omitted` with the reason it ships no rule.
"""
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


def main():
    try:
        loaded = load(sys.argv[1] if len(sys.argv) > 1 else MANIFEST)
    except FamilyError as error:
        sys.exit(str(error))
    counts = {status: sum(f["status"] == status for f in loaded) for status in STATUSES}
    print(f"{len(loaded)} families: " + ", ".join(f"{n} {status}" for status, n in counts.items()))


if __name__ == "__main__":
    main()
