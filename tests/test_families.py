"""The family manifest must give every family a known group and status, and a reason when omitted."""
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import families  # noqa: E402


def family(**changes):
    entry = {"id": "acme", "name": "Acme", "group": "cloud", "status": "pending"}
    entry.update(changes)
    return {key: value for key, value in entry.items() if value is not None}


def toml(*entries, schema=1):
    lines = [f"schema = {schema}"]
    for entry in entries:
        lines.append("[[families]]")
        lines += [f'{key} = "{value}"' for key, value in entry.items()]
    return "\n".join(lines) + "\n"


def load(*entries, schema=1):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "families.toml"
        path.write_text(toml(*entries, schema=schema), encoding="utf-8")
        return families.load(path)


class ManifestTests(unittest.TestCase):
    def test_valid_families_load_in_order(self):
        loaded = load(family(), family(id="beta", status="covered"))
        self.assertEqual([f["id"] for f in loaded], ["acme", "beta"])

    def test_omitted_with_a_reason_loads(self):
        (loaded,) = load(family(status="omitted", reason="the provider publishes no format"))
        self.assertEqual(loaded["status"], "omitted")

    def test_format_only_family_loads_without_a_reason(self):
        (loaded,) = load(family(status="format-only"))
        self.assertEqual(loaded["status"], "format-only")

    def test_reason_on_a_format_only_family_is_rejected(self):
        with self.assertRaises(families.FamilyError) as caught:
            load(family(status="format-only", reason="because"))
        self.assertIn("reason", str(caught.exception))

    def test_invalid_manifests_name_the_family_and_the_field(self):
        cases = {
            "omitted without reason": (family(status="omitted"), "acme", "reason"),
            "omitted with blank reason": (family(status="omitted", reason=" "), "acme", "reason"),
            "reason on a pending family": (family(reason="because"), "acme", "reason"),
            "unknown status": (family(status="done"), "acme", "status"),
            "unknown group": (family(group="misc"), "acme", "group"),
            "bad id": (family(id="Acme Corp"), "Acme Corp", "id"),
            "missing name": (family(name=None), "acme", "name"),
            "missing id": (family(id=None), "?", "id"),
        }
        for label, (entry, name, field) in cases.items():
            with self.subTest(label), self.assertRaises(families.FamilyError) as caught:
                load(entry)
            self.assertIn(name, str(caught.exception))
            self.assertIn(field, str(caught.exception))

    def test_catalog_coverage_follows_family_status(self):
        pending = [{**f, "status": "pending"} for f in families.load()]
        families.validate_coverage(pending, [])
        for status in ("covered", "context-only", "format-only"):
            listed = load(family(status=status))
            with self.assertRaisesRegex(families.FamilyError, "acme.*no rule"):
                families.validate_coverage(listed, [])
            families.validate_coverage(listed, [{"id": "acme.key", "provider": "acme"}])
        with self.assertRaisesRegex(families.FamilyError, "beta.key.*unknown provider"):
            families.validate_coverage(load(family()), [{"id": "beta.key", "provider": "beta"}])

    def test_duplicate_ids_are_rejected(self):
        with self.assertRaises(families.FamilyError) as caught:
            load(family(), family())
        self.assertIn("duplicate", str(caught.exception))

    def test_unknown_schema_is_rejected(self):
        with self.assertRaises(families.FamilyError) as caught:
            load(family(), schema=2)
        self.assertIn("schema", str(caught.exception))

    def test_unreadable_manifest_is_a_family_error(self):
        with self.assertRaises(families.FamilyError):
            families.load(Path(tempfile.gettempdir()) / "no-such-families.toml")


class CommittedManifestTests(unittest.TestCase):
    GROUP_SIZES = {"generic": 12, "cloud": 14, "code-ci-packages": 16, "ai": 12,
                   "payments": 10, "messaging": 10, "data": 10, "observability-saas": 16}

    def test_the_first_list_has_one_hundred_families_in_eight_groups(self):
        loaded = families.load()
        sizes = {group: sum(f["group"] == group for f in loaded) for group in families.GROUPS}
        self.assertEqual(sizes, self.GROUP_SIZES)
        self.assertEqual(len(loaded), 100)


if __name__ == "__main__":
    unittest.main()
