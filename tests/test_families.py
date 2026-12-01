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


if __name__ == "__main__":
    unittest.main()
