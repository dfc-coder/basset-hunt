"""Vectors are published provider examples: each needs its source, a fragmented secret and an exact position."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import eval_vectors  # noqa: E402

FAMILIES = [
    {"id": "acme", "name": "Acme", "group": "cloud", "status": "covered"},
    {"id": "pend", "name": "Pending", "group": "cloud", "status": "pending"},
    {"id": "gone", "name": "Omitted", "group": "cloud", "status": "omitted", "reason": "no published format"},
]


def vector(**changes):
    entry = {"id": "acme-docs-1", "origin": "provider-documented", "before": "key = ",
             "secret": ["acme_", "0123456789"], "after": "", "source": "https://docs.example.invalid/keys",
             "license": "documentation example", "retrieved": "2026-12-01"}
    entry.update(changes)
    return {key: value for key, value in entry.items() if value is not None}


def write(directory, family, *vectors, name=None, schema=1, raw=None):
    path = Path(directory) / (name or f"{family}.json")
    path.write_text(raw if raw is not None else json.dumps(
        {"schema": schema, "family": family, "vectors": list(vectors)}), encoding="utf-8")
    return path


def load(*vectors, family="acme", **options):
    with tempfile.TemporaryDirectory() as tmp:
        write(tmp, family, *vectors, **options)
        return eval_vectors.load_all(Path(tmp), FAMILIES)


class VectorTests(unittest.TestCase):
    def test_valid_vector_loads_under_its_family(self):
        loaded = load(vector())
        self.assertEqual([v["id"] for v in loaded["acme"]], ["acme-docs-1"])

    def test_assemble_joins_the_fragments_and_locates_the_secret_in_bytes(self):
        text, start, end = eval_vectors.assemble(vector(before="clé = ", after=" # fin"))
        self.assertEqual(text, "clé = acme_0123456789 # fin")
        self.assertEqual(text.encode()[start:end], b"acme_0123456789")
        self.assertEqual(start, len("clé = ".encode()))

    def test_internal_regression_may_cite_an_internal_source(self):
        loaded = load(vector(origin="internal-regression", source="written by this project"))
        self.assertEqual(loaded["acme"][0]["origin"], "internal-regression")

    def test_invalid_vectors_name_the_file_the_vector_and_the_field(self):
        cases = {
            "source missing": (vector(source=None), "source"),
            "source not https": (vector(source="http://docs.example.invalid/keys"), "source"),
            "source not a url": (vector(source="the docs"), "source"),
            "secret in one piece": (vector(secret=["acme_0123456789"]), "secret"),
            "secret as a string": (vector(secret="acme_0123456789"), "secret"),
            "empty fragment": (vector(secret=["acme_", ""]), "secret"),
            "license missing": (vector(license=None), "license"),
            "date invalid": (vector(retrieved="yesterday"), "retrieved"),
            "origin not a vector origin": (vector(origin="manual-label"), "origin"),
            "id missing": (vector(id=None), "id"),
            "before missing": (vector(before=None), "before"),
            "after not text": (vector(after=3), "after"),
        }
        for label, (entry, field) in cases.items():
            with self.subTest(label), self.assertRaises(eval_vectors.VectorError) as caught:
                load(entry)
            self.assertIn("acme.json", str(caught.exception))
            self.assertIn(field, str(caught.exception))

    def test_duplicate_vector_ids_in_a_file_are_rejected(self):
        with self.assertRaises(eval_vectors.VectorError) as caught:
            load(vector(), vector())
        self.assertIn("duplicate", str(caught.exception))

    def test_file_name_must_match_its_family(self):
        with self.assertRaises(eval_vectors.VectorError) as caught:
            load(vector(), name="other.json")
        self.assertIn("family", str(caught.exception))

    def test_unknown_family_is_rejected(self):
        with self.assertRaises(eval_vectors.VectorError) as caught:
            load(vector(), family="nobody")
        self.assertIn("nobody", str(caught.exception))

    def test_omitted_family_has_no_vectors(self):
        with self.assertRaises(eval_vectors.VectorError) as caught:
            load(vector(), family="gone")
        self.assertIn("omitted", str(caught.exception))

    def test_a_secret_written_in_one_piece_anywhere_in_the_file_is_rejected(self):
        raw = json.dumps({"schema": 1, "family": "acme", "vectors": [vector(after=" acme_0123456789")]})
        with self.assertRaises(eval_vectors.VectorError) as caught:
            load(raw=raw)
        self.assertIn("contiguous", str(caught.exception))

    def test_unknown_schema_and_unreadable_files_are_rejected(self):
        with self.assertRaises(eval_vectors.VectorError):
            load(vector(), schema=2)
        with self.assertRaises(eval_vectors.VectorError):
            load(raw="{not json")

    def test_empty_directory_has_no_vectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(eval_vectors.load_all(Path(tmp), FAMILIES), {})


class ReportTests(unittest.TestCase):
    def test_summary_lists_internal_regression_apart_from_scoring_vectors(self):
        loaded = {"acme": [vector(), vector(id="acme-internal", origin="internal-regression", source="internal")]}
        self.assertEqual(eval_vectors.summary(loaded), {"scoring": 1, "internal-regression": 1})

    def test_internal_regression_alone_does_not_satisfy_a_covered_family(self):
        loaded = {"acme": [vector(id="acme-internal", origin="internal-regression", source="internal")]}
        self.assertEqual(eval_vectors.missing_vectors(FAMILIES, loaded), ["acme"])

    def test_covered_and_context_only_families_need_a_documented_vector(self):
        families = FAMILIES + [{"id": "ctx", "name": "Ctx", "group": "cloud", "status": "context-only"}]
        self.assertEqual(eval_vectors.missing_vectors(families, {}), ["acme", "ctx"])
        self.assertEqual(eval_vectors.missing_vectors(families, {"acme": [vector()], "ctx": [vector()]}), [])

    def test_pending_and_omitted_families_need_no_vector(self):
        self.assertEqual(eval_vectors.missing_vectors(FAMILIES[1:], {}), [])

    def test_format_only_family_needs_no_provider_documented_vector(self):
        families = [{"id": "fmt", "name": "Fmt", "group": "cloud", "status": "format-only"}]
        self.assertEqual(eval_vectors.missing_vectors(families, {}), [])

    def test_the_command_fails_and_names_the_family_without_a_vector(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "families.toml"
            manifest.write_text('schema = 1\n[[families]]\nid = "acme"\nname = "Acme"\n'
                                'group = "cloud"\nstatus = "covered"\n')
            code = eval_vectors.main([str(Path(tmp) / "vectors"), "--families", str(manifest)])
        self.assertIn("acme", str(code))


if __name__ == "__main__":
    unittest.main()
