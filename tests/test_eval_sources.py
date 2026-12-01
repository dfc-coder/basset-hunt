"""The evaluation source manifest must record where every case comes from, or refuse to load."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import eval_sources  # noqa: E402

SHA = "a" * 40
DIGEST = "b" * 64
NOISE = {"owner/repo": {"url": "https://example.invalid/owner/repo.git", "commit": SHA, "mode": "fs"}}


def repository(**changes):
    source = {"id": "owner/repo", "kind": "repository", "origin": "third-party-repository",
              "license": "MIT", "retrieved": "2026-12-01", "noise": "owner/repo"}
    source.update(changes)
    return {key: value for key, value in source.items() if value is not None}


def binary(**changes):
    source = {"id": "basset-v1.0.2", "kind": "binary", "origin": "third-party-repository",
              "license": "MIT", "retrieved": "2026-12-01", "url": "https://example.invalid/basset", "sha256": DIGEST}
    source.update(changes)
    return {key: value for key, value in source.items() if value is not None}


def load(*sources, schema=1):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sources.json"
        path.write_text(json.dumps({"schema": schema, "sources": list(sources)}))
        return eval_sources.load(path, NOISE)


class ManifestTests(unittest.TestCase):
    def test_noise_repository_takes_its_pin_from_the_noise_list(self):
        (source,) = load(repository())
        self.assertEqual((source["url"], source["commit"]), (NOISE["owner/repo"]["url"], SHA))

    def test_binary_is_pinned_by_digest(self):
        (source,) = load(binary())
        self.assertEqual(source["sha256"], DIGEST)

    def test_invalid_manifests_name_the_source_and_the_field(self):
        cases = {
            "license missing": (repository(license=None), "owner/repo", "license"),
            "license empty": (repository(license=" "), "owner/repo", "license"),
            "origin unknown": (repository(origin="hearsay"), "owner/repo", "origin"),
            "kind unknown": (repository(kind="tarball"), "owner/repo", "kind"),
            "date missing": (repository(retrieved=None), "owner/repo", "retrieved"),
            "date invalid": (repository(retrieved="2026-13-40"), "owner/repo", "retrieved"),
            "noise name unknown": (repository(noise="nobody/none"), "owner/repo", "noise"),
            "noise pin duplicated": (repository(commit=SHA), "owner/repo", "commit"),
            "repository without pin": (repository(noise=None), "owner/repo", "commit"),
            "short commit": (repository(noise=None, url="https://example.invalid/r.git", commit="abc123"),
                             "owner/repo", "commit"),
            "binary without digest": (binary(sha256=None), "basset-v1.0.2", "sha256"),
            "short digest": (binary(sha256="abc"), "basset-v1.0.2", "sha256"),
            "binary without url": (binary(url=None), "basset-v1.0.2", "url"),
            "id missing": (repository(id=None), "?", "id"),
        }
        for label, (source, name, field) in cases.items():
            with self.subTest(label), self.assertRaises(eval_sources.ManifestError) as caught:
                load(source)
            self.assertIn(name, str(caught.exception))
            self.assertIn(field, str(caught.exception))

    def test_duplicate_ids_are_rejected(self):
        with self.assertRaises(eval_sources.ManifestError) as caught:
            load(repository(), repository())
        self.assertIn("duplicate", str(caught.exception))

    def test_unknown_schema_is_rejected(self):
        with self.assertRaises(eval_sources.ManifestError) as caught:
            load(repository(), schema=2)
        self.assertIn("schema", str(caught.exception))

    def test_internal_regression_never_counts_toward_acceptance(self):
        (internal,) = load(binary(origin="internal-regression"))
        (external,) = load(repository())
        self.assertFalse(eval_sources.counts_for_acceptance(internal))
        self.assertTrue(eval_sources.counts_for_acceptance(external))


if __name__ == "__main__":
    unittest.main()
