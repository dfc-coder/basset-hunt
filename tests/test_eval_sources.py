"""The evaluation source manifest must record where every case comes from, or refuse to load."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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
    source = {"id": "reference-binary", "kind": "binary", "origin": "third-party-repository",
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
            "binary without digest": (binary(sha256=None), "reference-binary", "sha256"),
            "short digest": (binary(sha256="abc"), "reference-binary", "sha256"),
            "binary without url": (binary(url=None), "reference-binary", "url"),
            "manifest local file": (binary(url="file:///example"), "reference-binary", "HTTPS"),
            "manifest credentials": (binary(url="https://name:password@example.invalid"), "reference-binary", "HTTPS"),
            "unsafe source id": (binary(id="../outside"), "source", "id"),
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


class CommittedManifestTests(unittest.TestCase):
    def test_every_noise_repository_has_provenance(self):
        cited = {source.get("noise") for source in load_committed()}
        self.assertEqual(cited, set(eval_sources.noise.REPOSITORIES))

    def test_the_committed_sources_are_external_and_count_for_acceptance(self):
        sources = load_committed()
        self.assertTrue(sources and all(eval_sources.counts_for_acceptance(s) for s in sources))


def load_committed():
    return eval_sources.load(eval_sources.MANIFEST)


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        remote = self.tmp / "remote"
        remote.mkdir()
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(remote)]
        subprocess.run(["git", "init", "-q", str(remote)], check=True)
        (remote / "a.txt").write_text("a")
        subprocess.run([*git, "add", "a.txt"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)
        self.sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True,
                                  check=True).stdout.strip()
        self.url = remote.as_uri()
        self.work = self.tmp / "work"
        self.work.mkdir()

    def source(self, **changes):
        return {**repository(noise=None), "url": self.url, "commit": self.sha, **changes}

    def test_repository_is_checked_out_at_its_pinned_commit(self):
        path = eval_sources.fetch(self.source(), self.work)
        head = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True)
        self.assertEqual(head.stdout.strip(), self.sha)

    def test_missing_pinned_commit_exits_non_zero(self):
        with self.assertRaises(SystemExit) as caught:
            eval_sources.fetch(self.source(commit="c" * 40), self.work)
        self.assertNotEqual(caught.exception.code, 0)

    def test_head_that_differs_from_the_pin_exits_non_zero(self):
        real_git = eval_sources.noise.git

        def git(work, *args):
            return "d" * 40 if args[0] == "rev-parse" else real_git(work, *args)

        with mock.patch.object(eval_sources.noise, "git", git), self.assertRaises(SystemExit) as caught:
            eval_sources.fetch(self.source(), self.work)
        self.assertIn("pinned", str(caught.exception.code))

    def test_binary_with_the_pinned_digest_is_kept(self):
        payload = self.tmp / "tool"
        payload.write_bytes(b"binary")
        source = binary(url=payload.as_uri(), sha256=hashlib.sha256(b"binary").hexdigest())
        self.assertEqual(eval_sources.fetch(source, self.work).read_bytes(), b"binary")

    def test_binary_with_another_digest_exits_and_leaves_nothing(self):
        payload = self.tmp / "tool"
        payload.write_bytes(b"binary")
        with self.assertRaises(SystemExit) as caught:
            eval_sources.fetch(binary(url=payload.as_uri(), sha256="0" * 64), self.work)
        self.assertIn("sha256", str(caught.exception.code))
        self.assertEqual(list(self.work.iterdir()), [])

    def test_only_https_and_file_urls_are_fetched(self):
        with self.assertRaises(SystemExit):
            eval_sources.fetch(binary(url="http://example.invalid/tool"), self.work)

    def test_one_failure_stops_the_whole_fetch(self):
        sources = [self.source(id="good/one"), self.source(id="bad/two", commit="c" * 40)]
        with self.assertRaises(SystemExit):
            eval_sources.fetch_all(sources, self.work)


if __name__ == "__main__":
    unittest.main()
