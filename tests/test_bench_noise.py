"""Exercise the noise corpus runner with local repositories and fabricated tool output."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import noise  # noqa: E402

ZERO_SHA = "0" * 40


def fake_tool(directory, name, script):
    path = Path(directory) / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    return str(path)


def basset_jsonl(*locations):
    return "".join(json.dumps({"location": {"path": p, "revision": r}, "line": n}) + "\n" for p, n, r in locations)


def kingfisher_json(findings, partial=0):
    audit = {"summary": {"scan_partial": partial, "scan_failed": 0, "fetch_failed": 0, "pending": 0}}
    document = {"findings": [{"rule": {"id": "kingfisher.example.1"}, "finding": {"line": n, "path": p, "git_metadata": {"commit": {"id": r}}} if r else {"line": n, "path": p}} for p, n, r in findings], "audit": audit}
    return json.dumps(document) + "\n" + json.dumps({"findings": len(findings)}) + "\n"


def make_remote(root, name, text):
    """Create a local repository with one commit and return (file URL, commit SHA)."""
    path = Path(root) / name
    path.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(path)]
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    (path / "config.env").write_text(text)
    subprocess.run([*git, "add", "config.env"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)
    sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    return path.as_uri(), sha


class LocationTests(unittest.TestCase):
    def test_duplicate_locations_count_once_for_both_tools(self) -> None:
        basset = basset_jsonl(("a.env", 1, "c1"), ("a.env", 1, "c2"), ("b.env", 3, "c1"))
        kingfisher = kingfisher_json([("./a.env", 1, None), ("a.env", 1, "c2"), ("b.env", 3, None)])
        basset_locations = noise.locations("basset", "git", basset, root="/unused")
        kingfisher_locations = noise.locations("kingfisher", "git", kingfisher, root="/unused")
        self.assertEqual(basset_locations, {("a.env", 1), ("b.env", 3)})
        self.assertEqual(kingfisher_locations, basset_locations)

    def test_kingfisher_partial_audit_is_incomplete(self) -> None:
        self.assertTrue(noise.kingfisher_incomplete(kingfisher_json([], partial=1)))
        self.assertFalse(noise.kingfisher_incomplete(kingfisher_json([])))

    def test_kingfisher_missing_audit_counter_is_not_complete(self) -> None:
        raw = kingfisher_json([]).replace('"pending": 0', '"unknown": 0')
        with self.assertRaises(SystemExit):
            noise.kingfisher_incomplete(raw)


class PinnedHeadTests(unittest.TestCase):
    def test_head_different_from_pin_aborts(self) -> None:
        with self.assertRaises(SystemExit):
            noise.check_head("schollz/croc", "a" * 40, "b" * 40)

    def test_head_equal_to_pin_passes(self) -> None:
        noise.check_head("schollz/croc", "a" * 40, "a" * 40)


class CorpusRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="noise-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.url, self.sha = make_remote(self.tmp, "remote", "token=value\n")

    def repositories(self, sha=None, mode="fs"):
        return {"local/remote": {"url": self.url, "commit": sha or self.sha, "mode": mode}}

    def tools(self, basset_script, kingfisher_script):
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        basset = fake_tool(bin_dir, "basset", f"case \"$1\" in --version) echo 'basset 1.0.2'; exit 0;; esac\n{basset_script}")
        kingfisher = fake_tool(bin_dir, "kingfisher", f"case \"$1\" in --version) echo 'kingfisher 2.20.0'; exit 0;; esac\n{kingfisher_script}")
        return basset, kingfisher

    def test_unavailable_pinned_sha_aborts_without_report(self) -> None:
        basset, kingfisher = self.tools("exit 0", "exit 0")
        out = self.tmp / "out"
        with self.assertRaises(SystemExit):
            noise.run_noise(out, basset, kingfisher, self.repositories(sha=ZERO_SHA))
        self.assertFalse(out.exists())

    def test_history_excludes_refs_past_the_pin(self) -> None:
        remote = self.tmp / "remote"
        subprocess.run(["git", "-C", str(remote), "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "--allow-empty", "-qm", "past the pin"], check=True)
        repo = noise.materialize("local/remote", self.repositories(mode="git")["local/remote"], self.tmp)
        self.assertEqual(noise.git(repo, "rev-list", "--all"), self.sha)
        self.assertEqual(noise.git(repo, "rev-parse", "--is-shallow-repository"), "false")

    def test_failed_run_does_not_keep_stale_noise(self) -> None:
        out = self.tmp / "out"
        out.mkdir()
        report = out / "report.json"
        report.write_text(json.dumps({"seed": 1, "noise": {"stale": True}}))
        basset, kingfisher = self.tools("exit 2", "exit 0")
        with self.assertRaises(SystemExit):
            noise.run_noise(out, basset, kingfisher, self.repositories())
        self.assertEqual(json.loads(report.read_text()), {"seed": 1})

    def test_incomplete_basset_scan_is_not_scored(self) -> None:
        basset, kingfisher = self.tools("exit 2", "exit 0")
        out = self.tmp / "out"
        with self.assertRaises(SystemExit):
            noise.run_noise(out, basset, kingfisher, self.repositories())
        self.assertFalse(out.exists())

    def test_kingfisher_exit_zero_with_partial_audit_aborts(self) -> None:
        basset, kingfisher = self.tools(
            "echo '{\"location\":{\"path\":\"config.env\",\"revision\":null},\"line\":1}'; exit 1",
            "echo '" + kingfisher_json([], partial=1) + "'; exit 0")
        out = self.tmp / "out"
        with self.assertRaises(SystemExit):
            noise.run_noise(out, basset, kingfisher, self.repositories())
        self.assertFalse(out.exists())

    def test_publishes_noise_block_for_each_repository(self) -> None:
        basset, kingfisher = self.tools(
            "echo '{\"location\":{\"path\":\"config.env\",\"revision\":null},\"line\":1}'; exit 1",
            "echo '" + kingfisher_json([("./config.env", 1, None), ("config.env", 2, None)]) + "'; exit 0")
        out = self.tmp / "out"
        noise.run_noise(out, basset, kingfisher, self.repositories())
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(sorted(report), ["noise"])
        self.assertEqual(report["noise"]["versions"], {"basset": "1.0.2", "kingfisher": "2.20.0"})
        self.assertEqual(report["noise"]["repositories"], {"local/remote": {"commit": self.sha, "basset": 1, "kingfisher": 2}})


class PublishTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="noise-publish-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_new_directory_gets_only_noise_block(self) -> None:
        out = self.tmp / "new"
        noise.publish(out, {"versions": {}, "repositories": {}})
        self.assertEqual(json.loads((out / "report.json").read_text()), {"noise": {"versions": {}, "repositories": {}}})

    def test_existing_report_keeps_run_fields_and_replaces_stale_noise(self) -> None:
        out = self.tmp / "bench"
        out.mkdir()
        (out / "report.json").write_text(json.dumps({"version": 1, "seed": 1, "noise": {"stale": True}}))
        noise.publish(out, {"versions": {"basset": "1.0.2"}, "repositories": {}})
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["version"], 1)
        self.assertEqual(report["seed"], 1)
        self.assertEqual(report["noise"], {"versions": {"basset": "1.0.2"}, "repositories": {}})


if __name__ == "__main__":
    unittest.main()
