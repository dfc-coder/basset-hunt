"""The release guard must refuse a tree that still vendors the third-party engine."""
from pathlib import Path
import subprocess
import tempfile
import unittest

GUARD = Path(__file__).resolve().parents[1] / "scripts" / "require-own-detection.sh"


def run_guard(root):
    return subprocess.run(["sh", str(GUARD), str(root)], text=True, capture_output=True)


class ReleaseGuardTests(unittest.TestCase):
    def test_vendored_engine_blocks_the_release(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "vendor" / "secrets_scanner").mkdir(parents=True)
            result = run_guard(root)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("vendor/secrets_scanner", result.stderr)

    def test_tree_without_the_engine_passes(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "vendor").mkdir()
            result = run_guard(root)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_repository_root_is_the_default(self):
        result = subprocess.run(["sh", str(GUARD)], text=True, capture_output=True, cwd=GUARD.parents[1])
        expected = 1 if (GUARD.parents[1] / "vendor" / "secrets_scanner").exists() else 0
        self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
