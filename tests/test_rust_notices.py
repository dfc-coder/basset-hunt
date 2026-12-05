"""Lockfile changes and unapproved licenses must not silently pass."""
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rust-notices.py"
SPEC = importlib.util.spec_from_file_location("rust_notices", SCRIPT)
notices = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(notices)


class NoticeTests(unittest.TestCase):
    def test_only_locked_and_approved_dependencies_are_listed(self):
        root = {"name": "app", "version": "1.0.0", "id": "root"}
        crate = {"name": "example", "version": "0.2.0", "source": notices.CRATES_IO, "license": "MIT"}
        metadata = {"packages": [root, crate], "resolve": {"root": "root"}}
        lock = {"package": [root, crate.copy()]}
        self.assertIn("example 0.2.0", notices.render(lock, metadata))
        for change, expected in (({"version": "0.3.0"}, "package sets differ"),
                                 ({"license": "Unapproved"}, "unapproved SPDX")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, expected):
                notices.render(lock, {**metadata, "packages": [root, {**crate, **change}]})


if __name__ == "__main__":
    unittest.main()
