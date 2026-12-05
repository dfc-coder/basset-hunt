"""Tests for scripts/install.py: nothing is unpacked or run unless the checksum matches."""
import hashlib
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

INSTALL = Path(__file__).resolve().parents[1] / "scripts" / "install.py"
NAME = "basset-1.2.3-x86_64-unknown-linux-gnu"


def make_tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for path, data in members.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class Install(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.dest = self.root / "bin"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def publish(self, archive: bytes, digest: str | None = None, label: str | None = None) -> None:
        file = f"{NAME}.tar.gz"
        (self.release / file).write_bytes(archive)
        digest = digest or hashlib.sha256(archive).hexdigest()
        (self.release / f"{file}.sha256").write_text(f"{digest}  {label or file}\n")

    def run_install(self, base: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(INSTALL), "--version", "v1.2.3", "--repo", "o/r", "--dest", str(self.dest),
             "--os", "Linux", "--arch", "X64", "--base-url", base or self.release.as_uri(), "--allow-file-urls"],
            capture_output=True, text=True,
        )

    def test_matching_checksum_unpacks_the_binary(self) -> None:
        self.publish(make_tar({f"{NAME}/basset": b"binary"}))
        run = self.run_install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(Path(run.stdout.strip()), self.dest / NAME)
        self.assertEqual((self.dest / NAME / "basset").read_bytes(), b"binary")

    def test_checksum_mismatch_fails_and_unpacks_nothing(self) -> None:
        self.publish(make_tar({f"{NAME}/basset": b"tampered"}), digest="0" * 64)
        run = self.run_install()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("mismatch", run.stderr)
        self.assertFalse(self.dest.exists(), "a rejected download must not be unpacked")

    def test_checksum_file_for_another_archive_is_rejected(self) -> None:
        self.publish(make_tar({f"{NAME}/basset": b"x"}), label="basset-other.tar.gz")
        run = self.run_install()
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(self.dest.exists())

    def test_members_cannot_escape_the_destination(self) -> None:
        self.publish(make_tar({"../escaped": b"x"}))
        run = self.run_install()
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse((self.root / "escaped").exists())

    def test_a_missing_release_fails_cleanly(self) -> None:
        run = self.run_install()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("could not download", run.stderr)
        self.assertNotIn("Traceback", run.stderr)
        self.assertFalse(self.dest.exists())

    def test_file_urls_are_refused_without_the_test_flag(self) -> None:
        run = subprocess.run(
            [sys.executable, str(INSTALL), "--version", "v1.2.3", "--repo", "o/r", "--dest", str(self.dest),
             "--os", "Linux", "--arch", "X64", "--base-url", self.release.as_uri()],
            capture_output=True, text=True,
        )
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("non-HTTPS", run.stderr)

    def test_redirect_to_plain_http_is_refused(self) -> None:
        import http.server
        import threading

        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/x")
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        # The scheme check only runs for https bases, so drive the handler directly.
        sys.path.insert(0, str(INSTALL.parent))
        import install
        with self.assertRaises(Exception) as caught:
            install.OPENER.open(f"http://127.0.0.1:{server.server_port}/a", timeout=5)
        self.assertIn("refusing redirect", str(caught.exception))

    def test_plain_http_is_refused(self) -> None:
        run = self.run_install(base="http://example.invalid/release")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("non-HTTPS", run.stderr)

    def test_versions_that_are_not_release_tags_are_refused(self) -> None:
        for bad in ("", "main", "v1", "v1.0.0/../../x", "1.0.0", "v1.0.0 --x"):
            run = subprocess.run(
                [sys.executable, str(INSTALL), "--version", bad, "--repo", "o/r", "--dest", str(self.dest),
                 "--os", "Linux", "--arch", "X64", "--base-url", self.release.as_uri(), "--allow-file-urls"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(run.returncode, 0, bad)
            self.assertIn("release tag", run.stderr, bad)
            self.assertFalse(self.dest.exists())

    def test_unsupported_platform_is_refused(self) -> None:
        run = subprocess.run(
            [sys.executable, str(INSTALL), "--version", "v1.2.3", "--repo", "o/r", "--dest", str(self.dest),
             "--os", "Linux", "--arch", "ARM", "--base-url", self.release.as_uri(), "--allow-file-urls"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("unsupported platform", run.stderr)


class AutomationPinsFormat(unittest.TestCase):
    """Automation must not depend on `--format auto`, whose result changes with the terminal."""

    ROOT = Path(__file__).resolve().parents[1]
    FILES = ("action.yml", ".github/workflows/check.yml", "Jenkinsfile")
    SCAN = re.compile(r"\bbasset\s+(?:git-range|git|fs|stdin|staged)\b[^\n]*")

    def test_every_scan_command_names_its_format(self) -> None:
        calls = []
        for name in self.FILES:
            text = (self.ROOT / name).read_text()
            calls += [(name, match.group(0)) for match in self.SCAN.finditer(text)]
        self.assertGreaterEqual(len(calls), 4, calls)
        unpinned = [f"{name}: {call}" for name, call in calls if "--format" not in call]
        self.assertEqual(unpinned, [])


if __name__ == "__main__":
    unittest.main()
