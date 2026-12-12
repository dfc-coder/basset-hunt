"""Run scripts/install.sh against a local fake release (file:// URL, no network)."""
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install.sh"
TARGETS = {("Linux", "x86_64"): "x86_64-unknown-linux-gnu", ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
           ("Darwin", "x86_64"): "x86_64-apple-darwin", ("Darwin", "arm64"): "aarch64-apple-darwin"}


class InstallScriptTests(unittest.TestCase):
    def test_installs_a_verified_release_and_refuses_a_tampered_one(self) -> None:
        target = TARGETS.get((platform.system(), platform.machine()))
        if target is None:
            self.skipTest("install.sh supports Linux and macOS only")
        name = f"basset-9.9.9-{target}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            release = tmp / "release"
            (release / name).mkdir(parents=True)
            fake = release / name / "basset"
            fake.write_text("#!/bin/sh\necho 'basset 9.9.9'\n")
            fake.chmod(0o755)
            archive = release / f"{name}.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(release / name, arcname=name)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksum = release / f"{archive.name}.sha256"
            env = {**os.environ, "BASSET_RELEASE_BASE": release.as_uri()}

            def install(dest: Path, *extra: str) -> subprocess.CompletedProcess:
                return subprocess.run(["sh", str(SCRIPT), "--version", "v9.9.9", *extra, str(dest)],
                                      capture_output=True, text=True, env=env)

            checksum.write_text(f"{digest}  {archive.name}\n")
            good = tmp / "good"
            done = install(good)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(subprocess.check_output([good / "basset", "--version"], text=True).strip(), "basset 9.9.9")

            checksum.write_text(f"{'0' * 64}  {archive.name}\n")
            bad = tmp / "bad"
            refused = install(bad)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("checksum mismatch", refused.stderr)
            self.assertFalse((bad / "basset").exists())

            invalid = subprocess.run(["sh", str(SCRIPT), "--version", "v1.0.0/../x", str(tmp / "x")],
                                     capture_output=True, text=True, env=env)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("version must look like", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
