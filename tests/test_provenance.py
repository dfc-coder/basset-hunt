"""The provenance check must reject copied rules and accept written ones with a documented waiver."""
from pathlib import Path
import sys
import tempfile
import unittest

BENCH = Path(__file__).resolve().parents[1] / "bench"
sys.path.insert(0, str(BENCH))
import provenance  # noqa: E402

REFERENCE = '''
[[rules]]
id = "ref.token"
description = "Reference token for a service"
regex = 'svc_[A-Za-z0-9]{32}'
keywords = ["svc_"]
'''


def own(**fields):
    lines = ["[[rules]]", "id = 'acme.token'", "description = 'Acme account token'",
             "regex = 'acme_[a-z]{8}'", "keywords = ['acme_']"]
    lines += [f"{key} = {value}" for key, value in fields.items()]
    return "\n".join(lines) + "\n"


class ProvenanceTests(unittest.TestCase):
    def check(self, rule_text):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules, refs = root / "rules", root / "refs"
            rules.mkdir()
            refs.mkdir()
            (refs / "kingfisher-rules.toml").write_text(REFERENCE)
            (rules / "acme.toml").write_text(rule_text)
            return provenance.check(rules, provenance.reference_fingerprints(refs))

    def test_written_rule_passes_and_is_recorded_without_reference_text(self):
        record = self.check(own(informed_by='["ref.token"]'))
        self.assertEqual(record[0]["matches"], [])
        self.assertNotIn("svc_", str(record))

    def test_missing_or_unknown_informed_by_is_rejected(self):
        with self.assertRaisesRegex(provenance.ProvenanceError, "acme.token.*informed_by"):
            self.check(own())
        with self.assertRaisesRegex(provenance.ProvenanceError, "unknown reference rule"):
            self.check(own(informed_by='["no.such.rule"]'))

    def test_equal_regex_needs_a_waiver(self):
        equal = own(informed_by='["ref.token"]').replace("acme_[a-z]{8}", "svc_[A-Za-z0-9]{32}")
        with self.assertRaisesRegex(provenance.ProvenanceError, "regex"):
            self.check(equal)
        record = self.check(equal + "waiver = 'documented prefix and length'\n")
        self.assertEqual(record[0]["waiver"], "documented prefix and length")

    def test_structurally_equal_regex_is_rejected(self):
        same_shape = own(informed_by='["ref.token"]').replace("acme_[a-z]{8}", "svc_([A-Za-z0-9]{32})")
        with self.assertRaisesRegex(provenance.ProvenanceError, "structure"):
            self.check(same_shape)

    def test_copied_description_is_rejected(self):
        copied = own(informed_by='["ref.token"]').replace("Acme account token", "Reference token for a service")
        with self.assertRaisesRegex(provenance.ProvenanceError, "description"):
            self.check(copied)

    def test_blank_waiver_does_not_excuse_a_match(self):
        equal = own(informed_by='["ref.token"]').replace("acme_[a-z]{8}", "svc_[A-Za-z0-9]{32}")
        with self.assertRaises(provenance.ProvenanceError):
            self.check(equal + "waiver = '  '\n")


if __name__ == "__main__":
    unittest.main()
