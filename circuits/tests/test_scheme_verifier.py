import sys
import tempfile
import unittest
from pathlib import Path

CIRCUITS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CIRCUITS_ROOT.parent))

from circuits.src.scheme_verifier import CircuitDescriptorError, load_strict_json, verify_circuits_directory


class CircuitSchemeVerifierTests(unittest.TestCase):
    def test_all_canonical_circuit_descriptors_verify(self) -> None:
        digests = verify_circuits_directory(CIRCUITS_ROOT)
        self.assertEqual(len(digests), 5)
        for sha in digests.values():
            self.assertEqual(len(sha), 64)

    def test_rejects_duplicate_json_keys_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "dup.json"
            bad.write_text('{"scheme": "groth16", "scheme": "stark"}', encoding="utf-8")
            with self.assertRaises(CircuitDescriptorError):
                load_strict_json(bad)


if __name__ == "__main__":
    unittest.main()
