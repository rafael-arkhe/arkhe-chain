import sys
import unittest
from pathlib import Path

FIELD_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FIELD_ROOT))

from shared.field_envelope import FIELD_ENVELOPE_SCHEMA, FieldEnvelopeError, verify_field_envelope


class FieldEnvelopeTests(unittest.TestCase):
    def test_valid_field_envelope_and_negative_controls(self) -> None:
        verdict = verify_field_envelope(
            {
                "schema": FIELD_ENVELOPE_SCHEMA,
                "device_id": "field-unit-01",
                "local_mmr_root_hex": "a" * 64,
                "wer_cbor_hex": "a1626f6b6474727565",
            }
        )
        self.assertTrue(verdict["verified"])
        self.assertFalse(verdict["authority"])
        self.assertEqual(len(verdict["wer_sha256"]), 64)

        with self.assertRaises(FieldEnvelopeError):
            verify_field_envelope({"schema": FIELD_ENVELOPE_SCHEMA, "device_id": ""})


if __name__ == "__main__":
    unittest.main()
