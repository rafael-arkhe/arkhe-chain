import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import portable_wer_qualify as harness


class PortableWerQualifyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exe = self.root / "pilot_wer_evidence"
        self.exe.write_bytes(b"exe")
        self.native = self.root / "native.json"
        self.native.write_text(json.dumps({"gate": "ALLOW", "phase": "record"}), encoding="utf-8")
        self.trust = self.root / "trust.json"
        self.trust.write_text(
            json.dumps(
                {
                    "worker_public_key": [0] * 32,
                    "worker_keys": [
                        {
                            "key_id": "w-1",
                            "public_key": [1] * 32,
                            "valid_from": 1,
                            "valid_until": 9999999999,
                        }
                    ],
                    "checkpoint": {
                        "log_id": [2] * 32,
                        "public_key": [0] * 32,
                        "tenant_id": "prod",
                        "stream_id": "wer",
                        "minimum_leaf_count": 1,
                        "maximum_leaf_count": 1000,
                        "earliest_issued_at": 1,
                        "latest_issued_at": 9999999999,
                    },
                }
            ),
            encoding="utf-8",
        )

    def test_rejects_insecure_kms_url_or_missing_custody_backend(self):
        with self.assertRaises(ValueError):
            harness.qualify(
                self.exe,
                self.native,
                self.trust,
                self.root / "out1",
                worker_kms_url="http://remote-insecure.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="11" * 32,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="22" * 32,
                journal=self.root / "journal.jsonl",
            )
        with self.assertRaises(ValueError):
            harness.qualify(
                self.exe,
                self.native,
                self.trust,
                self.root / "out2",
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="11" * 32,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="22" * 32,
            )

    def test_qualify_runs_kms_seal_verify_and_negative_checks_without_raw_seeds(self):
        out_dir = self.root / "qual-out"

        def fake_run(cmd, **kwargs):
            sub = cmd[1]
            if sub == "seal":
                self.assertIn("--worker-kms-url", cmd)
                self.assertIn("--database-url", cmd)
                self.assertIn("--tsa-url", cmd)
                self.assertNotIn("--worker-key-file", cmd)
                self.assertNotIn("--log-key-file", cmd)
                bundle_path = Path(cmd[cmd.index("--output") + 1])
                bundle_path.write_text(
                    json.dumps({"signed_wer": {"worker": {"output_digest": [5] * 32}}}),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    json.dumps({"trusted_timestamp": "VERIFIED_EXTERNAL_TIMESTAMP"}).encode(),
                    b"",
                )
            bundle_arg = Path(cmd[cmd.index("--bundle") + 1])
            trust_arg = Path(cmd[cmd.index("--trust") + 1])
            if bundle_arg.name == "tampered-wer.json" or trust_arg.name == "wrong-trust.json":
                return subprocess.CompletedProcess(cmd, 1, b"", b"rejected")
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {
                        "status": "VERIFIED_SIGNED_WER_AND_MMR_INCLUSION",
                        "trusted_timestamp": "VERIFIED_EXTERNAL_TIMESTAMP",
                    }
                ).encode(),
                b"",
            )

        with patch.object(harness.subprocess, "run", side_effect=fake_run):
            result = harness.qualify(
                self.exe,
                self.native,
                self.trust,
                out_dir,
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="11" * 32,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="22" * 32,
                tsa_url="https://tsa.example/rfc3161",
                database_url="postgres://arkhe@127.0.0.1:5432/arkhe",
            )
        self.assertEqual(result["keys"], "EXTERNAL_KMS_HSM_NO_RAW_SEEDS")
        self.assertEqual(result["custody_backend"], "POSTGRES_RLS")
        self.assertTrue(result["trusted_timestamp_verified"])
        self.assertTrue(result["tampered_wer_rejected"])
        self.assertTrue(result["wrong_signer_rejected"])


if __name__ == "__main__":
    unittest.main()
