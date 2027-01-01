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

    def test_rejects_url_bypasses_and_all_zero_pubkey_hex(self):
        for idx, bad_url in enumerate(
            (
                "http://127.0.0.1.evil.example/sign",
                "http://localhost.evil.example/sign",
                "http://127.0.0.1@evil.example/sign",
                "https://user:pass@kms.example/sign",
                "https://",
                "https://kms.example/sign\r\nX-Injected: 1",
            )
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    harness.qualify(
                        self.exe,
                        self.native,
                        self.trust,
                        self.root / f"out-bad-worker-url-{idx}",
                        worker_kms_url=bad_url,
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
                        self.root / f"out-bad-tsa-url-{idx}",
                        worker_kms_url="https://kms.example/sign",
                        worker_key_id="w-1",
                        worker_public_key_hex="11" * 32,
                        log_kms_url="https://kms.example/sign",
                        log_key_id="l-1",
                        log_public_key_hex="22" * 32,
                        tsa_url=bad_url,
                        journal=self.root / "journal.jsonl",
                    )

        with self.assertRaises(ValueError):
            harness.qualify(
                self.exe,
                self.native,
                self.trust,
                self.root / "out-zero-worker-key",
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="0" * 64,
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
                self.root / "out-zero-log-key",
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="11" * 32,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="0" * 64,
                journal=self.root / "journal.jsonl",
            )

    def test_rejects_ssrf_credential_empty_host_and_crlf_urls(self):
        bad_urls = [
            "http://localhost.evil.com/sign",
            "http://127.0.0.1.evil.com/sign",
            "https://",
            "https://user:pass@kms.example/sign",
            "https://kms.example/sign\r\nX-Injected: 1",
        ]
        for field in ("worker_kms_url", "log_kms_url", "tsa_url"):
            for idx, bad_url in enumerate(bad_urls):
                with self.subTest(field=field, bad_url=bad_url):
                    kwargs = {
                        "worker_kms_url": "https://kms.example/sign",
                        "worker_key_id": "w-1",
                        "worker_public_key_hex": "11" * 32,
                        "log_kms_url": "https://kms.example/sign",
                        "log_key_id": "l-1",
                        "log_public_key_hex": "22" * 32,
                        "tsa_url": "https://tsa.example/rfc3161",
                        "journal": self.root / "journal.jsonl",
                    }
                    kwargs[field] = bad_url
                    with self.assertRaises(ValueError):
                        harness.qualify(
                            self.exe,
                            self.native,
                            self.trust,
                            self.root / f"bad-url-{field}-{idx}",
                            **kwargs,
                        )

    def test_rejects_all_zero_ed25519_public_key(self):
        with self.assertRaises(ValueError):
            harness.qualify(
                self.exe,
                self.native,
                self.trust,
                self.root / "zero-worker-key",
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="0" * 64,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="22" * 32,
                journal=self.root / "journal.jsonl",
            )

    def test_qualify_rejects_non_strict_json_in_trust_and_cli_outputs(self):
        bad_trust = self.root / "bad-trust.json"
        bad_trust.write_text(
            '{"worker_public_key": [1], "worker_public_key": [2]}', encoding="utf-8"
        )
        with self.assertRaises(ValueError):
            harness.qualify(
                self.exe,
                self.native,
                bad_trust,
                self.root / "out-dup-trust",
                worker_kms_url="https://kms.example/sign",
                worker_key_id="w-1",
                worker_public_key_hex="11" * 32,
                log_kms_url="https://kms.example/sign",
                log_key_id="l-1",
                log_public_key_hex="22" * 32,
                journal=self.root / "journal.jsonl",
            )

        for idx, bad_stdout in enumerate(
            (
                b'{"trusted_timestamp": "OK", "trusted_timestamp": "DUP"}',
                b'{"score": NaN}',
                b'{"score": 1e309}',
            )
        ):
            with self.subTest(bad_stdout=bad_stdout):

                def fake_run(cmd, _bad_stdout=bad_stdout, **kwargs):
                    bundle_path = Path(cmd[cmd.index("--output") + 1])
                    bundle_path.write_text(
                        json.dumps({"signed_wer": {"worker": {"output_digest": [5] * 32}}}),
                        encoding="utf-8",
                    )
                    return subprocess.CompletedProcess(cmd, 0, _bad_stdout, b"")

                with patch.object(harness.subprocess, "run", side_effect=fake_run):
                    with self.assertRaises(ValueError):
                        harness.qualify(
                            self.exe,
                            self.native,
                            self.trust,
                            self.root / f"out-bad-stdout-{idx}",
                            worker_kms_url="https://kms.example/sign",
                            worker_key_id="w-1",
                            worker_public_key_hex="11" * 32,
                            log_kms_url="https://kms.example/sign",
                            log_key_id="l-1",
                            log_public_key_hex="22" * 32,
                            journal=self.root / "journal.jsonl",
                        )

    def test_rejects_duplicate_keys_and_float_overflow_in_trust_and_stdout(self):
        bad_payloads = [
            ("duplicate_key", '{"worker_public_key": [0], "worker_public_key": [1]}'),
            ("float_overflow", '{"worker_public_key": [1e309]}'),
        ]
        for label, raw_json in bad_payloads:
            with self.subTest(source="trust.json", case=label):
                bad_trust = self.root / f"bad-trust-{label}.json"
                bad_trust.write_text(raw_json, encoding="utf-8")
                with self.assertRaises(ValueError):
                    harness.qualify(
                        self.exe,
                        self.native,
                        bad_trust,
                        self.root / f"out-trust-{label}",
                        worker_kms_url="https://kms.example/sign",
                        worker_key_id="w-1",
                        worker_public_key_hex="11" * 32,
                        log_kms_url="https://kms.example/sign",
                        log_key_id="l-1",
                        log_public_key_hex="22" * 32,
                        journal=self.root / "journal.jsonl",
                    )

            with self.subTest(source="seal_stdout", case=label):

                def fake_seal_run(cmd, _raw=raw_json, **kwargs):
                    return subprocess.CompletedProcess(cmd, 0, _raw.encode("utf-8"), b"")

                with patch.object(harness.subprocess, "run", side_effect=fake_seal_run):
                    with self.assertRaises(ValueError):
                        harness.qualify(
                            self.exe,
                            self.native,
                            self.trust,
                            self.root / f"out-stdout-{label}",
                            worker_kms_url="https://kms.example/sign",
                            worker_key_id="w-1",
                            worker_public_key_hex="11" * 32,
                            log_kms_url="https://kms.example/sign",
                            log_key_id="l-1",
                            log_public_key_hex="22" * 32,
                            journal=self.root / "journal.jsonl",
                        )

    def test_portable_wer_smoke_rejects_non_strict_json_outputs(self):
        import types

        import portable_wer_smoke as smoke

        class _FakePubKey:
            def __init__(self, raw: bytes) -> None:
                self._raw = raw

            def public_bytes(self, *_args, **_kwargs) -> bytes:
                return self._raw

        class _FakePrivKey:
            _counter = 0

            def __init__(self, raw: bytes) -> None:
                self._raw = raw

            @classmethod
            def generate(cls):
                cls._counter += 1
                return cls(bytes([cls._counter]) * 32)

            def public_key(self):
                return _FakePubKey(self._raw)

            def private_bytes(self, *_args, **_kwargs) -> bytes:
                return self._raw

        fake_ed25519 = types.SimpleNamespace(Ed25519PrivateKey=_FakePrivKey)
        fake_ser = types.SimpleNamespace(
            Encoding=types.SimpleNamespace(Raw="Raw"),
            NoEncryption=lambda: None,
            PrivateFormat=types.SimpleNamespace(Raw="Raw"),
            PublicFormat=types.SimpleNamespace(Raw="Raw"),
        )
        fake_modules = {
            "cryptography": types.SimpleNamespace(),
            "cryptography.hazmat": types.SimpleNamespace(),
            "cryptography.hazmat.primitives": types.SimpleNamespace(),
            "cryptography.hazmat.primitives.asymmetric": types.SimpleNamespace(),
            "cryptography.hazmat.primitives.asymmetric.ed25519": fake_ed25519,
            "cryptography.hazmat.primitives.serialization": fake_ser,
        }

        for idx, bad_stdout in enumerate(
            (
                b'{"status": "OK", "status": "DUP"}',
                b'{"metric": NaN}',
                b'{"metric": 1e309}',
            )
        ):
            with self.subTest(bad_stdout=bad_stdout):

                def fake_run(cmd, _bad_stdout=bad_stdout, **kwargs):
                    bundle_path = Path(cmd[cmd.index("--output") + 1])
                    bundle_path.write_text(
                        json.dumps({"signed_wer": {"worker": {"output_digest": [5] * 32}}}),
                        encoding="utf-8",
                    )
                    return subprocess.CompletedProcess(cmd, 0, _bad_stdout, b"")

                with (
                    patch.dict(sys.modules, fake_modules),
                    patch.object(smoke.subprocess, "run", side_effect=fake_run),
                ):
                    with self.assertRaises(ValueError):
                        smoke.run(self.exe, self.native, self.root / f"smoke-out-{idx}")


if __name__ == "__main__":
    unittest.main()
