"""Testes unitários para scripts/sync_agi_params.py (verificação fail-closed do bundle formal)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYNC_SCRIPT = ROOT / "scripts" / "sync_agi_params.py"


class SyncAgiParamsTests(unittest.TestCase):
    def test_check_passes_on_repository(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SYNC_SCRIPT), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("ok:", proc.stdout)

    def test_check_fails_closed_on_bundle_hash_mismatch(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))

            vendor_src = ROOT / lock["cache_path"]
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(vendor_src, vendor_dst)

            # Adultera o digest esperado no lockfile
            lock["bundle_sha256"] = "0" * 64
            lock_dst.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

            loaded_lock = sync_agi_params.load_lockfile(lock_dst)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, loaded_lock)

    def test_check_fails_closed_on_tampered_tarball_bytes(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "formal" / "bundle.lock.json", lock_dst)

            lock = sync_agi_params.load_lockfile(lock_dst)
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            vendor_dst.write_bytes(b"corrupted-tarball-payload")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, lock)

    def test_check_verifies_lean_kernel_params_drift(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(sync_agi_params.main(["--generate", "--root", str(tmp_root)]), 0)
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 0)

            lean_params = tmp_root / "formal" / "lean-llm-agi" / "AGIKernelParams.lean"
            lean_params.write_text(
                lean_params.read_text(encoding="utf-8").replace(
                    "def CONTRACTION_FACTOR_NAT : Nat := 900000",
                    "def CONTRACTION_FACTOR_NAT : Nat := 500000",
                ),
                encoding="utf-8",
            )
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 1)


if __name__ == "__main__":
    unittest.main()
