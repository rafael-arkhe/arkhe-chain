"""Testes positivos e negativos fail-closed para o repro-bundle da Task #200 (RTX 3090)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-ocioso-rtx3090-run-01" / "repro-bundle"
VERIFIER_PATH = BUNDLE_DIR / "verify_bundle.py"

spec = importlib.util.spec_from_file_location("verify_bundle", VERIFIER_PATH)
assert spec and spec.loader
vb = importlib.util.module_from_spec(spec)
sys.modules["verify_bundle"] = vb
spec.loader.exec_module(vb)


def copy_bundle(tmp: str) -> Path:
    dst = Path(tmp) / "repro-bundle"
    shutil.copytree(BUNDLE_DIR, dst)
    return dst


class TestOciosoReproBundle(unittest.TestCase):
    def test_real_bundle_passes_integrity_and_code_ref(self) -> None:
        res = vb.verify_bundle(BUNDLE_DIR, check_repo_files=True)
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(int(res["manifest_files_checked"]), 11)
        self.assertEqual(
            res["payload_sha256"],
            "4dc62a8c0029ddfed1fb5b514c5c85031c3d069e920addb078a080d9e5876825",
        )

    def test_negative_detects_tampered_original_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            mp = dst / "original" / "metrics.json"
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["elapsed_seconds"] = 0.001
            mp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("divergencia SHA-256", str(ctx.exception))

    def test_negative_detects_payload_sha256_mismatch_even_if_manifest_updated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            mp = dst / "original" / "metrics.json"
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["elapsed_seconds"] = 0.001
            mp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            # Re-hash manifest to simulate attacker rewriting MANIFEST.sha256
            lines = ["# MANIFEST"]
            for p in sorted(dst.rglob("*")):
                if p.is_file() and p.name != "MANIFEST.sha256":
                    lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dst).as_posix()}")
            (dst / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("payload_sha256 divergente", str(ctx.exception))

    def test_negative_detects_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            lp = dst / "runs" / "task-200-combined.log"
            lp.write_text(lp.read_text(encoding="utf-8") + "\nleak=oc_fake_secret_999999\n", encoding="utf-8")
            lines = ["# MANIFEST"]
            for p in sorted(dst.rglob("*")):
                if p.is_file() and p.name != "MANIFEST.sha256":
                    lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dst).as_posix()}")
            (dst / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("segredo detectado", str(ctx.exception))

    def test_negative_rejects_missing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            (dst / "MANIFEST.sha256").unlink()
            with self.assertRaises(ValueError):
                vb.verify_bundle(dst, check_repo_files=False)


if __name__ == "__main__":
    unittest.main()
