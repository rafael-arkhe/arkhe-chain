"""Testes unitários para o gerador/verificador do manifesto constitucional e guarda de registro."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_architecture_registry  # noqa: E402
import sync_constitutional_invariants  # noqa: E402


class ConstitutionalManifestTests(unittest.TestCase):
    def test_sync_check_passes_on_repository(self) -> None:
        rc = sync_constitutional_invariants.main(["--check", "--root", str(ROOT)])
        self.assertEqual(rc, 0)

    def test_sync_check_detects_rust_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "formal").mkdir(parents=True)
            (tmp_root / "kernel/arkhe-core/src").mkdir(parents=True)
            (tmp_root / "kernel/arkhe-l10n/locales").mkdir(parents=True)

            shutil.copy2(
                ROOT / "formal/constitutional_invariants.json",
                tmp_root / "formal/constitutional_invariants.json",
            )
            shutil.copy2(
                ROOT / "kernel/arkhe-l10n/locales/pt-BR.json",
                tmp_root / "kernel/arkhe-l10n/locales/pt-BR.json",
            )
            shutil.copy2(
                ROOT / "kernel/arkhe-l10n/locales/en-US.json",
                tmp_root / "kernel/arkhe-l10n/locales/en-US.json",
            )
            (tmp_root / "kernel/arkhe-core/src/invariants.rs").write_text(
                "// drifted file\n", encoding="utf-8"
            )

            rc = sync_constitutional_invariants.main(["--check", "--root", str(tmp_root)])
            self.assertEqual(rc, 1)

            rc_gen = sync_constitutional_invariants.main(["--generate", "--root", str(tmp_root)])
            self.assertEqual(rc_gen, 0)

            rc_after = sync_constitutional_invariants.main(["--check", "--root", str(tmp_root)])
            self.assertEqual(rc_after, 0)

    def test_manifest_rejects_fewer_than_18_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "constitutional_invariants.json"
            data = json.loads(
                (ROOT / "formal/constitutional_invariants.json").read_text(encoding="utf-8")
            )
            data["invariants"] = data["invariants"][:17]
            manifest_path.write_text(json.dumps(data), encoding="utf-8")

            with self.assertRaises(ValueError):
                sync_constitutional_invariants.load_manifest(manifest_path)

    def test_architecture_registry_validates_constitutional_manifest(self) -> None:
        errors = check_architecture_registry.validate_repository(
            ROOT, "rafael-arkhe/arkhe-chain", ROOT / "architecture-registry.toml"
        )
        self.assertEqual(errors, [])

    def test_architecture_registry_detects_manifest_hash_drift(self) -> None:
        registry = check_architecture_registry.load_registry(ROOT / "architecture-registry.toml")
        registry["constitutional_manifest"]["sha256"] = "0" * 64
        errors = check_architecture_registry.validate_constitutional_manifest(
            ROOT, "rafael-arkhe/arkhe-chain", registry
        )
        self.assertTrue(any("Divergência de hash SHA-256" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
