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

    def test_load_manifest_and_merge_locale_reject_non_strict_json_f01(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão NFC, NaN/Infinity e raiz não-objeto."""
        malicious_payloads = (
            ("duplicate_key", '{"schema_version": 1, "schema_version": 2}'),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", '{"schema_version": NaN}'),
            ("infinity_constant", '{"schema_version": Infinity}'),
            ("non_object_root", '["not-an-object"]'),
        )

        for label, raw_json in malicious_payloads:
            with (
                self.subTest(target="load_manifest", case=label),
                tempfile.TemporaryDirectory() as tmp,
            ):
                manifest_path = Path(tmp) / "constitutional_invariants.json"
                manifest_path.write_text(raw_json, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_constitutional_invariants.load_manifest(manifest_path)

            with (
                self.subTest(target="merge_locale_catalog", case=label),
                tempfile.TemporaryDirectory() as tmp,
            ):
                locale_path = Path(tmp) / "pt-BR.json"
                locale_path.write_text(raw_json, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_constitutional_invariants.merge_locale_catalog(
                        locale_path, {"invariant.INV-ARKHE-01.title": "Teste"}
                    )

    def test_strict_json_f01_rejects_duplicate_keys_nfc_collisions_and_nan(self) -> None:
        base_manifest = (ROOT / "formal/constitutional_invariants.json").read_text(encoding="utf-8")
        closing_idx = base_manifest.rfind("}")
        self.assertNotEqual(closing_idx, -1)

        cases = (
            ("duplicate_key", '"schema_version": 1'),
            ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
            ("nan_constant", '"bad_float": NaN'),
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "constitutional_invariants.json"
            locale_path = tmp_dir / "pt-BR.json"

            for case_name, fragment in cases:
                with self.subTest(target="constitutional_invariants.json", case=case_name):
                    mutated = (
                        f"{base_manifest[:closing_idx]}, {fragment}{base_manifest[closing_idx:]}"
                    )
                    manifest_path.write_text(mutated, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        sync_constitutional_invariants.load_manifest(manifest_path)

                with self.subTest(target="locale_catalog", case=case_name):
                    locale_fragment = (
                        '"k": "v1", "k": "v2"' if case_name == "duplicate_key" else fragment
                    )
                    locale_path.write_text("{" + locale_fragment + "}", encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        sync_constitutional_invariants.merge_locale_catalog(locale_path, {})

    def test_canonical_json_bytes_enforces_nfc_and_rejects_non_finite(self) -> None:
        nfc_obj = {"caf\u00e9": "a\u00e7\u00e3o", "z": 1}
        nfd_obj = {"z": 1, "cafe\u0301": "ac\u0327a\u0303o"}
        self.assertEqual(
            sync_constitutional_invariants.canonical_json_bytes(nfc_obj),
            sync_constitutional_invariants.canonical_json_bytes(nfd_obj),
        )
        self.assertEqual(
            sync_constitutional_invariants.canonical_json_sha256(nfc_obj),
            sync_constitutional_invariants.canonical_json_sha256(nfd_obj),
        )
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad_float=bad_float):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_constitutional_invariants.canonical_json_bytes({"x": bad_float})

    def test_quadratic_agi_only_check_detects_locale_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            sparse_chain_root = tmp_dir / "arkhe-chain-sparse"
            (sparse_chain_root / "formal").mkdir(parents=True)
            shutil.copy2(
                ROOT / "formal/constitutional_invariants.json",
                sparse_chain_root / "formal/constitutional_invariants.json",
            )

            q_root = tmp_dir / "quadratic-agi"
            (q_root / "locales").mkdir(parents=True)
            (q_root / "docs").mkdir(parents=True)
            (q_root / "docs/ARCHITECTURE.md").write_text(
                "# Arquitetura\n\n## 4. Invariantes\n\n"
                f"{sync_constitutional_invariants.ARCH_SECTION_START}\n"
                "   - placeholder\n"
                f"{sync_constitutional_invariants.ARCH_SECTION_END_MARKER} Próxima seção\n",
                encoding="utf-8",
            )

            rc_missing_root = sync_constitutional_invariants.main(
                ["--check", "--root", str(sparse_chain_root), "--quadratic-agi-only"]
            )
            self.assertEqual(rc_missing_root, 1)

            rc_gen = sync_constitutional_invariants.main(
                [
                    "--generate",
                    "--root",
                    str(sparse_chain_root),
                    "--quadratic-agi-only",
                    "--quadratic-agi-root",
                    str(q_root),
                ]
            )
            self.assertEqual(rc_gen, 0)

            rc_aligned = sync_constitutional_invariants.main(
                [
                    "--check",
                    "--root",
                    str(sparse_chain_root),
                    "--quadratic-agi-only",
                    "--quadratic-agi-root",
                    str(q_root),
                ]
            )
            self.assertEqual(rc_aligned, 0)

            rc_without_flag = sync_constitutional_invariants.main(
                [
                    "--check",
                    "--root",
                    str(sparse_chain_root),
                    "--quadratic-agi-root",
                    str(q_root),
                ]
            )
            self.assertEqual(rc_without_flag, 1)

            pt_path = q_root / "locales/pt-BR.json"
            drifted_pt = json.loads(pt_path.read_text(encoding="utf-8"))
            drifted_pt["invariant.INV-ARKHE-01.title"] = "Título adulterado fora do manifesto"
            pt_path.write_text(
                json.dumps(drifted_pt, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            rc_drifted = sync_constitutional_invariants.main(
                [
                    "--check",
                    "--root",
                    str(sparse_chain_root),
                    "--quadratic-agi-only",
                    "--quadratic-agi-root",
                    str(q_root),
                ]
            )
            self.assertEqual(rc_drifted, 1)


if __name__ == "__main__":
    unittest.main()
