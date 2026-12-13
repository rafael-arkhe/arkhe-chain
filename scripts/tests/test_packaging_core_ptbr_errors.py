"""Testes de contrato de mensagens de erro em pt-BR para o SDK e scripts Python em packaging/core/."""

from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CORE_ROOT = ROOT / "packaging" / "core"

FORBIDDEN_PT_PT = ("ficheiro", "registo", "artefacto", "controlo", "utilizador")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ARKHE_SDK = _load_module("arkhe_sdk", CORE_ROOT / "sdk" / "arkhe_sdk.py")
PACKAGE_BUYER_KIT = _load_module(
    "package_buyer_kit", CORE_ROOT / "scripts" / "package_buyer_kit.py"
)
VERIFY_RELEASE = _load_module("verify_release", CORE_ROOT / "scripts" / "verify_release.py")
VERIFY_GATE0 = _load_module("verify_gate0_report", CORE_ROOT / "scripts" / "verify_gate0_report.py")
AUDIT_RECEIPT = _load_module("audit_receipt", CORE_ROOT / "audit_receipt.py")


class PackagingCorePtBrErrorTests(unittest.TestCase):
    def _assert_pt_br(self, msg: str) -> None:
        lower = msg.lower()
        for bad in FORBIDDEN_PT_PT:
            self.assertNotIn(bad, lower, f"termo pt-PT proibido em: {msg!r}")

    def test_arkhe_sdk_read_errors_are_pt_br(self) -> None:
        with self.assertRaises(RuntimeError) as ctx1:
            ARKHE_SDK._read(io.BytesIO(b""))
        self.assertIn("servidor MCP fechou stdout", str(ctx1.exception))
        self._assert_pt_br(str(ctx1.exception))

        with self.assertRaises(RuntimeError) as ctx2:
            ARKHE_SDK._read(io.BytesIO(b"\r\n"))
        self.assertIn("Content-Length", str(ctx2.exception))
        self.assertIn("quadro MCP", str(ctx2.exception))
        self._assert_pt_br(str(ctx2.exception))

    def test_package_buyer_kit_assert_no_secrets_errors_are_pt_br(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_file = root / "key.secret"
            secret_file.write_text("dummy", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx1:
                PACKAGE_BUYER_KIT.assert_no_secrets(root)
            self.assertIn("RECUSADO", str(ctx1.exception))
            self.assertIn("arquivo secreto", str(ctx1.exception))
            self._assert_pt_br(str(ctx1.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_json = root / "leak.json"
            secret_json.write_text(json.dumps({"schema": "arkhe-secret/v1"}), encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx2:
                PACKAGE_BUYER_KIT.assert_no_secrets(root)
            self.assertIn("RECUSADO", str(ctx2.exception))
            self.assertIn("segredo privado", str(ctx2.exception))
            self._assert_pt_br(str(ctx2.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_txt = root / "notes.txt"
            secret_txt.write_text('{"seed_hex": "deadbeef"}', encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx3:
                PACKAGE_BUYER_KIT.assert_no_secrets(root)
            self.assertIn("RECUSADO", str(ctx3.exception))
            self.assertIn("segredo privado", str(ctx3.exception))
            self._assert_pt_br(str(ctx3.exception))

    def test_verify_release_errors_are_pt_br(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp)
            # SHA256SUMS malformado
            (kit / "SHA256SUMS").write_text("linha-invalida-sem-dois-espacos\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx1:
                VERIFY_RELEASE.verify_checksums(kit)
            self.assertIn("Linha malformada em SHA256SUMS", str(ctx1.exception))
            self._assert_pt_br(str(ctx1.exception))

            # Arquivo ausente
            (kit / "SHA256SUMS").write_text("0" * 64 + "  nao-existe.txt\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx2:
                VERIFY_RELEASE.verify_checksums(kit)
            self.assertIn("Arquivo ausente ou fora do diretório", str(ctx2.exception))
            self._assert_pt_br(str(ctx2.exception))

            # Divergência de checksum
            (kit / "a.txt").write_text("abc", encoding="utf-8")
            (kit / "SHA256SUMS").write_text("0" * 64 + "  a.txt\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx3:
                VERIFY_RELEASE.verify_checksums(kit)
            self.assertIn("Divergência de checksum", str(ctx3.exception))
            self._assert_pt_br(str(ctx3.exception))

            # SHA256SUMS vazio
            (kit / "SHA256SUMS").write_text("\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx4:
                VERIFY_RELEASE.verify_checksums(kit)
            self.assertIn("SHA256SUMS está vazio", str(ctx4.exception))
            self._assert_pt_br(str(ctx4.exception))

            # Binário verificador ausente
            with self.assertRaises(RuntimeError) as ctx5:
                VERIFY_RELEASE.run_gate0_checks(kit)
            self.assertIn("Binário verificador ausente", str(ctx5.exception))
            self._assert_pt_br(str(ctx5.exception))

            # Sigstore sem --repo (mockando gh presente)
            artifact = kit / "a.txt"
            bundle = kit / "bundle.json"
            bundle.write_text("{}", encoding="utf-8")
            with mock.patch.object(VERIFY_RELEASE.shutil, "which", return_value="/usr/bin/gh"):
                with self.assertRaises(RuntimeError) as ctx6:
                    VERIFY_RELEASE.verify_sigstore_attestation(artifact, bundle, "")
                self.assertIn("--repo é obrigatório", str(ctx6.exception))
                self._assert_pt_br(str(ctx6.exception))

    def test_verify_gate0_report_parse_and_attestation_errors_are_pt_br(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_sums = root / "RELEASE-SHA256SUMS"
            bad_sums.write_text("not-a-hex  arquivo.zip\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx1:
                VERIFY_GATE0.parse_checksums_file(bad_sums)
            self.assertIn("Digest SHA-256 inválido", str(ctx1.exception))
            self._assert_pt_br(str(ctx1.exception))

            empty_sums = root / "EMPTY-SUMS"
            empty_sums.write_text("\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx2:
                VERIFY_GATE0.parse_checksums_file(empty_sums)
            self.assertIn("Arquivo de checksums está vazio", str(ctx2.exception))
            self._assert_pt_br(str(ctx2.exception))

            bad_att = root / "att.json"
            bad_att.write_text("{invalido", encoding="utf-8")
            errs = VERIFY_GATE0.verify_attestation_bundle(bad_att, "a.zip", "0" * 64)
            self.assertTrue(
                any("Falha ao interpretar JSON de atestação Sigstore" in e for e in errs)
            )
            for e in errs:
                self._assert_pt_br(e)

    def test_audit_receipt_fold_errors_are_pt_br(self) -> None:
        with self.assertRaises(ValueError) as ctx1:
            AUDIT_RECEIPT.fold("stmt", 0, ["X:abc"])
        self.assertIn("passo de prova malformado", str(ctx1.exception))
        self._assert_pt_br(str(ctx1.exception))

        with self.assertRaises(ValueError) as ctx2:
            AUDIT_RECEIPT.fold("stmt", 0, ["L:" + "0" * 64])
        self.assertIn("não corresponde ao índice", str(ctx2.exception))
        self._assert_pt_br(str(ctx2.exception))

    def test_no_pt_pt_terms_in_translated_python_files(self) -> None:
        paths = [
            CORE_ROOT / "sdk" / "arkhe_sdk.py",
            CORE_ROOT / "scripts" / "package_buyer_kit.py",
            CORE_ROOT / "scripts" / "verify_release.py",
            CORE_ROOT / "scripts" / "verify_gate0_report.py",
            CORE_ROOT / "audit_receipt.py",
        ]
        for p in paths:
            text = p.read_text(encoding="utf-8").lower()
            for bad in FORBIDDEN_PT_PT:
                self.assertNotIn(bad, text, f"termo pt-PT proibido {bad!r} encontrado em {p}")


if __name__ == "__main__":
    unittest.main()
