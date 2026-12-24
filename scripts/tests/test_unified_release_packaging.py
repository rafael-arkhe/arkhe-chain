"""Testes consumidores e de integração da entrega unificada de software instalável.

Guardrail "Se eu deletar isto, qual teste falha?":
- Se qualquer uma das 7 famílias de interface (cli, desktop_windows, desktop_linux,
  docker_compose, api_http_grpc, mcp_server, sdks) for removida de `config/release-manifest.json`,
  `test_manifest_covers_all_required_interface_families_and_fails_on_removal` falha imediatamente.
- Se a validação SHA-256 for removida, desabilitada ou corrompida,
  `test_manifest_fails_closed_when_sha256_validation_removed_or_corrupted` falha imediatamente.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from release_governance_contract import (  # noqa: E402
    ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH,
    ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY,
    ERR_RELEASE_MANIFEST_SHA256_INVALID,
    ERR_RELEASE_MANIFEST_SHA256_MISMATCH,
    ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED,
    LINUX_PACKAGING_BUILD_REL,
    RELEASE_MANIFEST_REL,
    REQUIRED_RELEASE_INTERFACE_FAMILIES,
    UNIFIED_RELEASE_PACKAGING_SCRIPT_REL,
    validate_release_manifest_contract,
    verify_release_manifest_checksums,
)


def _load_manifest() -> dict:
    manifest_path = ROOT / RELEASE_MANIFEST_REL
    if not manifest_path.is_file():
        raise AssertionError(f"Manifesto único de release ausente: {manifest_path}")
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _import_module(module_name: str, rel_path: str):
    path = ROOT / rel_path
    if not path.is_file():
        raise AssertionError(f"Módulo obrigatório ausente: {path}")
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class UnifiedReleasePackagingConsumerTests(unittest.TestCase):
    def test_manifest_covers_all_required_interface_families_and_fails_on_removal(self) -> None:
        manifest = _load_manifest()
        result = verify_release_manifest_checksums(manifest, root=ROOT, require_smoke_pass=True)
        self.assertTrue(result.ok, msg="\n".join(result.errors))
        self.assertEqual(set(result.checked_families), set(REQUIRED_RELEASE_INTERFACE_FAMILIES))
        self.assertGreaterEqual(result.checked_artifacts, len(REQUIRED_RELEASE_INTERFACE_FAMILIES))

        for family in REQUIRED_RELEASE_INTERFACE_FAMILIES:
            with self.subTest(removed_family=family):
                mutated = copy.deepcopy(manifest)
                mutated["interfaces"] = [
                    iface for iface in mutated["interfaces"] if iface.get("family") != family
                ]
                mutated_result = validate_release_manifest_contract(mutated, root=ROOT)
                self.assertFalse(mutated_result.ok)
                self.assertIn(
                    ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY,
                    mutated_result.error_codes,
                )

    def test_manifest_fails_closed_when_sha256_validation_removed_or_corrupted(self) -> None:
        manifest = _load_manifest()

        # 1. Remoção completa do bloco checksum_verification deve falhar fechado.
        without_checksum_block = copy.deepcopy(manifest)
        del without_checksum_block["checksum_verification"]
        res_removed = validate_release_manifest_contract(without_checksum_block, root=ROOT)
        self.assertFalse(res_removed.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED, res_removed.error_codes)

        # 2. Desabilitação de fail_closed ou enabled deve falhar fechado.
        disabled_fail_closed = copy.deepcopy(manifest)
        disabled_fail_closed["checksum_verification"]["fail_closed"] = False
        res_disabled = validate_release_manifest_contract(disabled_fail_closed, root=ROOT)
        self.assertFalse(res_disabled.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED, res_disabled.error_codes)

        # 3. Digest zerado (placeholder) deve ser rejeitado.
        zero_sha = copy.deepcopy(manifest)
        zero_sha["interfaces"][0]["artifacts"][0]["sha256"] = "0" * 64
        res_zero = validate_release_manifest_contract(zero_sha, root=ROOT)
        self.assertFalse(res_zero.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_INVALID, res_zero.error_codes)

        # 4. Digest divergente do arquivo em disco deve falhar fechado.
        corrupted = copy.deepcopy(manifest)
        original = corrupted["interfaces"][0]["artifacts"][0]["sha256"]
        corrupted["interfaces"][0]["artifacts"][0]["sha256"] = (
            "f" if original[0] != "f" else "e"
        ) + original[1:]
        res_corrupted = verify_release_manifest_checksums(corrupted, root=ROOT)
        self.assertFalse(res_corrupted.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_MISMATCH, res_corrupted.error_codes)
        self.assertIn(ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH, res_corrupted.error_codes)

    def test_linux_deb_and_appimage_build_deterministic_and_verified(self) -> None:
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1 = Path(tmp1) / "dist"
            out2 = Path(tmp2) / "dist"
            res1 = linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out1,
                source_date_epoch=1760000000,
            )
            res2 = linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out2,
                source_date_epoch=1760000000,
            )
            self.assertEqual(res1["artifacts"]["deb"]["sha256"], res2["artifacts"]["deb"]["sha256"])
            self.assertEqual(
                res1["artifacts"]["appimage"]["sha256"],
                res2["artifacts"]["appimage"]["sha256"],
            )
            verify_out = linux_build.verify_linux_packages(out1)
            self.assertEqual(verify_out["status"], "PASS")
            self.assertEqual(verify_out["checked_files"], 2)

            appimage_path = out1 / res1["artifacts"]["appimage"]["filename"]
            proc = subprocess.run(
                [str(appimage_path), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("0.1.0", proc.stdout)

    def test_unified_smoke_suite_executes_all_interfaces(self) -> None:
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        smoke_report = unified.run_all_smoke_tests(root=ROOT)
        self.assertEqual(smoke_report["status"], "PASS", msg=json.dumps(smoke_report, indent=2))
        self.assertEqual(
            set(smoke_report["results"].keys()),
            set(REQUIRED_RELEASE_INTERFACE_FAMILIES),
        )
        for family, entry in smoke_report["results"].items():
            self.assertEqual(entry["status"], "PASS", msg=f"Falha no smoke test de {family}")


if __name__ == "__main__":
    unittest.main()
