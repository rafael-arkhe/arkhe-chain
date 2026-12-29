"""Unit tests for Windows signed release pipeline, auto-update manifest, and signing driver."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from unittest import mock

WINDOWS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = WINDOWS_DIR.parents[1]
sys.path.insert(0, str(WINDOWS_DIR))

import build as win_build  # noqa: E402
import sign  # noqa: E402


def _load_verify_artifacts_module():
    module_path = WINDOWS_DIR / "verify-artifacts.py"
    spec = importlib.util.spec_from_file_location("windows_verify_artifacts", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_minimal_pe(subsystem: int) -> bytes:
    """Build a minimal valid PE buffer with MZ header, PE signature, and subsystem field."""
    pe_offset = 0x80
    buf = bytearray(pe_offset + 96)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<H", buf, pe_offset + 92, subsystem)
    return bytes(buf)


class WindowsSigningTests(unittest.TestCase):
    def test_discovers_all_four_required_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "bin").mkdir(parents=True)
            for rel in sign.REQUIRED_DISTRIBUTION_BINARIES:
                (dist / rel).write_bytes(b"MZ-stub-" + rel.encode())
            found = sign.discover_distribution_binaries(dist)
            self.assertEqual(len(found), 4)
            self.assertEqual(
                [p.relative_to(dist).as_posix() for p in found],
                list(sign.REQUIRED_DISTRIBUTION_BINARIES),
            )

    def test_missing_binary_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "Arkhe.exe").write_bytes(b"MZ")
            with self.assertRaises(FileNotFoundError):
                sign.discover_distribution_binaries(dist)

    def test_azure_trusted_signing_command_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Arkhe.exe"
            target.write_bytes(b"MZ")
            env = {
                "SIGNTOOL_PATH": "C:\\Tools\\signtool.exe",
                "AZURE_SIGNING_DLIB_PATH": "C:\\Tools\\Azure.CodeSigning.Dlib.dll",
                "AZURE_TRUSTED_SIGNING_ENDPOINT": "https://eus.codesigning.azure.net/",
                "AZURE_TRUSTED_SIGNING_ACCOUNT": "arkhe-signing",
                "AZURE_TRUSTED_SIGNING_PROFILE": "arkhe-public-trust",
            }
            results = sign.sign_artifacts("azure-trusted-signing", [target], dry_run=True, env=env)
            self.assertEqual(len(results), 1)
            cmd = results[0]["command"]
            self.assertEqual(cmd[0], "C:\\Tools\\signtool.exe")
            self.assertIn("/dlib", cmd)
            self.assertIn("C:\\Tools\\Azure.CodeSigning.Dlib.dll", cmd)
            self.assertIn("SHA256", cmd)

    def test_digicert_keylocker_command_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Arkhe.exe"
            target.write_bytes(b"MZ")
            env = {
                "SMCTL_PATH": "C:\\Tools\\smctl.exe",
                "SM_HOST": "https://clientauth.one.digicert.com",
                "SM_API_KEY": "vault-token-placeholder",
                "SM_KEYPAIR_ALIAS": "arkhe-ev-prod",
            }
            results = sign.sign_artifacts("digicert-keylocker", [target], dry_run=True, env=env)
            cmd = results[0]["command"]
            self.assertEqual(
                cmd[:4], ["C:\\Tools\\smctl.exe", "sign", "--keypair-alias", "arkhe-ev-prod"]
            )

    def test_missing_azure_credentials_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Arkhe.exe"
            target.write_bytes(b"MZ")
            with self.assertRaises(RuntimeError):
                sign.sign_artifacts("azure-trusted-signing", [target], dry_run=True, env={})


class WindowsReleaseManifestTests(unittest.TestCase):
    def test_build_update_manifest_records_sha256_and_preservation_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_file = root / "Arkhe-0.2.0-windows-x64.zip"
            msi_file = root / "Arkhe-0.2.0-windows-x64.msi"
            zip_file.write_bytes(b"zip-payload")
            msi_file.write_bytes(b"msi-payload")
            manifest = win_build.build_update_manifest(
                version="0.2.0",
                channel="stable",
                feed_url="https://releases.arkhe.example/windows",
                artifacts={"zip": zip_file, "msi": msi_file},
                signing_provider="azure-trusted-signing",
                publisher_subject="CN=Arkhe Technologies",
                publisher_thumbprint="ABCDEF0123456789",
            )
            self.assertEqual(manifest["schema"], 1)
            self.assertEqual(manifest["version"], "0.2.0")
            self.assertEqual(manifest["channel"], "stable")
            self.assertEqual(manifest["signing"]["provider"], "azure-trusted-signing")
            self.assertTrue(manifest["signing"]["requireAuthenticode"])
            self.assertEqual(manifest["preserveUserDataDir"], "%LOCALAPPDATA%\\Arkhe\\Intra")
            self.assertEqual(
                manifest["artifacts"]["zip"]["sha256"],
                hashlib.sha256(b"zip-payload").hexdigest(),
            )
            self.assertEqual(
                manifest["artifacts"]["msi"]["sha256"],
                hashlib.sha256(b"msi-payload").hexdigest(),
            )

    def test_windows_release_workflow_never_runs_on_pull_request(self) -> None:
        release_text = (REPO_ROOT / ".github/workflows/windows-release.yml").read_text(
            encoding="utf-8"
        )
        reusable_text = (
            REPO_ROOT / ".github/workflows/reusable-windows-build-and-sign.yml"
        ).read_text(encoding="utf-8")
        # Ensure pull_request is not a trigger under `on:` in either workflow
        for text in (release_text, reusable_text):
            on_section = text.split("jobs:")[0]
            self.assertNotIn("pull_request:", on_section)
            self.assertNotIn("pull_request_target:", on_section)
        self.assertIn("uses: ./.github/workflows/reusable-windows-build-and-sign.yml", release_text)
        self.assertIn(
            "if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')) || inputs.publish_release == true",
            release_text,
        )
        self.assertIn("environment: windows-release", reusable_text)
        self.assertIn("runs-on: windows-latest", reusable_text)
        self.assertIn("attestations: write", reusable_text)
        self.assertIn("^(arkhe-verify-|intra-)?v", reusable_text)
        self.assertIn("--require-signing", reusable_text)
        for binary in (
            "Arkhe.exe",
            "arkhe-cli.exe",
            "bin/arkhe-ollama.exe",
            "bin/arkhe-verify.exe",
        ):
            self.assertIn(binary, reusable_text)

    def test_to_msi_version_strips_prerelease_and_enforces_bounds(self) -> None:
        self.assertEqual(win_build.to_msi_version("0.1.0"), "0.1.0")
        self.assertEqual(win_build.to_msi_version("0.2.0-rc.1"), "0.2.0")
        self.assertEqual(win_build.to_msi_version("1.4.0-beta.2"), "1.4.0")
        self.assertEqual(win_build.to_msi_version("255.255.65535-alpha.1"), "255.255.65535")

        for invalid in (
            "256.0.0",
            "0.256.0",
            "0.0.65536",
            "256.0.0-rc.1",
            "v0.1.0",
            "0.1",
            "invalid",
        ):
            with self.subTest(version=invalid):
                with self.assertRaises(ValueError):
                    win_build.to_msi_version(invalid)

    def test_installer_uses_numeric_msi_version_and_allows_same_version_upgrades(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist" / "Arkhe-0.2.0-rc.1-windows-x64"
            dist.mkdir(parents=True)
            (dist / "Arkhe.exe").write_bytes(b"MZ")

            with (
                mock.patch.object(win_build, "ROOT", root),
                mock.patch.object(win_build, "DIST", dist),
                mock.patch.object(win_build, "VERSION", "0.2.0-rc.1"),
                mock.patch.object(win_build, "run") as mock_run,
            ):
                win_build.installer("wix.exe")

            wxs_path = root / "ops/local/packaging/Arkhe.wxs"
            self.assertTrue(wxs_path.is_file())
            ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
            tree = ET.parse(wxs_path)
            package = tree.getroot().find("w:Package", ns)
            self.assertIsNotNone(package)
            assert package is not None
            self.assertEqual(package.attrib["Version"], "0.2.0")
            major_upgrade = package.find("w:MajorUpgrade", ns)
            self.assertIsNotNone(major_upgrade)
            assert major_upgrade is not None
            self.assertEqual(major_upgrade.attrib.get("AllowSameVersionUpgrades"), "yes")

            mock_run.assert_called_once_with(
                "wix.exe",
                "build",
                wxs_path,
                "-arch",
                "x64",
                "-pdbtype",
                "none",
                "-o",
                root / "dist" / "Arkhe-0.2.0-rc.1-windows-x64.msi",
            )

    def test_windows_release_workflow_verification_paths_and_fail_closed_installers(self) -> None:
        workflow_text = (
            REPO_ROOT / ".github/workflows/reusable-windows-build-and-sign.yml"
        ).read_text(encoding="utf-8")
        self.assertIn('$extracted = "$env:RUNNER_TEMP/verify-extract/$distName"', workflow_text)
        self.assertNotIn("$distName/$distName", workflow_text)
        self.assertIn(
            "dist/velopack/ArkheIntra-$env:ARKHE_RELEASE_CHANNEL-Setup.exe", workflow_text
        )
        self.assertNotIn("dist/velopack/Arkhe-$env:ARKHE_RELEASE_CHANNEL-Setup.exe", workflow_text)
        self.assertIn("if (-not (Test-Path $installer))", workflow_text)

    def test_release_train_gate_calls_reusable_windows_build_and_sign_without_contents_write(
        self,
    ) -> None:
        gate_text = (REPO_ROOT / ".github/workflows/release-train-gate.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("uses: ./.github/workflows/reusable-windows-build-and-sign.yml", gate_text)
        self.assertNotIn("uses: ./.github/workflows/windows-release.yml", gate_text)
        self.assertNotIn("contents: write", gate_text)
        self.assertIn("attestations: write", gate_text)
        self.assertIn("id-token: write", gate_text)

    def test_windows_msi_workflow_has_no_tag_triggers_or_legacy_pfx_signing(self) -> None:
        workflow_text = (REPO_ROOT / ".github/workflows/windows-msi.yml").read_text(
            encoding="utf-8"
        )
        on_section = workflow_text.split("jobs:")[0]
        self.assertIn("branches: [main]", on_section)
        self.assertIn("pull_request:", on_section)
        self.assertIn("workflow_dispatch:", on_section)
        self.assertNotIn("tags:", on_section)
        self.assertNotIn("v*", on_section)
        self.assertNotIn("WINDOWS_CERT_PFX_BASE64", workflow_text)
        self.assertNotIn("WINDOWS_CERT_PASSWORD", workflow_text)
        self.assertNotIn("arkhe-codesign.pfx", workflow_text)
        self.assertIn(
            "name: arkhe-windows-msi-unsigned-preview-${{ github.run_attempt }}",
            workflow_text,
        )
        self.assertIn("dist/UNSIGNED-PREVIEW.txt", workflow_text)
        self.assertNotIn("attestations: write", workflow_text)
        self.assertNotIn("id-token: write", workflow_text)


class UnifiedReleaseManifestTests(unittest.TestCase):
    def test_unified_release_manifest_covers_all_six_interface_families_and_sha256(self) -> None:
        packaging_dir = REPO_ROOT / "packaging"
        if str(packaging_dir) not in sys.path:
            sys.path.insert(0, str(packaging_dir))

        import release_manifest_contract as contract
        import unified_release

        self.assertEqual(len(contract.INTERFACE_FAMILIES), 6)
        self.assertFalse(
            (REPO_ROOT / "packaging" / "windows" / "verify-msi-image.py").exists(),
            "Script redundante verify-msi-image.py deve permanecer removido",
        )

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "release"
            result = unified_release.build_and_smoke_unified_release(
                out_dir=out_dir,
                version="0.2.0",
                repo_root=REPO_ROOT,
            )
            manifest = result["manifest"]
            manifest_path = Path(result["manifest_path"])
            sums_path = Path(result["sums_path"])

            self.assertEqual(manifest["schema"], contract.UNIFIED_RELEASE_MANIFEST_SCHEMA)
            self.assertEqual(manifest["schema_version"], 1)
            self.assertTrue(manifest_path.is_file())
            self.assertTrue(sums_path.is_file())

            families_present = {item["family"] for item in manifest["artifacts"]}
            self.assertEqual(families_present, set(contract.INTERFACE_FAMILIES))
            for family in contract.INTERFACE_FAMILIES:
                self.assertEqual(manifest["smoke_tests"][family]["status"], "pass")

            # Verifica receitas Linux DEB e AppImage com SHA-256 reais
            deb_entries = [item for item in manifest["artifacts"] if item["kind"] == "linux-deb"]
            appimage_entries = [
                item for item in manifest["artifacts"] if item["kind"] == "linux-appimage"
            ]
            self.assertEqual(len(deb_entries), 1)
            self.assertEqual(len(appimage_entries), 1)
            for item in manifest["artifacts"]:
                disk_path = out_dir / item["path"]
                self.assertEqual(contract.sha256_file(disk_path), item["sha256"])

            # Falha fechada quando falta uma família de interface
            incomplete = {
                **manifest,
                "artifacts": [item for item in manifest["artifacts"] if item["family"] != "cli"],
            }
            with self.assertRaisesRegex(ValueError, "Famílias de interface obrigatórias ausentes"):
                contract.verify_unified_manifest(incomplete, out_dir)

            # Falha fechada quando smoke test de uma família falha
            failed_smoke = {
                **manifest,
                "smoke_tests": {
                    **manifest["smoke_tests"],
                    "mcp-sdks": {"family": "mcp-sdks", "status": "fail", "command": "smoke"},
                },
            }
            with self.assertRaisesRegex(ValueError, "Smoke test obrigatório ausente ou reprovado"):
                contract.verify_unified_manifest(failed_smoke, out_dir)

            # Falha fechada quando um artefato é adulterado após geração do manifesto
            deb_file = out_dir / deb_entries[0]["path"]
            deb_file.write_bytes(b"corrupted-deb-bytes")
            with self.assertRaisesRegex(ValueError, "Tamanho divergente|SHA-256 divergente"):
                contract.verify_unified_manifest(manifest, out_dir, sums_path=sums_path)

    def test_load_unified_manifest_rejects_f01_strict_json_violations(self) -> None:
        packaging_dir = REPO_ROOT / "packaging"
        if str(packaging_dir) not in sys.path:
            sys.path.insert(0, str(packaging_dir))

        import release_manifest_contract as contract

        cases = [
            ("duplicate_top_level_key", '{"schema": "a", "schema": "b"}', "Chave JSON duplicada"),
            (
                "duplicate_nested_key",
                '{"outer": {"k": 1, "k": 2}}',
                "Chave JSON duplicada",
            ),
            (
                "duplicate_nfc_key",
                '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
                "Chave JSON duplicada",
            ),
            ("nan_constant", '{"schema_version": NaN}', "Constante JSON não finita"),
            ("infinity_constant", '{"schema_version": Infinity}', "Constante JSON não finita"),
            (
                "neg_infinity_constant",
                '{"schema_version": -Infinity}',
                "Constante JSON não finita",
            ),
            ("float_overflow", '{"metric": 1e309}', "Literal numérico JSON não finito"),
            ("non_object_list", '["not", "an", "object"]', "deve conter um objeto JSON"),
            ("lone_surrogate", '{"bad": "\\ud800"}', "surrogate UTF-16 isolado"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for label, payload, expected_pattern in cases:
                with self.subTest(case=label):
                    manifest_path = Path(tmp) / f"{label}.json"
                    manifest_path.write_text(payload, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, expected_pattern):
                        contract.load_unified_manifest(manifest_path)

    def test_verify_unified_manifest_rejects_bool_as_int_and_duplicate_sha256sums(self) -> None:
        packaging_dir = REPO_ROOT / "packaging"
        if str(packaging_dir) not in sys.path:
            sys.path.insert(0, str(packaging_dir))

        import release_manifest_contract as contract

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one_byte_file = root / "cli" / "tiny.bin"
            one_byte_file.parent.mkdir(parents=True, exist_ok=True)
            one_byte_file.write_bytes(b"x")
            one_byte_sha = contract.sha256_file(one_byte_file)

            base_manifest = {
                "schema": contract.UNIFIED_RELEASE_MANIFEST_SCHEMA,
                "schema_version": 1,
                "release_id": "test-rel",
                "version": "0.1.0",
                "repository": "rafael-arkhe/arkhe-chain",
                "interface_families": ["cli"],
                "artifacts": [
                    {
                        "family": "cli",
                        "name": "tiny.bin",
                        "path": "cli/tiny.bin",
                        "platform": "linux",
                        "kind": "cli-binary",
                        "bytes": 1,
                        "sha256": one_byte_sha,
                    }
                ],
                "smoke_tests": {
                    "cli": {"family": "cli", "status": "pass", "command": "tiny --version"},
                },
            }

            # Baseline válido passa
            ok = contract.verify_unified_manifest(base_manifest, root, require_families=("cli",))
            self.assertEqual(ok["status"], "PASS")

            # bool -> int rejeitado em schema_version (True == 1 em Python)
            bool_schema_version = {**base_manifest, "schema_version": True}
            with self.assertRaisesRegex(ValueError, "Versão de schema inválida"):
                contract.verify_unified_manifest(
                    bool_schema_version, root, require_families=("cli",)
                )

            # bool -> int rejeitado em bytes (True == 1 para arquivo de 1 byte)
            for bool_val in (True, False):
                with self.subTest(bytes_val=bool_val):
                    bool_bytes_manifest = {
                        **base_manifest,
                        "artifacts": [{**base_manifest["artifacts"][0], "bytes": bool_val}],
                    }
                    with self.assertRaisesRegex(ValueError, "Tamanho inválido"):
                        contract.verify_unified_manifest(
                            bool_bytes_manifest, root, require_families=("cli",)
                        )

            # SHA256SUMS duplicado (caminho exato e caminho equivalente ./...)
            dup_exact = root / "SHA256SUMS.dup_exact"
            dup_exact.write_text(
                f"{one_byte_sha}  cli/tiny.bin\n{one_byte_sha}  cli/tiny.bin\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Entrada duplicada em SHA256SUMS"):
                contract.verify_sha256sums(dup_exact, root)

            dup_normalized = root / "SHA256SUMS.dup_norm"
            dup_normalized.write_text(
                f"{one_byte_sha}  cli/tiny.bin\n{one_byte_sha}  ./cli/tiny.bin\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Entrada duplicada em SHA256SUMS"):
                contract.verify_sha256sums(dup_normalized, root)

    def test_unified_release_rejects_non_strict_ports_json(self) -> None:
        packaging_dir = REPO_ROOT / "packaging"
        if str(packaging_dir) not in sys.path:
            sys.path.insert(0, str(packaging_dir))

        import unified_release

        for label, bad_ports_json, expected_pattern in (
            ("duplicate_keys", '{"version": 1, "version": 2}', "Chave JSON duplicada"),
            ("nan_constant", '{"version": NaN}', "Constante JSON não finita"),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    fake_repo = Path(tmp) / "repo"
                    for rel in (
                        "packaging/windows/build.py",
                        "packaging/core/deploy/Dockerfile",
                        "packaging/core/deploy/compose.yaml",
                        "packaging/core/sdk/arkhe_sdk.py",
                        "packaging/core/sdk/arkhe_l10n.py",
                        "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
                    ):
                        dst = fake_repo / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(REPO_ROOT / rel, dst)

                    ports_path = fake_repo / "config" / "ports.json"
                    ports_path.parent.mkdir(parents=True, exist_ok=True)
                    ports_path.write_text(bad_ports_json, encoding="utf-8")

                    with self.assertRaisesRegex(ValueError, expected_pattern):
                        unified_release.build_and_smoke_unified_release(
                            out_dir=Path(tmp) / "out",
                            version="0.2.0",
                            repo_root=fake_repo,
                        )

    def _import_contract_module(self):
        packaging_dir = REPO_ROOT / "packaging"
        if str(packaging_dir) not in sys.path:
            sys.path.insert(0, str(packaging_dir))
        import release_manifest_contract as contract

        return contract

    def _write_minimal_valid_manifest(
        self, root: Path, *, payload: bytes = b"x"
    ) -> tuple[dict[str, object], Path]:
        contract = self._import_contract_module()
        artifact_path = root / "artifact.bin"
        artifact_path.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        manifest: dict[str, object] = {
            "schema": contract.UNIFIED_RELEASE_MANIFEST_SCHEMA,
            "schema_version": contract.UNIFIED_RELEASE_MANIFEST_VERSION,
            "release_id": "arkhe-chain-v0.2.0",
            "version": "0.2.0",
            "repository": "rafael-arkhe/arkhe-chain",
            "interface_families": ["cli"],
            "artifacts": [
                {
                    "family": "cli",
                    "name": "artifact.bin",
                    "path": "artifact.bin",
                    "platform": "linux-x64",
                    "kind": "cli-binary",
                    "bytes": len(payload),
                    "sha256": digest,
                }
            ],
            "smoke_tests": {
                "cli": {
                    "family": "cli",
                    "status": "pass",
                    "command": "arkhe --version",
                    "details": "ok",
                }
            },
        }
        return manifest, artifact_path

    def test_load_unified_manifest_rejects_duplicate_json_keys_and_non_finite_constants(
        self,
    ) -> None:
        contract = self._import_contract_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Chave duplicada no nível raiz ("schema")
            dup_top = root / "dup-top.json"
            dup_top.write_text(
                "{\n"
                '  "schema": "spoofed/v0",\n'
                f'  "schema": "{contract.UNIFIED_RELEASE_MANIFEST_SCHEMA}",\n'
                '  "schema_version": 1\n'
                "}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Chave JSON duplicada"):
                contract.load_unified_manifest(dup_top)

            # Chave duplicada em objeto aninhado ("status")
            dup_nested = root / "dup-nested.json"
            dup_nested.write_text(
                "{\n"
                f'  "schema": "{contract.UNIFIED_RELEASE_MANIFEST_SCHEMA}",\n'
                '  "schema_version": 1,\n'
                '  "smoke_tests": {\n'
                '    "cli": {"status": "fail", "status": "pass"}\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Chave JSON duplicada"):
                contract.load_unified_manifest(dup_nested)

            # Constantes JSON não finitas (NaN, Infinity, -Infinity)
            for constant in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(constant=constant):
                    bad_const = root / f"const-{constant}.json"
                    bad_const.write_text(
                        f'{{"schema": "{contract.UNIFIED_RELEASE_MANIFEST_SCHEMA}", "score": {constant}}}\n',
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, "Constante JSON não finita"):
                        contract.load_unified_manifest(bad_const)

            # Raiz JSON que não é objeto
            non_object = root / "array-root.json"
            non_object.write_text('["not-an-object"]\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "objeto JSON"):
                contract.load_unified_manifest(non_object)

    def test_verify_unified_manifest_rejects_bool_coercion_and_trailing_newline_sha256(
        self,
    ) -> None:
        contract = self._import_contract_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest, _ = self._write_minimal_valid_manifest(root, payload=b"x")

            # Controle positivo: manifesto de 1 byte é válido
            ok = contract.verify_unified_manifest(manifest, root, require_families=("cli",))
            self.assertEqual(ok["status"], "PASS")

            # Coerção bool -> int em schema_version (True == 1)
            bool_schema_version = {**manifest, "schema_version": True}
            with self.assertRaisesRegex(ValueError, "Versão de schema inválida"):
                contract.verify_unified_manifest(
                    bool_schema_version, root, require_families=("cli",)
                )

            # Coerção bool -> int em bytes (True == 1 com arquivo real de 1 byte)
            artifact_entry = dict(manifest["artifacts"][0])  # type: ignore[index]
            artifact_entry["bytes"] = True
            bool_bytes = {**manifest, "artifacts": [artifact_entry]}
            with self.assertRaisesRegex(ValueError, "Tamanho inválido"):
                contract.verify_unified_manifest(bool_bytes, root, require_families=("cli",))

            # Regex SHA256_HEX_RE não deve aceitar '\n' final
            valid_sha = artifact_entry["sha256"]
            self.assertIsNone(contract.SHA256_HEX_RE.match(f"{valid_sha}\n"))
            newline_entry = dict(manifest["artifacts"][0])  # type: ignore[index]
            newline_entry["sha256"] = f"{valid_sha}\n"
            newline_manifest = {**manifest, "artifacts": [newline_entry]}
            with self.assertRaisesRegex(ValueError, "SHA-256 inválido"):
                contract.verify_unified_manifest(newline_manifest, root, require_families=("cli",))

    def test_verify_sha256sums_rejects_duplicate_relative_paths(self) -> None:
        contract = self._import_contract_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "artifact.bin"
            payload = b"arkhe-release-payload"
            target.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            sums_path = root / "SHA256SUMS"
            sums_path.write_text(
                f"{digest}  artifact.bin\n{digest}  artifact.bin\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Entrada duplicada em SHA256SUMS"):
                contract.verify_sha256sums(sums_path, root)


class WindowsArtifactVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = _load_verify_artifacts_module()

    def _populate_valid_root(
        self,
        root: Path,
        extra_files: dict[str, bytes] | None = None,
    ) -> dict[str, str]:
        root.mkdir(parents=True, exist_ok=True)
        payloads: dict[str, bytes] = {
            "Arkhe.exe": _make_minimal_pe(2),
            "arkhe-cli.exe": _make_minimal_pe(3),
            "README.md": b"Arkhe Windows distribution\n",
        }
        if extra_files:
            payloads.update(extra_files)
        manifest: dict[str, str] = {}
        for rel, data in payloads.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            manifest[rel] = hashlib.sha256(data).hexdigest()
        (root / "manifest.sha256.json").write_text(
            json.dumps(manifest, indent=2),
            encoding="utf-8",
        )
        return manifest

    def _pack_portable_zip(self, src_dir: Path, zip_path: Path) -> None:
        with zipfile.ZipFile(zip_path, "w") as bundle:
            for item in sorted(src_dir.rglob("*")):
                if item.is_file():
                    arcname = f"{zip_path.stem}/{item.relative_to(src_dir).as_posix()}"
                    bundle.write(item, arcname)

    def test_verify_msi_image_and_portable_archive_accept_valid_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            msi_image = base / "msi-image"
            msi_root = msi_image / "LocalAppData" / "Programs" / "Arkhe"
            self._populate_valid_root(msi_root)
            report_path = base / "msi-report.json"

            msi_report = self.verifier.verify_msi_image(msi_image, report_out=report_path)
            self.assertEqual(msi_report["status"], "PASS")
            self.assertEqual(msi_report["files"], 3)
            self.assertTrue(report_path.is_file())

            zip_path = base / "Arkhe-0.2.0-windows-x64.zip"
            self._pack_portable_zip(msi_root, zip_path)
            extract_dest = base / "extract-ok"
            zip_report = self.verifier.verify_portable_archive(zip_path, extract_dest)
            self.assertEqual(zip_report["status"], "PASS")
            self.assertEqual(zip_report["files"], 3)

    def test_verify_msi_image_rejects_manifest_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.txt"
            outside.write_bytes(b"secret-outside-root")
            msi_image = base / "msi-image"
            msi_root = msi_image / "Arkhe"
            manifest = self._populate_valid_root(msi_root)
            manifest["../../outside.txt"] = hashlib.sha256(b"secret-outside-root").hexdigest()
            (msi_root / "manifest.sha256.json").write_text(
                json.dumps(manifest, indent=2),
                encoding="utf-8",
            )

            with self.assertRaises(SystemExit):
                self.verifier.verify_msi_image(msi_image)

    def test_verify_msi_image_rejects_extra_unlisted_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            msi_image = Path(tmp) / "msi-image"
            msi_root = msi_image / "Arkhe"
            self._populate_valid_root(msi_root)
            (msi_root / "unlisted-payload.dll").write_bytes(b"unauthenticated")

            with self.assertRaises(SystemExit):
                self.verifier.verify_msi_image(msi_image)

    def test_verify_msi_image_rejects_forbidden_secrets_and_private_keys(self) -> None:
        for secret_name in ("credentials.json", "nested/signing.private.pem"):
            with self.subTest(secret=secret_name):
                with tempfile.TemporaryDirectory() as tmp:
                    msi_image = Path(tmp) / "msi-image"
                    msi_root = msi_image / "Arkhe"
                    self._populate_valid_root(msi_root, extra_files={secret_name: b"secret-data"})

                    with self.assertRaises(SystemExit):
                        self.verifier.verify_msi_image(msi_image)

    def test_verify_rejects_invalid_and_truncated_pe_headers_fail_closed(self) -> None:
        cases = [
            ("wrong_subsystem", _make_minimal_pe(3)),
            ("truncated_dos_header", b"MZ\x90\x00"),
            (
                "truncated_pe_header",
                b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"\x00" * 16,
            ),
        ]
        for label, bad_exe in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    msi_image = base / "msi-image"
                    msi_root = msi_image / "Arkhe"
                    self._populate_valid_root(msi_root, extra_files={"Arkhe.exe": bad_exe})

                    with self.assertRaises(SystemExit):
                        self.verifier.verify_msi_image(msi_image)

                    zip_path = base / "Arkhe-0.2.0-windows-x64.zip"
                    self._pack_portable_zip(msi_root, zip_path)
                    with self.assertRaises(SystemExit):
                        self.verifier.verify_portable_archive(zip_path, base / "extract-bad-pe")

    def test_verify_rejects_duplicate_json_keys_and_non_finite_constants_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            msi_image = base / "msi-image"
            msi_root = msi_image / "Arkhe"
            manifest = self._populate_valid_root(msi_root)

            # Duplicate JSON key in manifest.sha256.json
            duplicate_json = (
                "{\n"
                f'  "Arkhe.exe": "{manifest["Arkhe.exe"]}",\n'
                f'  "arkhe-cli.exe": "{manifest["arkhe-cli.exe"]}",\n'
                '  "README.md": "0000000000000000000000000000000000000000000000000000000000000000",\n'
                f'  "README.md": "{manifest["README.md"]}"\n'
                "}\n"
            )
            (msi_root / "manifest.sha256.json").write_text(duplicate_json, encoding="utf-8")

            with self.assertRaises(SystemExit):
                self.verifier.verify_msi_image(msi_image)

            zip_path = base / "Arkhe-dup-windows-x64.zip"
            self._pack_portable_zip(msi_root, zip_path)
            with self.assertRaises(SystemExit):
                self.verifier.verify_portable_archive(zip_path, base / "extract-dup")

            # Non-finite JSON constants (NaN, Infinity, -Infinity), overflow, and non-object root
            for label, payload in (
                (
                    "nan",
                    f'{{\n  "Arkhe.exe": "{manifest["Arkhe.exe"]}",\n  "arkhe-cli.exe": NaN\n}}\n',
                ),
                (
                    "infinity",
                    f'{{\n  "Arkhe.exe": "{manifest["Arkhe.exe"]}",\n  "arkhe-cli.exe": Infinity\n}}\n',
                ),
                ("float_overflow", '{"Arkhe.exe": 1e309}\n'),
                ("non_object_root", '["Arkhe.exe"]\n'),
            ):
                with self.subTest(case=label):
                    (msi_root / "manifest.sha256.json").write_text(payload, encoding="utf-8")
                    with self.assertRaises(SystemExit):
                        self.verifier.verify_msi_image(msi_image)

    def test_verify_artifacts_cli_runs_standalone_without_import_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            msi_root = base / "payload"
            self._populate_valid_root(msi_root)
            zip_path = base / "Arkhe-0.2.0-windows-x64.zip"
            self._pack_portable_zip(msi_root, zip_path)
            extract_dest = base / "cli-extract"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(WINDOWS_DIR / "verify-artifacts.py"),
                    str(zip_path),
                    str(extract_dest),
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["files"], 3)


if __name__ == "__main__":
    unittest.main()
