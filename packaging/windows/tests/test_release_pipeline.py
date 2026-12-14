"""Unit tests for Windows signed release pipeline, auto-update manifest, and signing driver."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

WINDOWS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = WINDOWS_DIR.parents[1]
sys.path.insert(0, str(WINDOWS_DIR))

import build as win_build  # noqa: E402
import sign  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
