"""Unit tests for Windows signed release pipeline, auto-update manifest, and signing driver."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

WINDOWS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = WINDOWS_DIR.parents[1]
sys.path.insert(0, str(WINDOWS_DIR))

import sign  # noqa: E402
import build as win_build  # noqa: E402


class WindowsSigningTests(unittest.TestCase):
    def test_discovers_all_four_required_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "bin").mkdir(parents=True)
            for rel in sign.REQUIRED_DISTRIBUTION_BINARIES:
                (dist / rel).write_bytes(b"MZ-stub-" + rel.encode())
            found = sign.discover_distribution_binaries(dist)
            self.assertEqual(len(found), 4)
            self.assertEqual([p.relative_to(dist).as_posix() for p in found], list(sign.REQUIRED_DISTRIBUTION_BINARIES))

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
            self.assertEqual(cmd[:4], ["C:\\Tools\\smctl.exe", "sign", "--keypair-alias", "arkhe-ev-prod"])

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
        workflow_text = (REPO_ROOT / ".github/workflows/windows-release.yml").read_text(encoding="utf-8")
        # Ensure pull_request is not a trigger under `on:`
        on_section = workflow_text.split("jobs:")[0]
        self.assertNotIn("pull_request:", on_section)
        self.assertNotIn("pull_request_target:", on_section)
        self.assertIn("environment: windows-release", workflow_text)
        self.assertIn("runs-on: windows-latest", workflow_text)
        self.assertIn("--require-signing", workflow_text)
        for binary in ("Arkhe.exe", "arkhe-cli.exe", "bin/arkhe-ollama.exe", "bin/arkhe-verify.exe"):
            self.assertIn(binary, workflow_text)


if __name__ == "__main__":
    unittest.main()
