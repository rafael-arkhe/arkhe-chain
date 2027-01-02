"""Consumer integration tests for Wave 6 release gates (M1/Gate 0, M4/Gate 1, TCB manifest).

Executes the real CLI entrypoints end-to-end:
- scripts/check_release_gates.py --check
- scripts/check_cargo_manifests.py
- scripts/verify_release_evidence.py --bundle ... / --evaluate-release-train ...

These tests fail immediately if fail-closed TCB validation, tau classification enforcement,
release-status-fingerprint verification, or Cargo manifest checking is removed or weakened.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_cargo_manifests as ccm  # noqa: E402
import check_release_gates as rg  # noqa: E402
import intake_release_evidence as intake  # noqa: E402
import release_governance_contract as rgc  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
SOURCE_SHA256 = "1111111111111111111111111111111111111111111111111111111111111111"
BINARY_SHA256 = "2222222222222222222222222222222222222222222222222222222222222222"
PROOF_SHA256 = "3333333333333333333333333333333333333333333333333333333333333333"
PREREG_SHA256 = "4444444444444444444444444444444444444444444444444444444444444444"
ARCHIVE_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
WORKLOAD_ID_SHA256 = "5555555555555555555555555555555555555555555555555555555555555555"
TRUSTED_BASE_MANIFEST_SHA256 = "6666666666666666666666666666666666666666666666666666666666666666"
ZERO_SHA256 = "0" * 64
TEST_ED25519_SEED = bytes(range(11, 43))


def _ed25519_point_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, -1, ev._ED25519_P)
    x_aff = (x * z_inv) % ev._ED25519_P
    y_aff = (y * z_inv) % ev._ED25519_P
    return (y_aff | ((x_aff & 1) << 255)).to_bytes(32, "little")


def _ed25519_sign_digest(seed: bytes, payload_sha256: str) -> tuple[str, str]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pubkey = _ed25519_point_compress(ev._ed25519_scalar_mult(a, ev._ED25519_B))
    message = payload_sha256.encode("ascii")
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ev._ED25519_L
    r_bytes = _ed25519_point_compress(ev._ed25519_scalar_mult(r, ev._ED25519_B))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little")
        % ev._ED25519_L
    )
    s = (r + k * a) % ev._ED25519_L
    return pubkey.hex(), (r_bytes + s.to_bytes(32, "little")).hex()


def _make_cosign_dsse_bundle(name: str, digest: str) -> dict[str, Any]:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }


def _make_tcb_manifest(
    gate_id: str,
    *,
    tau_classification: str = "DERIVADO",
    key_id: str = "acme-kms-key-01",
    **overrides: Any,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema": rgc.TRUSTED_BASE_MANIFEST_SCHEMA,
        "gate_id": gate_id,
        "source_hash": SOURCE_SHA256,
        "binary_hash": BINARY_SHA256,
        "proof_hash": PROOF_SHA256,
        "compiler_version": "rustc 1.86.0 (05f9846f8 2025-03-31)",
        "trusted_keys": [
            {
                "key_id": key_id,
                "algorithm": "ed25519",
                "public_key_sha256": SOURCE_SHA256,
            }
        ],
        "tau_classification": tau_classification,
    }
    manifest.update(overrides)
    return manifest


def _make_prereg_ref() -> dict[str, Any]:
    return {
        "manifest_path": "evidence/release-ledger/prereg-wave6-2026-12.json",
        "manifest_sha256": PREREG_SHA256,
        "signed_at_utc": "2026-12-15T14:00:00Z",
        "signature_scheme": "ed25519-detached-v1",
    }


def _make_valid_m1_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_M1,
        "authority": False,
        "gate": "M1",
        "release_tag": "gate0-phase-b-20260405",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "23999079025",
        "auditor": "acme-independent-auditor",
        "executed_at_utc": "2026-12-15T14:30:00Z",
        "os_arch": "linux/amd64",
        "archive": "arkhe-verify-gate0-linux-amd64.zip",
        "archive_sha256": ARCHIVE_SHA256,
        "report_path": "evidence/release-ledger/m1/report-acme.md",
        "report_sha256": ARCHIVE_SHA256,
        "verdicts_checked": 9,
        "verdicts_passed": 9,
        "sigstore_verified": True,
        "independence_confirmed": True,
        "clean_environment_confirmed": True,
        "no_private_secrets_confirmed": True,
        "packages_cognitive_modules": False,
        "prereg_manifest_ref": _make_prereg_ref(),
        "trusted_base_manifest": _make_tcb_manifest(rgc.GATE_ID_M1),
    }
    payload.update(overrides)
    return payload


def _make_valid_m4_bundle(
    *,
    tcb_manifest: dict[str, Any] | None = None,
    signature_scheme: str = "ed25519-detached-v1",
    public_key_id: str = "acme-kms-key-01",
    ed25519_seed: bytes = TEST_ED25519_SEED,
    epistemic_label: str | None = None,
    acal_epistemic_attestation: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    manifest = tcb_manifest if tcb_manifest is not None else _make_tcb_manifest(rgc.GATE_ID_M4)
    bundle = intake.build_m4_bundle(
        invoice_id="INV-2026-9901",
        payer_organization="Acme Industrial Systems Ltda",
        payment_reference="PIX-E2E-20261215-9901",
        settlement_adapter="pix_bacen_live",
        settled_at_utc="2026-12-15T15:00:00Z",
        production_receipt_id="RCP-PROD-20261215-001",
        trust_root_purpose="production-commercial-root",
        witness="finance-controller@acme-industrial.com",
        prereg_manifest_ref=_make_prereg_ref(),
        trusted_base_manifest=manifest,
        signature_scheme=signature_scheme,
        signer_identity="finance-controller@acme-industrial.com",
        signed_at_utc="2026-12-15T15:05:00Z",
        oidc_issuer="https://token.actions.githubusercontent.com"
        if signature_scheme == "cosign-oidc-bundle-v0.3"
        else None,
        certificate_identity="https://github.com/acme/billing/.github/workflows/settle.yml@refs/heads/main"
        if signature_scheme == "cosign-oidc-bundle-v0.3"
        else None,
        public_key_id=public_key_id if signature_scheme == "ed25519-detached-v1" else None,
        epistemic_label=epistemic_label,
        acal_epistemic_attestation=acal_epistemic_attestation,
        git_commit=COMMIT_SHA,
        workload_id=WORKLOAD_ID_SHA256,
        trusted_base_manifest_sha256=TRUSTED_BASE_MANIFEST_SHA256,
    )
    pubkey_hex = ""
    if signature_scheme == "ed25519-detached-v1":
        digest = bundle["signature"]["payload_sha256"]
        pubkey_hex, sig_hex = _ed25519_sign_digest(ed25519_seed, digest)
        bundle["signature"]["signature_hex"] = sig_hex
    return bundle, pubkey_hex


def _write_bundle_for_cli(
    directory: Path,
    filename: str,
    bundle: dict[str, Any],
    *,
    pubkey_id: str | None = None,
    pubkey_hex: str | None = None,
) -> tuple[Path, Path | None]:
    bundle_copy = copy.deepcopy(bundle)
    sig = bundle_copy.get("signature")
    if isinstance(sig, dict) and sig.get("signature_scheme") == "cosign-oidc-bundle-v0.3":
        cosign_name = f"{filename}.sigstore.json"
        sig["cosign_bundle_path"] = cosign_name
        (directory / cosign_name).write_text(
            json.dumps(_make_cosign_dsse_bundle(filename, sig["payload_sha256"])),
            encoding="utf-8",
        )
    bundle_path = directory / filename
    bundle_path.write_text(json.dumps(bundle_copy, indent=2), encoding="utf-8")

    pubkeys_path: Path | None = None
    if pubkey_id and pubkey_hex:
        pubkeys_path = directory / "trusted-pubkeys.json"
        pubkeys_path.write_text(json.dumps({pubkey_id: pubkey_hex}), encoding="utf-8")
    return bundle_path, pubkeys_path


def _run_verify_cli(
    bundle_path: Path,
    *,
    pubkeys_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "verify_release_evidence.py"),
        "--bundle",
        str(bundle_path),
        "--json",
    ]
    if pubkeys_path is not None:
        cmd.extend(["--trusted-pubkeys", str(pubkeys_path)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    payload = json.loads(proc.stdout)
    return proc.returncode, payload


class ReleaseGateConsumerIntegrationTests(unittest.TestCase):
    """End-to-end consumer tests exercising release gate CLIs and fail-closed TCB checks."""

    def test_real_repo_release_gates_and_cargo_manifests_pass(self) -> None:
        rg_proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "check_release_gates.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            rg_proc.returncode,
            0,
            f"check_release_gates.py --check failed: {rg_proc.stdout}\n{rg_proc.stderr}",
        )

        cargo_proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "check_cargo_manifests.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            cargo_proc.returncode,
            0,
            f"check_cargo_manifests.py failed: {cargo_proc.stdout}\n{cargo_proc.stderr}",
        )

    def test_release_status_fingerprint_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            for rel in (
                rg.CANONICAL_GATE0_VERIFIER_REL,
                "packaging/core/sdk/arkhe_l10n.py",
                "scripts/release_governance_contract.py",
                rg.GATE0_TEMPLATE_REL,
                rg.PHASE_B_RESULTS_REL,
                rg.GATE0_WORKFLOW_REL,
                rg.PLATFORM_LIB_REL,
                rg.PLATFORM_BILLING_REL,
                rg.DESIGN_PARTNERS_REL,
                rg.SALESFORCE_ROOT_WORKFLOW_REL,
                rg.SALESFORCE_OPERATIONS_REL,
                rg.SALESFORCE_IMPLEMENTATION_REL,
                rg.ONPREM_PROFILE_REL,
                rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
                rg.WINDOWS_RELEASE_WORKFLOW_REL,
                ".github/workflows/reusable-windows-build-and-sign.yml",
                rg.WINDOWS_MSI_WORKFLOW_REL,
                rg.PODMAN_CONTAINMENT_WORKFLOW_REL,
                rg.PODMAN_PREPARE_SCRIPT_REL,
                rg.PODMAN_VERIFIER_SCRIPT_REL,
                rg.ACAL_EVIDENCE_SCHEMA_REL,
                rg.ACAL_AGENT_LIB_REL,
                rg.ACAL_EVAL_WORKER_REL,
                rg.AACA_EVIDENCE_SCHEMA_REL,
                *rg.AACA_REQUIRED_RUNTIME_MODULES,
                rg.EVIDENCE_VERIFIER_REL,
                "integrations/arkhe-crm-bridge/salesforce/package.json",
                "integrations/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
                "integrations/arkhe-crm-bridge/Cargo.toml",
                rg.ONPREM_REHEARSAL_SCRIPT_REL,
                rg.ONPREM_ALERTS_REL,
                rg.STATUS_MD_REL,
                rg.CLOSEOUT_MD_REL,
                rg.MANIFEST_REL,
            ):
                src = ROOT / rel
                dst = fake_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            # Corrupt release-status-fingerprint in docs/STATUS.md
            status_path = fake_root / rg.STATUS_MD_REL
            original = status_path.read_text(encoding="utf-8")
            corrupted = original.replace(
                "release-status-fingerprint: ",
                "release-status-fingerprint: deadbeef",
                1,
            )
            self.assertNotEqual(original, corrupted)
            status_path.write_text(corrupted, encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "check_release_gates.py"),
                    "--root",
                    str(fake_root),
                    "--check",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("drift", (proc.stdout + proc.stderr).lower())

    def test_cargo_manifests_fail_closed_on_missing_local_manifest_without_external_checkout(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            wf_dir = fake_root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "\n".join(
                    [
                        "name: bad",
                        "jobs:",
                        "  build:",
                        "    runs-on: ubuntu-latest",
                        "    steps:",
                        "      - uses: actions/checkout@v4",
                        "      - run: cargo check --manifest-path missing-local/Cargo.toml",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors = ccm.check_workflow_manifest_paths(fake_root)
            self.assertEqual(len(errors), 1)
            self.assertIn("missing-local/Cargo.toml", errors[0])

    def test_m1_and_m4_valid_bundles_pass_cli_with_tcb_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # M1/Gate 0 bundle signed with Ed25519
            m1_payload = _make_valid_m1_payload()
            m1_digest = ev.compute_canonical_payload_sha256(m1_payload)
            m1_pubkey, m1_sig = _ed25519_sign_digest(TEST_ED25519_SEED, m1_digest)
            m1_bundle = intake.attach_signature_metadata(
                m1_payload,
                signature_scheme="ed25519-detached-v1",
                signer_identity="acme-independent-auditor",
                signed_at_utc="2026-12-15T14:35:00Z",
                public_key_id="acme-kms-key-01",
                signature_hex=m1_sig,
                git_commit=COMMIT_SHA,
                workload_id=WORKLOAD_ID_SHA256,
                trusted_base_manifest_sha256=TRUSTED_BASE_MANIFEST_SHA256,
            )
            m1_path, m1_keys = _write_bundle_for_cli(
                tmp_dir,
                "m1-valid.json",
                m1_bundle,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m1_pubkey,
            )
            rc_m1, res_m1 = _run_verify_cli(m1_path, pubkeys_path=m1_keys)
            self.assertEqual(rc_m1, 0, res_m1)
            self.assertTrue(res_m1["ok"])
            self.assertEqual(res_m1["gate_id"], rgc.GATE_ID_M1)
            self.assertTrue(res_m1["trusted_base_manifest_verified"])
            self.assertEqual(res_m1["tau_classification"], "DERIVADO")
            self.assertEqual(res_m1["bundle_contract"]["gate_id"], rgc.GATE_ID_M1)

            # M4/Gate 1 bundle generated deterministically via intake_release_evidence.build_m4_bundle
            m4_bundle, m4_pubkey = _make_valid_m4_bundle()
            m4_path, m4_keys = _write_bundle_for_cli(
                tmp_dir,
                "m4-valid.json",
                m4_bundle,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m4_pubkey,
            )
            rc_m4, res_m4 = _run_verify_cli(m4_path, pubkeys_path=m4_keys)
            self.assertEqual(rc_m4, 0, res_m4)
            self.assertTrue(res_m4["ok"])
            self.assertEqual(res_m4["gate_id"], rgc.GATE_ID_M4)
            self.assertTrue(res_m4["trusted_base_manifest_verified"])
            self.assertEqual(res_m4["tau_classification"], "DERIVADO")
            self.assertEqual(res_m4["bundle_contract"]["gate_id"], rgc.GATE_ID_M4)

    def test_m1_and_m4_incomplete_tcb_manifests_fail_closed_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Missing trusted_base_manifest on M1
            m1_missing = _make_valid_m1_payload()
            m1_missing.pop("trusted_base_manifest")
            m1_signed = intake.attach_signature_metadata(
                m1_missing,
                signature_scheme="cosign-oidc-bundle-v0.3",
                signer_identity="acme-independent-auditor",
                signed_at_utc="2026-12-15T14:35:00Z",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main",
            )
            p_missing, _ = _write_bundle_for_cli(tmp_dir, "m1-missing-tcb.json", m1_signed)
            rc, res = _run_verify_cli(p_missing)
            self.assertNotEqual(rc, 0)
            self.assertIn(rgc.EVIDENCE_TCB_MANIFEST_MISSING, res["error_codes"])

            # 2. Zeroed binary_hash on M4
            m4_zero_hash, m4_pubkey = _make_valid_m4_bundle(
                tcb_manifest=_make_tcb_manifest(rgc.GATE_ID_M4, binary_hash=ZERO_SHA256)
            )
            p_zero, k_zero = _write_bundle_for_cli(
                tmp_dir,
                "m4-zero-hash.json",
                m4_zero_hash,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m4_pubkey,
            )
            rc_zero, res_zero = _run_verify_cli(p_zero, pubkeys_path=k_zero)
            self.assertNotEqual(rc_zero, 0)
            self.assertIn(rgc.EVIDENCE_TCB_ZERO_HASH_FORBIDDEN, res_zero["error_codes"])

            # 3. Mismatched gate_id (M4/Gate 1 inside M1 bundle)
            m1_wrong_gate = _make_valid_m1_payload(
                trusted_base_manifest=_make_tcb_manifest(rgc.GATE_ID_M4)
            )
            m1_wrong_signed = intake.attach_signature_metadata(
                m1_wrong_gate,
                signature_scheme="cosign-oidc-bundle-v0.3",
                signer_identity="acme-independent-auditor",
                signed_at_utc="2026-12-15T14:35:00Z",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main",
            )
            p_wrong_gate, _ = _write_bundle_for_cli(tmp_dir, "m1-wrong-gate.json", m1_wrong_signed)
            rc_wg, res_wg = _run_verify_cli(p_wrong_gate)
            self.assertNotEqual(rc_wg, 0)
            self.assertIn(rgc.EVIDENCE_TCB_GATE_ID_MISMATCH, res_wg["error_codes"])

            # 4. Blocked tau_classification (HIPÓTESE) on M4
            m4_tau_blocked, m4_tau_pubkey = _make_valid_m4_bundle(
                tcb_manifest=_make_tcb_manifest(rgc.GATE_ID_M4, tau_classification="HIPÓTESE")
            )
            p_tau, k_tau = _write_bundle_for_cli(
                tmp_dir,
                "m4-tau-blocked.json",
                m4_tau_blocked,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m4_tau_pubkey,
            )
            rc_tau, res_tau = _run_verify_cli(p_tau, pubkeys_path=k_tau)
            self.assertNotEqual(rc_tau, 0)
            self.assertIn(rgc.EVIDENCE_TCB_TAU_BLOCKED, res_tau["error_codes"])

            # 5. Ed25519 signer public_key_id not present in trusted_base_manifest.trusted_keys
            m4_untrusted_key, m4_uk_pubkey = _make_valid_m4_bundle(
                tcb_manifest=_make_tcb_manifest(rgc.GATE_ID_M4, key_id="different-trusted-key"),
                public_key_id="acme-kms-key-01",
            )
            p_uk, k_uk = _write_bundle_for_cli(
                tmp_dir,
                "m4-untrusted-key.json",
                m4_untrusted_key,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m4_uk_pubkey,
            )
            rc_uk, res_uk = _run_verify_cli(p_uk, pubkeys_path=k_uk)
            self.assertNotEqual(rc_uk, 0)
            self.assertIn(rgc.EVIDENCE_TCB_SIGNER_KEY_UNTRUSTED, res_uk["error_codes"])

    def test_tampered_tcb_manifest_after_signing_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            m4_bundle, m4_pubkey = _make_valid_m4_bundle()
            # Tamper with binary_hash AFTER signature was computed
            m4_bundle["trusted_base_manifest"]["binary_hash"] = "9" * 64
            p_tampered, k_tampered = _write_bundle_for_cli(
                tmp_dir,
                "m4-tampered.json",
                m4_bundle,
                pubkey_id="acme-kms-key-01",
                pubkey_hex=m4_pubkey,
            )
            rc, res = _run_verify_cli(p_tampered, pubkeys_path=k_tampered)
            self.assertNotEqual(rc, 0)
            self.assertIn("EVIDENCE_PAYLOAD_SHA256_MISMATCH", res["error_codes"])

    def test_release_train_fails_closed_when_ledger_m1_lacks_tcb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp) / "release-ledger"
            (ledger_dir / "m1").mkdir(parents=True)
            m1_no_tcb = _make_valid_m1_payload()
            m1_no_tcb.pop("trusted_base_manifest")
            m1_signed = intake.attach_signature_metadata(
                m1_no_tcb,
                signature_scheme="cosign-oidc-bundle-v0.3",
                signer_identity="acme-independent-auditor",
                signed_at_utc="2026-12-15T14:35:00Z",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/audit/.github/workflows/verify.yml@refs/heads/main",
            )
            _write_bundle_for_cli(ledger_dir / "m1", "m1-no-tcb.json", m1_signed)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "verify_release_evidence.py"),
                    "--evaluate-release-train",
                    "--tier",
                    "technical_preview",
                    "--ledger-dir",
                    str(ledger_dir),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["eligible_for_release"])
            self.assertIn(rgc.EVIDENCE_TCB_MANIFEST_MISSING, report["error_codes"])

    def test_melodic_lab_production_bundle_budget_preserved(self) -> None:
        angular_json = ROOT / "apps" / "melodic-lab" / "angular.json"
        self.assertTrue(angular_json.is_file())
        data = json.loads(angular_json.read_text(encoding="utf-8"))
        budgets = data["projects"]["app"]["architect"]["build"]["configurations"]["production"][
            "budgets"
        ]
        initial = next(b for b in budgets if b.get("type") == "initial")
        self.assertEqual(initial["maximumError"], "500kB")


if __name__ == "__main__":
    unittest.main()
