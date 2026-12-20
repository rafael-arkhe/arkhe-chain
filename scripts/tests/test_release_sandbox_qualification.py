"""Testes consumidores e de integração para qualificação do sandbox alvo nos portões de release."""

from __future__ import annotations

import base64
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_release_gates as rg  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


def _copy_minimal_repo(tmp: Path) -> Path:
    """Copia apenas os arquivos mínimos inspecionados por check_release_gates.py."""
    rel_files = [
        rg.CANONICAL_GATE0_VERIFIER_REL,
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
        rg.EVIDENCE_VERIFIER_REL,
        "integration/arkhe-crm-bridge/salesforce/package.json",
        "integration/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
        "integration/arkhe-crm-bridge/Cargo.toml",
        rg.ONPREM_REHEARSAL_SCRIPT_REL,
        "packaging/core/sdk/arkhe_l10n.py",
        rg.ONPREM_ALERTS_REL,
        rg.STATUS_MD_REL,
        rg.CLOSEOUT_MD_REL,
        rg.MANIFEST_REL,
    ]
    for rel in rel_files:
        src = ROOT / rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return tmp


def _valid_landlock_qualification(**overrides: Any) -> dict[str, Any]:
    qual: dict[str, Any] = {
        "schema": rg.SANDBOX_QUALIFICATION_SCHEMA,
        "backend": "landlock-lsm",
        "target_environment": "production",
        "landlock_active": True,
        "landlock_abi_version": 4,
        "firecracker_active": False,
        "kvm_verified": False,
        "jailer_active": False,
        "permissive_fallback_allowed": False,
        "enforce_fail_closed": True,
        "fallback_mode": "none",
        "barrier_qualification_sha256": VALID_SHA256,
        "synthetic": False,
    }
    qual.update(overrides)
    return qual


def _valid_firecracker_qualification(**overrides: Any) -> dict[str, Any]:
    qual: dict[str, Any] = {
        "schema": rg.SANDBOX_QUALIFICATION_SCHEMA,
        "backend": "firecracker-microvm",
        "target_environment": "production",
        "landlock_active": False,
        "landlock_abi_version": None,
        "firecracker_active": True,
        "kvm_verified": True,
        "jailer_active": True,
        "permissive_fallback_allowed": False,
        "enforce_fail_closed": True,
        "fallback_mode": "none",
        "barrier_qualification_sha256": VALID_SHA256,
        "synthetic": False,
    }
    qual.update(overrides)
    return qual


def _sign_podman_bundle(
    cosign_bundle_path: str = "podman-bundle.json.sigstore.json",
    **overrides: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_PODMAN,
        "authority": False,
        "gate": "podman_runtime_containment",
        "release_tag": "v0.2.0",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887768",
        "runner_os": "Linux 6.8 x86_64",
        "podman_version": "5.2.0",
        "oci_runtime": "crun",
        "rootless": True,
        "seccomp_profile_sha256": ev.PINNED_PODMAN_SECCOMP_SHA256,
        "vectors_total": 22,
        "vectors_passed": 22,
        "cleanup_confirmed": True,
        "runtime_verified": True,
        "synthetic": False,
        "verification_report_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-13T09:20:00Z",
        "target_sandbox_ood_evidence": {
            "sandbox_backend": "landlock-lsm",
            "ood_fault_scenarios_passed": 6,
            "autonomous_recovery_verified": True,
            "fallback_disabled": True,
            "evidence_sha256": VALID_SHA256,
        },
    }
    payload.update(overrides)
    digest = ev.compute_canonical_payload_sha256(payload)
    payload["signature"] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": digest,
        "signer_identity": "github-actions[bot]@users.noreply.github.com",
        "signed_at_utc": "2026-12-13T09:25:00Z",
        "git_commit": payload["commit_sha"],
        "workload_id": VALID_SHA256,
        "trusted_base_manifest_sha256": VALID_SHA256,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/podman-containment-verify.yml@refs/tags/v0.2.0",
        "cosign_bundle_path": cosign_bundle_path,
    }
    return payload


def _write_signed_bundle(directory: Path, name: str, payload: dict[str, Any]) -> None:
    cosign_name = f"{name}.sigstore.json"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": payload["signature"]["payload_sha256"]}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    cosign = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }
    (directory / cosign_name).write_text(json.dumps(cosign), encoding="utf-8")
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


class TargetSandboxQualificationGateTests(unittest.TestCase):
    def test_bundle_without_sandbox_qualification_fails_release_gate(self) -> None:
        """Um bundle sem qualificação Landlock/Firecracker deve falhar o portão de release."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(cosign_bundle_path="no-sandbox.json.sigstore.json")
            _write_signed_bundle(podman_dir, "no-sandbox.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "OPEN")
            self.assertFalse(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(gate["external_evidence"]["signed_evidence_bundles"], [])
            self.assertEqual(gate["overall_status"], "OPEN")
            self.assertIn("podman_runtime_containment", ga["external_evidence"]["blocking_gates"])
            self.assertFalse(ga["eligible"])

    def test_permissive_fallback_flags_fail_release_gate(self) -> None:
        """Qualquer fallback permissivo em produção deve ser rejeitado de forma fail-closed."""
        cases: list[tuple[str, dict[str, Any]]] = [
            (
                "permissive-allowed",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                        permissive_fallback_allowed=True
                    )
                },
            ),
            (
                "fallback-mode-permissive",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                        fallback_mode="permissive"
                    )
                },
            ),
            (
                "fail-closed-disabled",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                        enforce_fail_closed=False
                    )
                },
            ),
            (
                "top-level-dev-fallback",
                {
                    "allow_dev_fallback": True,
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(),
                },
            ),
            (
                "nested-permissive-flag",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                        permissive_fallback=True
                    )
                },
            ),
        ]
        for case_name, overrides in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                repo = _copy_minimal_repo(Path(td))
                podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
                podman_dir.mkdir(parents=True, exist_ok=True)

                filename = f"{case_name}.json"
                bundle = _sign_podman_bundle(
                    cosign_bundle_path=f"{filename}.sigstore.json", **overrides
                )
                _write_signed_bundle(podman_dir, filename, bundle)

                manifest = rg.build_release_gate_manifest(repo)
                gate = manifest["gates"]["podman_runtime_containment"]
                ga = manifest["release_tier"]["commercial_ga"]

                self.assertEqual(gate["overall_status"], "OPEN", msg=case_name)
                self.assertFalse(gate["external_evidence"]["runtime_verified"], msg=case_name)
                self.assertIn(
                    "podman_runtime_containment",
                    ga["external_evidence"]["blocking_gates"],
                    msg=case_name,
                )

    def test_inactive_or_unqualified_sandbox_fails_release_gate(self) -> None:
        """Sandbox inativo, ABI inferior a 4, KVM não verificado ou digest zerado devem falhar."""
        cases: list[tuple[str, dict[str, Any]]] = [
            ("backend-none", _valid_landlock_qualification(backend="none")),
            ("landlock-inactive", _valid_landlock_qualification(landlock_active=False)),
            ("landlock-abi-3", _valid_landlock_qualification(landlock_abi_version=3)),
            ("landlock-abi-bool", _valid_landlock_qualification(landlock_abi_version=True)),
            ("firecracker-inactive", _valid_firecracker_qualification(firecracker_active=False)),
            ("firecracker-no-kvm", _valid_firecracker_qualification(kvm_verified=False)),
            ("firecracker-no-jailer", _valid_firecracker_qualification(jailer_active=False)),
            (
                "zero-barrier-digest",
                _valid_landlock_qualification(barrier_qualification_sha256="0" * 64),
            ),
            ("staging-env", _valid_firecracker_qualification(target_environment="staging")),
            ("synthetic-qual", _valid_landlock_qualification(synthetic=True)),
        ]
        for case_name, qual in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                repo = _copy_minimal_repo(Path(td))
                podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
                podman_dir.mkdir(parents=True, exist_ok=True)

                filename = f"{case_name}.json"
                bundle = _sign_podman_bundle(
                    cosign_bundle_path=f"{filename}.sigstore.json",
                    **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: qual},
                )
                _write_signed_bundle(podman_dir, filename, bundle)

                manifest = rg.build_release_gate_manifest(repo)
                gate = manifest["gates"]["podman_runtime_containment"]
                self.assertEqual(gate["overall_status"], "OPEN", msg=case_name)
                self.assertEqual(
                    gate["external_evidence"]["signed_evidence_bundles"], [], msg=case_name
                )

    def test_valid_landlock_qualification_closes_podman_gate(self) -> None:
        """Bundle assinado com Landlock LSM ABI >= 4 sem fallback permissivo fecha o portão."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(
                cosign_bundle_path="valid-landlock.json.sigstore.json",
                **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification()},
            )
            _write_signed_bundle(podman_dir, "valid-landlock.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "CLOSED")
            self.assertTrue(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(
                gate["external_evidence"]["signed_evidence_bundles"],
                ["evidence/release-ledger/podman/valid-landlock.json"],
            )
            self.assertEqual(gate["overall_status"], "CLOSED")
            self.assertNotIn(
                "podman_runtime_containment", ga["external_evidence"]["blocking_gates"]
            )

    def test_valid_firecracker_qualification_closes_podman_gate(self) -> None:
        """Bundle assinado com Firecracker (KVM + jailer) sem fallback permissivo fecha o portão."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(
                cosign_bundle_path="valid-firecracker.json.sigstore.json",
                **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification()},
            )
            _write_signed_bundle(podman_dir, "valid-firecracker.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "CLOSED")
            self.assertTrue(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(
                gate["external_evidence"]["signed_evidence_bundles"],
                ["evidence/release-ledger/podman/valid-firecracker.json"],
            )
            self.assertEqual(gate["overall_status"], "CLOSED")
            self.assertNotIn(
                "podman_runtime_containment", ga["external_evidence"]["blocking_gates"]
            )

    def test_validate_target_sandbox_qualification_contract_error_codes(self) -> None:
        """Contrato TargetSandboxQualification emite códigos de erro determinísticos."""
        missing = rg.validate_target_sandbox_qualification({})
        self.assertFalse(missing.ok)
        self.assertIsNone(missing.qualification)
        self.assertIn(rg.ERR_SANDBOX_QUALIFICATION_MISSING, missing.error_codes)

        permissive = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                    permissive_fallback_allowed=True
                )
            }
        )
        self.assertFalse(permissive.ok)
        self.assertIn(rg.ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN, permissive.error_codes)

        bad_abi = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                    landlock_abi_version=2
                )
            }
        )
        self.assertFalse(bad_abi.ok)
        self.assertIn(rg.ERR_SANDBOX_LANDLOCK_ABI_UNSUPPORTED, bad_abi.error_codes)

        bad_fc = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                    kvm_verified=False
                )
            }
        )
        self.assertFalse(bad_fc.ok)
        self.assertIn(rg.ERR_SANDBOX_FIRECRACKER_KVM_UNVERIFIED, bad_fc.error_codes)

        valid = rg.validate_target_sandbox_qualification(
            {rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification()}
        )
        self.assertTrue(valid.ok, msg=valid.errors)
        self.assertEqual(valid.error_codes, ())
        self.assertIsInstance(valid.qualification, rg.TargetSandboxQualification)
        assert valid.qualification is not None
        self.assertEqual(valid.qualification.backend, "landlock-lsm")
        self.assertFalse(valid.qualification.permissive_fallback_allowed)
        self.assertTrue(valid.qualification.enforce_fail_closed)


if __name__ == "__main__":
    unittest.main()
